"""Compares a Manager in a container (port 18080) with a native one (18081).

Called by scripts/container_test.sh. A difference is reported by the name of
what differs: cron commands and journal messages of the machine never reach
the output.
"""

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

CONTAINER = "http://127.0.0.1:18080"
NATIVE = "http://127.0.0.1:18081"
WAIT_SECONDS = 60

failures: list[str] = []


def check(name: str, passed: bool, detail: str = "") -> None:
    print(f"  {'ok  ' if passed else 'FAIL'} {name}{': ' + detail if detail and not passed else ''}")
    if not passed:
        failures.append(name)


def call(base: str, path: str, cookie: str = "", body: dict | None = None):
    """Returns the status, the decoded body and the session cookie."""
    request = urllib.request.Request(base + path, headers={"Origin": base, "Cookie": cookie})
    if body is not None:
        request.data = json.dumps(body).encode()
        request.add_header("Content-Type", "application/json")
    try:
        response = urllib.request.urlopen(request, timeout=20)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        content = response.read()
        session = (response.headers.get("Set-Cookie") or "").split(";")[0]
        return response.status, json.loads(content) if content else None, session


def wait_for(condition, name: str):
    """Returns the first non-empty result of condition, or stops the test."""
    deadline = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < deadline:
        try:
            if result := condition():
                return result
        except (urllib.error.URLError, ConnectionError):
            pass
        time.sleep(1)
    sys.exit(f"  FAIL {name}: nothing after {WAIT_SECONDS} s")


def sign_in(base: str) -> str:
    def attempt() -> str:
        body = {"username": "admin", "password": os.environ["PASSWORD"]}
        status, _, cookie = call(base, "/api/v1/auth/login", body=body)
        return cookie if status == 200 else ""

    return wait_for(attempt, f"sign-in on {base}")


def get(base: str, cookie: str, path: str):
    status, body, _ = call(base, path, cookie)
    if status != 200:
        sys.exit(f"  FAIL GET {path} on {base}: {status}")
    return body


def series(metrics: list[dict]) -> dict[tuple, float]:
    return {(m["name"], *sorted((m.get("labels") or {}).items())): m["value"] for m in metrics}


def compare(session_file: str) -> None:
    cookies = {base: sign_in(base) for base in (CONTAINER, NATIVE)}
    with open(session_file, "w", encoding="utf-8") as file:
        file.write(cookies[CONTAINER])

    def both(path: str):
        return tuple(get(base, cookies[base], path) for base in (CONTAINER, NATIVE))

    # The rates need two collections.
    for base in cookies:
        wait_for(
            lambda: any(
                "network" in name[0] for name in series(get(base, cookies[base], "/api/v1/host/metrics/current")["samples"])
            ),
            f"metrics on {base}",
        )

    inside, native = both("/api/v1/host")
    for field in ("hostname", "os", "kernelVersion", "bootTime"):
        check(field, inside[field] == native[field], f"{inside[field]} instead of {native[field]}")

    inside, native = (series(body["samples"]) for body in both("/api/v1/host/metrics/current"))
    check("same measurements", inside.keys() == native.keys(), str(sorted(inside.keys() ^ native.keys())))
    totals = [key for key in inside.keys() & native.keys() if "total" in key[0]]
    check("totals to compare", bool(totals))
    for key in totals:
        # Counters such as the network ones move between both readings.
        check(" ".join(map(str, key)), abs(inside[key] - native[key]) <= 0.02 * max(native[key], 1), f"{inside[key]} instead of {native[key]}")

    inside, native = both("/api/v1/cron")
    for field in ("timeZone", "entries", "directories", "anacron", "unreadable"):
        # The times to come move with the clock.
        same = [
            json.dumps(body[field], sort_keys=True, default=str) if field not in ("entries", "directories") else strip(body[field])
            for body in (inside, native)
        ]
        check(f"cron {field}", same[0] == same[1])

    inside, native = both("/api/v1/journal/boots")
    inside, native = ({boot["bootId"] for boot in body["boots"]} for body in (inside, native))
    check("journal boots", bool(inside) and inside >= native, f"{len(inside)} instead of {len(native)}")

    inside, native = both("/api/v1/settings")
    check("installation", (inside["installation"], native["installation"]) == ("container", "native"))
    for path in ("/api/v1/backups/summary", "/api/v1/vulnerabilities/summary", "/api/v1/maintenance/tasks"):
        status, body, _ = call(CONTAINER, path, cookies[CONTAINER])
        check(f"{path} left out", status == 503 and body["error"]["code"] == "NOT_IN_CONTAINER", str(status))
    check("update by the image", get(CONTAINER, cookies[CONTAINER], "/api/v1/update")["unavailable"] == "container")

    if os.environ.get("CHECK_SYSTEMD"):
        def inventory(base: str):
            # Read right after its start, a Manager has no inventory yet.
            body = get(base, cookies[base], "/api/v1/system/units")
            return body if body["status"] != "pending" else None

        inside, native = (wait_for(lambda: inventory(base), f"systemd units on {base}") for base in (CONTAINER, NATIVE))
        names = [{unit["name"] for unit in body["units"]} for body in (inside, native)]
        check("systemd reached", inside["status"] == native["status"] == "ok", f"{inside['status']}, natively {native['status']}")
        # Transient units come and go between both readings.
        check("systemd units", len(names[0] ^ names[1]) <= 5, f"{len(names[0])} instead of {len(names[1])}")
    else:
        print("  NOT CHECKED: the systemd units (no monoops account with uid 10001)")

    if os.environ.get("SKIP_DOCKER_API"):
        print("  NOT CHECKED: the container list (SKIP_DOCKER_API)")
        return
    listed = subprocess.run(
        ["docker", "ps", "--all", "--format", "{{.Names}}"], check=True, capture_output=True, text=True
    ).stdout.split()
    names = wait_for(
        lambda: {item["name"].lstrip("/") for item in get(CONTAINER, cookies[CONTAINER], "/api/v1/containers")["containers"]},
        "container list",
    )
    check("containers", names == set(listed), str(sorted(names ^ set(listed))))


def strip(items: list[dict]) -> str:
    def clean(value):
        if isinstance(value, dict):
            return {key: clean(item) for key, item in value.items() if key not in ("nextRuns", "lastRun")}
        return [clean(item) for item in value] if isinstance(value, list) else value

    return json.dumps(clean(items), sort_keys=True)


def session(session_file: str) -> None:
    with open(session_file, encoding="utf-8") as file:
        status, _, _ = call(CONTAINER, "/api/v1/settings", file.read())
    check("the session outlives the container", status == 200, str(status))


if __name__ == "__main__":
    {"compare": compare, "session": session}[sys.argv[1]](sys.argv[2])
    if failures:
        sys.exit(f"{len(failures)} difference(s) between the container and the machine")
