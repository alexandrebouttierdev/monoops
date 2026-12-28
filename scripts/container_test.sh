#!/usr/bin/env bash
# Checks the container installation: builds the image from a release archive,
# starts it with deployments/docker/compose.yaml as is, and starts the same
# program natively. Both must describe this machine in the same way.
#
# Needs Docker with Compose 2.24 or later, Go, Node and python3. Uses the
# loopback ports 18080 and 18081. Everything it creates is removed, except the
# image, tagged 0.0.0. The systemd units are compared when the account of
# compose.systemd.yaml exists (monoops, uid 10001).
#
# Usage: scripts/container_test.sh
#   SKIP_DOCKER_API=1  leaves out the container list, for an engine whose
#                      socket a container cannot open.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
version=0.0.0
image="ghcr.io/alexandrebouttierdev/monoops:$version"
architecture=$(go env GOARCH)
password="container-test-$RANDOM-$RANDOM"
work=$(mktemp -d)
native_pid=""
files=(-f "$work/compose/compose.yaml")
systemd=""
if [[ "$(id -un 10001 2>/dev/null)" == monoops ]]; then
  files+=(-f "$work/compose/compose.systemd.yaml")
  systemd=1
fi

compose() {
  docker compose --project-name monoops-test --project-directory "$work/compose" "${files[@]}" "$@"
}

finish() {
  local status=$?
  if [[ "$status" -ne 0 && -f "$work/compose/.env" ]]; then
    echo "--- container logs" >&2
    compose logs --no-color --tail 40 >&2 || true
    if [[ -f "$work/native.log" ]]; then
      echo "--- native logs" >&2
      tail -n 20 "$work/native.log" >&2
    fi
  fi
  [[ -n "$native_pid" ]] && kill "$native_pid" 2>/dev/null && wait "$native_pid" 2>/dev/null
  [[ -f "$work/compose/.env" ]] && compose down --volumes --timeout 15 >/dev/null 2>&1
  rm -rf "$work"
  exit "$status"
}
trap finish EXIT

echo "== Build the image"
ARCHS="$architecture" "$root/scripts/release/build.sh" "$version" "$work/dist" >/dev/null
docker build --quiet -f "$root/deployments/docker/Dockerfile" --build-arg VERSION="$version" -t "$image" "$work/dist"

echo "== Start it with compose.yaml"
mkdir "$work/compose"
cp "$root/deployments/docker/"compose*.yaml "$work/compose/"
journal_gid=$(getent group systemd-journal | cut -d: -f3 || true)
cat > "$work/compose/.env" <<EOF
MONOOPS_VERSION=$version
DOCKER_GID=$(stat -L -c %g /var/run/docker.sock)
JOURNAL_GID=${journal_gid:-10001}
EOF
cat > "$work/compose/monoops.env" <<EOF
MONOOPS_HTTP_ADDRESS=127.0.0.1:18080
MONOOPS_ADMIN_PASSWORD=$password
MONOOPS_UPDATE_CHECK_ENABLED=false
EOF
# The key belongs to the account of the image; sudo does it in the README.
docker run --rm --network none --user 0 --entrypoint sh -v "$work/compose:/work" "$image" -c \
  'head -c 32 /dev/urandom | base64 | install -o 10001 -g 10001 -m 0400 /dev/stdin /work/monoops-secrets-key'
compose up --detach --pull never --wait --wait-timeout 90

echo "== Start the same program natively"
mkdir "$work/native"
tar -C "$work/native" --strip-components=1 -xzf "$work/dist/monoops_${version}_linux_${architecture}.tar.gz"
(
  cd "$work/native"
  MONOOPS_HTTP_ADDRESS=127.0.0.1:18081 MONOOPS_ADMIN_PASSWORD="$password" \
    MONOOPS_UPDATE_CHECK_ENABLED=false MONOOPS_DATABASE_PATH="$work/native/monoops.db" \
    MONOOPS_WEB_ROOT="$work/native/frontend/dist" exec ./bin/monoops
) > "$work/native.log" 2>&1 &
native_pid=$!

echo "== Compare both"
PASSWORD="$password" CHECK_SYSTEMD="$systemd" python3 -I "$root/scripts/container_test.py" compare "$work/session"

echo "== Check what the container may do"
compose exec -T monoops sh -euc '
  fail() { echo "$1" >&2; exit 1; }
  [ "$(id -u)" = 10001 ] || fail "the Manager is not its own account"
  grep -q "^CapEff:[[:space:]]*0*$" /proc/1/status || fail "the Manager has capabilities"
  grep -q "^NoNewPrivs:[[:space:]]*1$" /proc/1/status || fail "the Manager may gain privileges"
  # /host/dev/shm is another mount, open to every account of the machine.
  for path in /host/tmp /host/dev/shm /usr/local/bin; do
    if touch "$path/monoops-test" 2>/dev/null; then fail "$path is writable"; fi
  done
  for socket in /host/run/docker.sock /host/var/run/docker.sock; do
    if [ -w "$socket" ]; then fail "the Manager can write to the Docker socket"; fi
  done
'

echo "== Recreate it: the data stays, the proxy replaces its socket"
compose kill docker-proxy >/dev/null 2>&1
compose up --detach --pull never --force-recreate --wait --wait-timeout 90
python3 -I "$root/scripts/container_test.py" session "$work/session"
echo "Container installation: all checks passed"
