#!/usr/bin/env bash
# Tests next-version.sh and notes.sh against a throwaway Git repository, and
# new-signing-key.sh on a copy of the signing command.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(mktemp -d)
trap 'rm -rf "$repo"' EXIT
cd "$repo"
git init -q
git config user.email test@example.invalid
git config user.name test
git config commit.gpgsign false
git config tag.gpgsign false

failures=0
commit() { git commit -q --allow-empty -m "$1" ${2:+-m "$2"}; }
expect() {
  local name="$1" want="$2" got
  got=$(INITIAL_VERSION=2.3.0 "$here/next-version.sh")
  if [[ "$got" != "$want" ]]; then
    echo "FAIL $name: got '$got', want '$want'" >&2
    failures=$((failures + 1))
  fi
}

commit "feat: first feature"
expect "no tag yet" "2.3.0"
git tag v2.3.0
expect "HEAD already released" ""

commit "docs: explain"
commit "fix(api): repair"
expect "fixes and docs" "2.3.1"
commit "feat(ui): new page"
expect "a feature" "2.4.0"
commit "refactor: move" "BREAKING CHANGE: the API changed"
expect "breaking change in the body" "3.0.0"
git tag v3.0.0
commit "feat(api)!: remove a route"
expect "breaking marker" "4.0.0"
git tag v4.0.0
commit "Merge without convention"
expect "commit outside the convention" "4.0.1"

notes=$("$here/notes.sh" 4.0.1 https://github.com/example/repo)
for want in "## MonoOps v4.0.1" "### Autres changements" "- Merge without convention (" \
  "Différences : https://github.com/example/repo/compare/v4.0.0...v4.0.1"; do
  if ! grep -qF -- "$want" <<<"$notes"; then
    echo "FAIL notes: missing '$want'" >&2
    failures=$((failures + 1))
  fi
done
if grep -q "### Nouveautés" <<<"$notes"; then
  echo "FAIL notes: empty sections must be left out" >&2
  failures=$((failures + 1))
fi

git tag -d v4.0.0 v3.0.0 >/dev/null
notes=$("$here/notes.sh" 3.0.0)
for want in "### Changements majeurs" "- feat(api)!: remove a route (" "### Nouveautés" "- feat(ui): new page (" "### Corrections" "- fix(api): repair ("; do
  if ! grep -qF -- "$want" <<<"$notes"; then
    echo "FAIL grouped notes: missing '$want'" >&2
    failures=$((failures + 1))
  fi
done

# The signing key: private outside the repository, public in the trusted list,
# and a signature accepted with this pair only.
copy="$repo/copy"
mkdir -p "$copy/scripts/release" "$copy/backend/cmd" "$copy/backend/internal"
cp "$here/new-signing-key.sh" "$copy/scripts/release/"
cp "$here"/../../backend/go.{mod,sum} "$copy/backend/"
cp -R "$here/../../backend/cmd/release-sign" "$copy/backend/cmd/"
cp -R "$here/../../backend/internal/releasesign" "$copy/backend/internal/"
trusted="$copy/backend/internal/releasesign/release_keys.pub"
before=$(grep -cvE '^(#|$)' "$trusted" || true)
if "$copy/scripts/release/new-signing-key.sh" "$copy/private.key" >/dev/null 2>&1 || [[ -e "$copy/private.key" ]]; then
  echo "FAIL signing key: a private key in the repository must be refused" >&2
  failures=$((failures + 1))
fi
output=$("$copy/scripts/release/new-signing-key.sh" "$repo/private.key")
if [[ $(grep -cvE '^(#|$)' "$trusted") -ne $((before + 1)) || $(stat -c %a "$repo/private.key") != 600 ]]; then
  echo "FAIL signing key: want one more public key and a 0600 private key" >&2
  failures=$((failures + 1))
fi
if grep -qF -- "$(cat "$repo/private.key")" <<<"$output" || grep -qF -- "$(cat "$repo/private.key")" "$trusted"; then
  echo "FAIL signing key: the private key must not be shown nor committed" >&2
  failures=$((failures + 1))
fi
echo "sums" > "$repo/SHA256SUMS"
if ! MONOOPS_RELEASE_SIGNING_KEY=$(cat "$repo/private.key") go -C "$copy/backend" run ./cmd/release-sign sign "$repo/SHA256SUMS" >/dev/null || [[ ! -s "$repo/SHA256SUMS.sig" ]]; then
  echo "FAIL signing key: the checksums could not be signed" >&2
  failures=$((failures + 1))
fi

if ((failures > 0)); then
  exit 1
fi
echo "release scripts: ok"
