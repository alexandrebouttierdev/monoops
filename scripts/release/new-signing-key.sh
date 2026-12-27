#!/usr/bin/env bash
# Creates the key that signs the releases (docs/SPEC_ADMINISTRATION.md
# § 8 quater). The maintainer runs it once, on their own computer: the private
# key goes to the given file, outside the repository, and its public key to
# backend/internal/releasesign/release_keys.pub, to commit.
# Usage: scripts/release/new-signing-key.sh <private key file>
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: scripts/release/new-signing-key.sh <private key file>" >&2
  exit 1
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
directory=$(cd "$(dirname "$1")" && pwd)
private="$directory/$(basename "$1")"
if [[ "$private" == "$root"/* ]]; then
  echo "the private key must stay out of the repository" >&2
  exit 1
fi

public=$(go -C "$root/backend" run ./cmd/release-sign generate "$private")
printf '%s\n' "$public" >> "$root/backend/internal/releasesign/release_keys.pub"

cat <<MESSAGE
Clé privée : $private
Clé publique ajoutée à backend/internal/releasesign/release_keys.pub.

À faire maintenant :
1. Sur GitHub, Settings > Environments : créer l'environnement « release » et
   s'y ajouter comme « Required reviewer », pour approuver chaque publication.
2. Enregistrer la clé privée comme secret de cet environnement :
   gh secret set MONOOPS_RELEASE_SIGNING_KEY --env release < "$private"
3. Garder une copie de la clé privée dans un endroit sûr, puis supprimer ce
   fichier. Sans elle, les machines installées refuseront les releases
   suivantes jusqu'à une réinstallation manuelle.
4. Commiter release_keys.pub.
MESSAGE
