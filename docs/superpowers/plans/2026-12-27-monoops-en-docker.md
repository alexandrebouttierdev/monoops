# MonoOps en Docker : plan de réalisation

> Lot 1 de `docs/superpowers/specs/2026-12-27-module-securite-design.md` (§ 1.5, D-17). Exécuté dans la session, tests d'abord.

**But :** installer MonoOps par `docker compose up -d`, avec les mêmes mesures qu'en natif, sans root et sans changer les installations natives.

**Principe :** un seul réglage, `host_root` (`MONOOPS_HOST_ROOT`), vaut `/` en natif et `/host` dans l'image. Tout lecteur de fichiers de la machine passe par lui. S'il ne vaut pas `/`, le Manager sait qu'il est dans un conteneur.

## Contraintes

- Aucune dépendance Go ou npm nouvelle. Aucun changement de comportement quand `host_root` vaut `/`.
- Conteneurs sans root, sans capacité, système de fichiers en lecture seule, `no-new-privileges`. Le Manager ne reçoit jamais le socket Docker : seul le proxy y accède.
- Pas d'API Docker mutatrice : l'interface donne la commande de mise à jour, elle ne remplace pas l'image.
- Une valeur de la machine illisible est absente, jamais remplacée par celle du conteneur.
- Image construite à partir de l'archive de release : mêmes binaires qu'en natif.

## Tâches

### 1. Racine de la machine (backend)

- `cmd/manager/config.go` : `HostRoot`, `InContainer()` ; chemin absolu exigé.
- `internal/collector/system` : `NewAt(root)`. Chemins `/proc`, `/sys`, `/etc`… passés à gopsutil par le contexte ; taille d'un volume lue sous la racine ; un volume dont le montage n'est pas visible est ignoré, sinon la taille du volume parent serait affichée à sa place.
- `internal/adapters/crontab`, `packages` : reçoivent `HostRoot`.
- `cmd/manager/hostzone.go` : fuseau horaire lu dans `etc/localtime` de la machine.
- Tests : racine factice, montage invisible, fuseau par lien absolu et relatif.

### 2. Journal

- `journalctl.NewAt(binary, root)` : option `--root=`, groupes lus dans `etc/group` de la machine.
- Tests : arguments, groupe reconnu par le numéro de la machine et non par celui de l'image.

### 3. Proxy Docker

- `MONOOPS_DOCKER_PROXY_LISTEN` : écoute directe sur un socket Unix (0660), à la place de l'activation par systemd. Un ancien socket est remplacé, un autre fichier jamais.
- Tests : droits du socket, socket périmé, refus d'un fichier ordinaire.

### 4. Modules liés à systemd

- Sauvegardes, vulnérabilités et entretien : code `NOT_IN_CONTAINER` (503) tant que le lot 5 n'est pas livré. Aucune analyse planifiée qui échouerait chaque jour.
- Mise à jour : raison `container`, et la commande Docker dans l'interface.
- Services : la page dit quel fichier Compose ajouter.
- Tests : routes, usecase, interface.

### 5. Image et Compose

- `deployments/docker/Dockerfile`, `compose.yaml`, `compose.systemd.yaml` (services systemd, facultatif).
- `monoops healthcheck` : contrôle de santé, sans `curl` dans l'image.

### 6. Essais et CI

- `scripts/container_test.sh` : construit l'image, la lance et compare ses valeurs à celles de la machine. Lancé ici (Kiri) et dans la CI (Docker Engine).
- `release.yml` : publie l'image amd64 et arm64 sur GHCR après la release.

### 7. Documentation

- README, `PRODUCT_SPEC.md`, `ARCHITECTURE.md`, `SECURITY.md`, `API_CONTRACTS.md`, `TESTING.md`, `AGENTS.md`, `SPEC_ADMINISTRATION.md`.

## Hors de ce lot

Sauvegardes, vulnérabilités, entretien et actions sur les services dans Docker (lot 5).

## Résultat (27 décembre 2026)

Les sept tâches sont faites. Essayé sur un poste Ubuntu 26.04 `amd64`, avec un moteur compatible Docker 27.5 :

- `scripts/container_test.sh` : mêmes valeurs en conteneur et en natif (nom, système, noyau, démarrage, mesures et leurs labels, tailles, crontabs, fuseau, démarrages du journal) ; droits, écritures refusées, remplacement du conteneur avec ses données.
- Services systemd par D-Bus : lus depuis le conteneur, avec un compte existant de la machine.
- Proxy : lu par le Manager à travers le volume partagé, contre un faux moteur Docker. Le moteur de ce poste refuse son socket aux conteneurs.

Reste à constater au premier passage de la CI : le vrai Docker Engine, `arm64`, le compte 10001 créé par `useradd` et la liste des conteneurs. La publication de l'image ne se vérifie qu'à la prochaine release.
