# Mise à jour de MonoOps depuis l'interface — conception

Date : 27 décembre 2026. **Validée par le propriétaire du projet le même jour, avec signature des releases, puis réalisée** (décision D-15). La spécification en vigueur est SPEC_ADMINISTRATION.md § 8 quater ; ce document garde le raisonnement.

Écarts entre cette conception et le code :

- Le contrôle de la nouvelle version laisse 5 minutes au premier démarrage, car les migrations d'une grosse base peuvent dépasser 60 secondes ; les 60 secondes ne valent que pour la base une fois le Manager joignable. Trois redémarrages du service concluent à un échec.
- Une demande ne sert qu'une fois : relancer l'unité à la main ne rejoue pas la dernière mise à jour.
- Une unité arrêtée pendant l'installation revient aussi en arrière.
- `/api/v1/health` annonce la version et reste joignable depuis la machine elle-même, quels que soient les réseaux autorisés.
- L'essai réel a eu lieu dans un conteneur systemd jetable, pas encore sur une machine Debian 13.

## Besoin

Une personne qui a déjà installé MonoOps doit voir dans l'interface qu'une nouvelle release est publiée sur GitHub, lire ce qu'elle change et l'installer sans ouvrir de terminal.

Aujourd'hui, elle doit surveiller GitHub elle-même, puis relancer `install.sh` en root.

## Parcours

1. Une fois par jour, le Manager lit la dernière release stable. L'administrateur peut aussi cliquer « Vérifier maintenant ».
2. Si elle est plus récente, le bas de la barre latérale indique « Mise à jour disponible ». Une carte « Version » de la page Configuration donne la version installée, la nouvelle, sa date et ses notes.
3. L'administrateur clique « Mettre à jour » et confirme. La fenêtre annonce la coupure de l'interface et la sauvegarde de la base. Une version majeure demande de saisir son numéro.
4. L'interface suit les étapes : téléchargement, vérification, sauvegarde, installation, redémarrage. Elle supporte la coupure et se recharge dans la nouvelle version.
5. Si la nouvelle version ne démarre pas, la précédente est rétablie avec sa base, et l'interface dit pourquoi.

## Contrainte principale

Le Manager tourne sans privilège, avec un système de fichiers en lecture seule. Il ne peut pas remplacer ses propres fichiers et ne doit pas pouvoir le faire. L'installation passe donc par une unité systemd dédiée, comme les sauvegardes et Grype (SPEC_ADMINISTRATION § 2).

| Partie | Compte | Rôle |
|---|---|---|
| Manager | `monoops` | Lit la dernière release, l'affiche, démarre l'unité par D-Bus, relit son résultat |
| Règle polkit `50-monoops-update.rules` | | Autorise `monoops` au seul verbe `start` sur `monoops-update.service` |
| `monoops-update.service` | `root`, à la demande | Lance `monoops-updater`, sans argument |
| `monoops-updater` (Go, dans la release) | `root` | Télécharge, vérifie, sauvegarde, installe, contrôle, revient en arrière |

`monoops-updater` ne reçoit ni adresse ni commande. Le dépôt et la clé publique sont fixés à la compilation. Le Manager écrit seulement le numéro de version confirmé : s'il diffère de la dernière release, l'opération est refusée. Un Manager compromis pourrait au pire installer une vraie release plus récente.

## Authenticité de la release

`SHA256SUMS` est publié au même endroit que l'archive. Il détecte un téléchargement abîmé, pas une release falsifiée : quelqu'un qui prendrait le contrôle du dépôt deviendrait root sur toutes les machines mises à jour.

**Retenu** : signer `SHA256SUMS` en Ed25519 (`crypto/ed25519`, bibliothèque standard) pendant la release. La clé privée est un secret GitHub Actions protégé par un environnement à approbation manuelle ; la clé publique est compilée dans `monoops-updater`, qui refuse toute release non signée. Le propriétaire génère la paire avec un script fourni et enregistre lui-même le secret.

Limite : un secret GitHub reste exposé si le compte est entièrement compromis. L'approbation manuelle réduit ce risque sans le supprimer.

## Étapes de `monoops-updater`

1. Prendre un verrou ; refuser une version inférieure ou égale à celle installée.
2. Télécharger l'archive, `SHA256SUMS` et sa signature en HTTPS, avec des bornes de taille et de durée.
3. Vérifier la signature, la somme, puis chaque chemin de l'archive.
4. Copier la base (`VACUUM INTO`, déjà utilisé par `backuprunner`), les binaires, l'interface, les unités et les règles dans `/var/lib/monoops-update/previous`.
5. Lancer le `install.sh` contenu dans l'archive vérifiée, avec une nouvelle option qui lui donne les fichiers déjà extraits. L'installation garde ainsi une seule logique.
6. Attendre jusqu'à 60 secondes que `/api/v1/health` annonce la nouvelle version et une base ouverte. `/health` ne suffit pas : il répond même quand la base est inutilisable.
7. En cas d'échec, rétablir les fichiers **et** la base, car les migrations ne se défont pas, puis redémarrer.
8. Écrire le résultat dans un fichier que le Manager peut lire.

## API

| Route | Droit | Rôle |
|---|---|---|
| `GET /api/v1/update` | connecté | Version installée, dernière release, notes, étape en cours, dernier résultat, unité présente ou non |
| `POST /api/v1/update/check` | `admin` | Vérifier maintenant, avec limitation de débit |
| `POST /api/v1/update` | `admin` | Mettre à jour vers la version confirmée |

Refus prévus : mise à jour déjà en cours, sauvegarde ou restauration en cours, unité absente, version changée depuis la confirmation. La demande est inscrite au journal d'audit avant le démarrage. Un jeton d'API ne peut pas la lancer.

Les notes de release s'affichent en texte ; aucun HTML venu de GitHub n'est interprété.

## Réglages

| Réglage | Défaut | Effet |
|---|---|---|
| `update_check_enabled` | `true` | Lecture quotidienne de la dernière release |
| `self_update_enabled` | `true` | Bouton « Mettre à jour » |

Les autres actions privilégiées sont désactivées par défaut. Ici, ce choix obligerait chaque utilisateur à modifier `manager.yaml` avant d'en profiter.

La vérification est une troisième communication sortante, après les notifications et la base de Grype. GitHub voit l'adresse IP du serveur et un nom de client générique, sans version ni nom de machine. Sans accès à Internet, la supervision continue et la carte indique la date de la dernière vérification.

## Installations existantes

Elles n'ont ni l'unité ni la règle. Il faut relancer **une dernière fois** la commande d'installation, qui les ajoute. Ensuite, tout se fait dans l'interface. Tant que l'unité manque, la carte affiche cette commande avec un bouton de copie.

## Lots

1. **Voir** : lecture de la release, carte « Version », signalement dans la barre latérale. Aucun privilège.
2. **Installer** : signature dans le workflow, `monoops-updater`, unité, règle polkit, `install.sh` et désinstallation.
3. **Agir** : bouton, confirmation, suivi, retour en arrière visible, documentation.

## Tests

- Versions, signature absente ou fausse, somme fausse, archive piégée, téléchargement interrompu, nouvelle version qui ne démarre pas, retour en arrière avec la base.
- Droits, audit, refus et reprise de l'affichage après la coupure.
- Essai réel sur une machine Debian 13 jetable avec systemd : les tests automatiques ne remplacent pas root, polkit et un vrai redémarrage.

## Hors périmètre

Installation automatique sans clic, retour volontaire à une ancienne version, versions bêta, mise à jour des paquets du système.
