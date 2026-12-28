# Architecture technique — MonoOps

Version 2.1 — 22 novembre 2026

## 1. Vue logique

```text
Navigateur React / TypeScript
          | HTTPS / REST, même origine
          v
Backend Go
  |-- Delivery HTTP : Chi v5
  |-- Usecases
  |-- Domain et ports
  |-- Collecteur système Linux
  |-- Service de planification et rétention
  |-- Adaptateur Docker : API locale via proxy en liste blanche
  |-- Adaptateur Ent / SQLite
  |-- Adaptateur CrowdSec : LAPI en lecture seule, si une source est configurée
  |-- Adaptateur Suricata : fichier EVE JSON ou port syslog, si une source est configurée
          |
          +---- Unix socket local ---- Docker Engine
          |
          +---- Fichier SQLite local (/var/lib/monoops)
```

Le périmètre est un hôte Linux unique : celui qui exécute le Manager. Aucun collecteur, transport ou modèle n'est conçu pour un hôte distant. Une seule exception, décidée en D-16 (SPEC_ADMINISTRATION.md § 10) : le module Sécurité lit des *événements de sécurité* chez l'outil qui les tient, même sur un autre équipement ; ni métrique, ni agent.

## 2. Stack et responsabilités

| Besoin | Technologie / règle |
|---|---|
| Langage Backend | Go |
| API HTTP | Chi v5 et `net/http` |
| ORM / persistance | Ent / SQLite embarqué (`modernc.org/sqlite`, Go pur) |
| Configuration | Viper |
| Logs | Zap |
| Collecte système | Interfaces Linux locales (`/proc`, `/sys`) et bibliothèques Go adaptées |
| Collecte Docker | Docker Engine API sur socket Unix local, derrière un port d'infrastructure |
| Frontend | React, TypeScript strict, Vite, React Router |
| Styles et composants UI | Tailwind CSS v4, composants React internes |
| Cache serveur UI | TanStack Query |
| Formulaires / validation UI | React Hook Form / Zod |
| Graphiques | Apache ECharts |
| Tests | `testing`, `httptest`, Vitest et React Testing Library |

L'interface est découpée en fichiers chargés à la demande : la page de connexion et la mise en page restent dans le fichier principal, chaque page est chargée à sa première visite (propriété `lazy` de React Router), et ECharts, avec son moteur de rendu `zrender` dans un fichier séparé, seulement quand un graphique s'affiche. Aucun fichier ne dépasse 500 ko après minification.

Chi reste exclusivement dans Delivery/HTTP. Ent reste dans les adaptateurs de persistance. Le domaine ne dépend ni de Chi, ni d'Ent, ni de Docker, ni de SQLite, ni de React.

## 3. Architecture hexagonale

- `domain/` : objets et règles métier pour l'hôte, les conteneurs, les mesures et événements.
- `usecase/` : orchestration des lectures, collectes, historiques et paramètres.
- `ports/` : interfaces minimales pour les collecteurs, repositories et horloge si nécessaire.
- `adapters/` : Linux, API Docker, SQLite/Ent, système de fichiers, `systemd-logind`, `systemd-hostnamed`, `-timedated` et `-localed` (préférences système, D-6) et gestionnaire systemd (D-Bus, en lecture pour ce dernier), journal système (`journalctl`), LAPI de CrowdSec, fichier EVE et syslog de Suricata, coffre de secrets et QR code.
- `delivery/http/` : handlers Chi, DTO, middleware et validation HTTP.
- `cmd/manager/` : composition des dépendances et cycle de vie du processus.
- `cmd/updater/` et `internal/updater/` : `monoops-updater`, programme root lancé par `monoops-update.service` (SPEC_ADMINISTRATION.md § 8 quater). Il partage avec le Manager les paquets `internal/updatejob` (demande et progression échangées par fichiers), `internal/releasesign` (signature) et `internal/adapters/githubrelease`.

Les collecteurs ne sont jamais appelés directement depuis un handler. Le journal système fait exception à la collecte périodique : il est lu à la demande, par `journalctl`, sans copie en base (le journal reste la source) ; la synthèse sur 24 h et la liste des démarrages sont gardées une minute en mémoire. Un planificateur détenu par le Manager lance des cycles périodiques et s'arrête avec son contexte avant la fermeture des ressources.

## 4. Collecte système

Le collecteur système lit localement les compteurs CPU, charge, mémoire, swap, systèmes de fichiers, interfaces, uptime et informations d'OS accessibles. Les différences entre deux échantillons de compteurs permettent de calculer les taux et débits. `/proc`, `/sys` et les bibliothèques Go spécialisées sont privilégiés aux commandes shell répétées.

Les températures sont opportunistes : une source absente ou inaccessible produit une donnée indisponible, jamais une valeur estimée présentée comme réelle. Le collecteur expose ses erreurs et l'heure de dernière réussite.

## 5. Collecte Docker

Un service de découverte interroge périodiquement la liste complète des conteneurs, arrêtés compris, et compare les identifiants/états avec l'état connu. Les nouveaux objets, suppressions, redémarrages et changements d'état sont persistés comme événements. Les statistiques par conteneur proviennent de Docker Engine API (`stats` non-streaming), indépendamment des pages affichées.

Le port applicatif expose seulement les besoins nécessaires, notamment `ListContainers`, `ContainerStats` et `Inventory` (images, volumes et réseaux, avec le nombre de conteneurs qui les utilisent). L'adaptateur encode les appels API Docker et traduit les réponses vers des types métier ; aucun type du SDK Docker ne traverse les ports/usecases. Les changements d'état sont identifiés par réconciliation périodique, pas par un flux d'événements.

Un proxy local en liste blanche est la frontière de sécurité. Il n'expose que les appels GET de liste, inspection, statistiques et fin de journal, plus `start`, `stop` et `restart` d'un conteneur lorsqu'ils sont activés (décision D-5) ; il refuse toute autre route, méthode, tunnel ou changement de daemon. Le journal et les actions passent par les ports `ContainerLogReader` et `ContainerController`, servis par `ContainerUsecase`, qui audite chaque action et la suit dans une goroutine détenue par sa méthode `Run`. Le processus Manager n'accède pas directement au socket rootful. Voir [SECURITY.md](./SECURITY.md).

En cas d'indisponibilité du démon, conserver le dernier inventaire connu comme périmé, marquer la collecte en erreur, puis réessayer avec délai borné. Ne pas supprimer l'état connu parce qu'une requête temporaire a échoué.

## 6. Planification, persistance et ressources

- Les cycles système, découverte Docker, stats Docker, inventaire Docker (chaque minute, gardé en mémoire), moyennes sur 5 minutes (qui convertissent d'abord l'ancien historique, par lots courts) et rétention (horaire) ont des fréquences indépendantes et bornées, chacun dans une goroutine détenue par `MonitoringUsecase.Run`, arrêtée par annulation de contexte avant la fermeture de la base.
- La collecte démarre au lancement du Manager, non à la première requête.
- Une panne ponctuelle d'un sous-système n'empêche pas l'autre collecteur de fonctionner.
- Les insertions de métriques sont groupées ; les requêtes historiques ont des bornes temporelles et un plafond de résultats ; les vues courantes lisent le dernier cycle complet.
- Les services systemd (SPEC_ADMINISTRATION.md § 5.1) sont collectés toutes les 30 s par une goroutine détenue par `ServiceUsecase.Run` et arrêtée avec les autres avant la fermeture de la base : une connexion D-Bus par cycle, 25 s au plus. L'inventaire reste en mémoire avec son statut (`pending`, `ok`, `error`, `unavailable`) ; seul l'ensemble des unités en échec est enregistré (`failed_units`), avec les événements `service.failed` et `service.recovered`. Le détail d'une unité est lu à la demande, avec les 50 dernières entrées de son journal.
- Les alertes (SPEC_ADMINISTRATION.md § 6) sont évaluées toutes les 15 s par une goroutine détenue par `AlertUsecase.Run`, arrêtée avec les autres avant la fermeture de la base ; 10 s au plus par évaluation. Le moteur ne fait aucune requête d'historique : il lit le dernier cycle hôte, le dernier cycle de chaque conteneur (une requête), les conteneurs, l'état des collecteurs et l'inventaire systemd en mémoire. Une fonction pure du domaine (`EvaluateAlerts`) produit les déclenchements et les résolutions, écrits dans une transaction ; le début d'une condition qui n'a pas encore tenu sa durée reste en mémoire. Une source illisible ou périmée gèle les règles qui en dépendent. Les modifications de règles et les évaluations sont sérialisées. Les alertes résolues sont purgées toutes les heures selon la rétention des métriques.
- Les scans de vulnérabilités (module V, SPEC_ADMINISTRATION.md § 8 ter) sont exécutés par une goroutine détenue par `VulnerabilityUsecase.Run`, qui exécute aussi les scans manuels (un seul à la fois, verrou du usecase) : premier scan 2 min après le démarrage s'il n'existe aucun scan réussi, puis à l'intervalle (24 h par défaut, `vulnerability_scan_interval_hours`), nouvel essai unique 15 min après un échec. Un scan : l'adaptateur `packages` lit `os-release` et la base dpkg ou apk, l'adaptateur `vulnscan` écrit l'inventaire au format JSON de Syft, démarre `monoops-vulnscan.service` par D-Bus et attend la fin de son job de démarrage (16 min au plus), puis décode le résultat de Grype ; la fonction pure `MergeScanResult` du domaine calcule les constats nouveaux, retrouvés et disparus, écrits en une transaction. Un scan resté en cours à l'arrêt est marqué `interrupted` ; l'historique est purgé toutes les heures (180 jours).
- Les notifications (phase 4B) sont envoyées par une goroutine détenue par `NotificationUsecase.Run`, arrêtée avant la fermeture de la base. Après chaque évaluation, l'`AlertUsecase` dépose les déclenchements et les résolutions dans une file bornée (1 000), sans jamais attendre. Toutes les 5 s, le répartiteur route les transitions vers les canaux (sévérité, silences), ajoute une fois par minute les renotifications dues, puis envoie en parallèle la file de chaque canal libre (un message par minute et par canal), 10 s au plus par envoi, et attend ces envois avant le tour suivant. Les fonctions de routage, de regroupement, de rédaction des messages et de signature du webhook sont pures (domaine) ; l'adaptateur `notify` porte les six canaux derrière le port `Notifier`. L'état du répartiteur (files, dernier envoi et dernière renotification par canal) est en mémoire ; `alerts.last_notified_at` espace les renotifications après un redémarrage. Les silences terminés sont purgés toutes les heures.
- La dernière release de MonoOps (SPEC_ADMINISTRATION.md § 8 quater) est lue par une goroutine détenue par `UpdateUsecase.Run`, arrêtée avant la fermeture de la base (5 s au plus) : une minute après le démarrage, puis toutes les 24 h, 12 s au plus par lecture, résultat gardé en mémoire. La même goroutine relit toutes les 5 s le fichier de progression de `monoops-updater`, pour inscrire à l'audit le résultat d'une mise à jour, y compris après le redémarrage du Manager.
- Les sources de sécurité (SECURITY_MODULE.md) sont lues par `SecuritySourceUsecase.Run`, arrêté avant la fermeture de la base : une goroutine par source activée, créée, remplacée ou arrêtée à chaque modification, si bien qu'une source en panne n'en gêne pas une autre. Sans source, aucune goroutine de lecture ni requête. Un cycle (60 s par défaut, 30 s à 1 h ; 90 s au plus) lit les 100 dernières alertes créées, puis 1 000 et 5 000 tant qu'aucune n'est déjà connue, et les écrit ensemble : une lecture interrompue ne laisse pas de trou. Les décisions en vigueur sont relues en entier. Après des échecs répétés, l'attente double jusqu'à 5 min. L'adaptateur `crowdsec` n'émet que la connexion et des `GET`, contrôle l'adresse IP au moment de la connexion et borne les réponses (64 Mio) ; la traduction vers le modèle commun y est faite, le reste ne connaît que `SecurityEvent` et `SecurityDecision`. Un autre outil demandera un adaptateur et une source, sans changer les écrans communs, les règles ni le stockage.
- Une source Suricata est suivie en continu, dans la même goroutine par source, par lots de 200 événements par seconde au plus. L'adaptateur `suricata` rend un lot par appel (`Next`), sans rien écrire : le cas d'usage enregistre ensemble les événements, les compteurs et la position. **Fichier** : lu par blocs de 256 Kio toutes les 2 s, 8 Mio au plus par lot, lignes de 1 Mio au plus ; ouvert sous le dossier autorisé avec `os.Root`, retrouvé par inode et empreinte après une rotation. **Syslog** : un port par source, ouvert par le premier appel et fermé, connexions comprises, avant que la goroutine de la source se termine ; 16 connexions, messages de 64 Kio, file de 2 000 événements, le surplus étant compté et abandonné. Le port n'appartient pas au serveur HTTP : aucun message syslog n'atteint l'API.
- L'état des collecteurs est tenu en mémoire par le usecase (`starting`, `ok`, `stale`, `unavailable`) et n'est pas persisté.
- La purge est paginée/par lots afin de limiter la durée de chaque écriture SQLite : la connexion unique est partagée avec les collecteurs et l'API.
- Toute goroutine a un propriétaire, une stratégie d'arrêt et des timeouts.

Les périodes et formules sont définies dans [METRICS_COLLECTION.md](./METRICS_COLLECTION.md). Le modèle de persistance est décrit dans [DATA_MODEL.md](./DATA_MODEL.md).

## 7. API et interface

Le Frontend consomme exclusivement l'API REST de même origine. Il suit la même séparation que le Backend : pages et composants pour l'affichage seul, hooks `use…` pour l'accès aux données et l'orchestration, fonctions pures de `src/lib/` pour les calculs (CODE_RULES.md § 4.3). REST est aussi la source de vérité pour le rafraîchissement périodique des métriques ; aucun WebSocket applicatif n'est requis. TanStack Query gère rafraîchissement, chargement, erreur et fraîcheur.

Les routes, DTO et limites sont décrits dans [API_CONTRACTS.md](./API_CONTRACTS.md). Le navigateur ne reçoit ni identifiants Docker ni accès à la base SQLite.

## 8. Déploiement

### 8.1 Natif

Le Manager est un service natif Debian 13, avec un utilisateur système dédié sans appartenance directe au groupe `docker`, un fichier de configuration protégé, un accès au proxy Docker local et un répertoire d'état `/var/lib/monoops` contenant la base SQLite. Le Frontend compilé est servi par le Manager ou par un serveur local de même origine. L'installation native ne requiert ni Docker Compose ni serveur de base de données.

L'arborescence cible ne comprend qu'un module Backend Go et le Frontend :

```text
monoops/
├── backend/
│   ├── cmd/manager/
│   ├── internal/{domain,usecase,ports,adapters,delivery/http}/
│   ├── ent/schema/
│   ├── migrations/
│   └── go.mod
├── frontend/
├── deployments/systemd/       # Manager et proxy Docker restreint
├── deployments/docker/        # image et fichiers Compose
├── docs/
└── scripts/
```

Le Manager sert le contenu compilé de `frontend/dist` depuis la même origine. Le proxy est socket-activé par systemd ; son unité est séparée du Manager. Voir le [README](../README.md) pour la préparation des comptes, la configuration et l'installation.

### 8.2 Avec Docker

Les mêmes binaires, pris dans l'archive de release, tournent dans une image Debian (`deployments/docker/Dockerfile`). `host_root` (`/` par défaut, `/host` dans l'image) est la seule différence pour le code : c'est la racine de la machine surveillée.

- `cmd/manager` la transmet aux adaptateurs : collecteur système (`HOST_PROC`, `HOST_SYS`… de gopsutil), journal (`journalctl --root=`, groupes lus dans le `etc/group` de la machine), crontabs. Le fuseau horaire vient du `etc/localtime` de la machine, pour que les horaires affichés soient les siens.
- Un volume dont le montage n'est pas visible dans le conteneur est ignoré : sa taille serait celle du volume parent.
- `network_mode: host` et `uts: host` donnent les interfaces et le nom de la machine ; le Manager écoute donc sur le port de la machine, comme en natif.
- `Config.InContainer()` vaut vrai dès que `host_root` n'est pas `/`. Les modules qui démarrent une unité fournie (vulnérabilités, sauvegardes, maintenance) ne sont alors pas créés et leurs routes répondent `503 NOT_IN_CONTAINER` ; aucun travail planifié n'échoue en silence. `UpdateUsecase` annonce les versions sans pouvoir les installer.
- Le proxy Docker est un second conteneur de la même image. Sans systemd, il ouvre lui-même son socket (`MONOOPS_DOCKER_PROXY_LISTEN`) dans un volume partagé avec le Manager.
