# Spécification produit — MonoOps

Version 2.1 — 22 novembre 2026

## 1. Objectif et périmètre

MonoOps est une application auto-hébergée de supervision d'une seule machine Linux de production, hébergée sur place ou chez un hébergeur : la machine sur laquelle le Manager est installé. Cette limite est définitive ; le produit n'est pas destiné à superviser des hôtes supplémentaires.

Le Backend Go collecte directement les données système et découvre les conteneurs Docker locaux. L'application conserve les historiques dans un fichier SQLite local et les présente dans une interface web locale. Le fonctionnement normal ne dépend d'aucun compte cloud ou service SaaS.

## 2. Déploiement cible

- Debian 13, installation native et services gérés par systemd.
- Backend Go, API REST Chi v5, Ent et SQLite embarqué (fichier unique, aucun serveur de base de données).
- Collecte système exécutée localement par le Backend.
- Découverte et statistiques Docker via l'API du démon local, au travers d'un adaptateur restreint.
- Frontend React/TypeScript/Vite avec Tailwind CSS, servi sur la même origine que l'API en production.
- Base SQLite locale au Manager ; aucun accès direct depuis le navigateur.

L'installation doit rester légère : un binaire, un fichier de base et le proxy Docker, sans service de base de données séparé. Elle se fait en natif (systemd) ou avec Docker Compose, au même rang (décision D-17) : la supervision est la même, et l'interface dit ce qu'une installation Docker n'a pas encore.

## 3. Fonctionnalités

### Tableau de bord
- État général de la machine, déduit de l'accès au Manager, des collecteurs, des alertes ouvertes, des conteneurs et des ressources au niveau critique sans règle d'alerte ; âge des données toujours visible.
- Ressources CPU, mémoire, swap, stockage, réseau et températures réellement disponibles. Les jauges montrent les seuils des règles d'alerte activées ; sans règle, les repères 80 et 90 %.
- Historique du processeur, de la mémoire, du réseau et des volumes, sur les seules périodes que la rétention couvre (15 min à 7 j).
- États des conteneurs Docker : répartition par état, puis chaque conteneur, ceux à vérifier (redémarrage en cours, pause, hors service, contrôle de santé en échec) en premier.
- Activité des 24 dernières heures (alertes et événements), services systemd en échec, synthèse des vulnérabilités.
- Section « Sécurité » si une source de sécurité est configurée : alertes, décisions, adresses et scénarios fréquents, source en panne signalée avec la date de ses derniers nombres. Absente sinon.
- Images Snap (`/dev/loop*` montées sous `/snap`), en lecture seule et toujours pleines, exclues des totaux de stockage du tableau de bord ; leur nombre est indiqué et la page Stockage les liste.
- Signaler explicitement les données indisponibles ou périmées ; aucune valeur fictive.

### Machine
- Identité, distribution Linux, version, noyau, démarrage et uptime.
- Historique des ressources système et interfaces réseau.
- Détails des systèmes de fichiers et capteurs effectivement accessibles.
- État du collecteur et dernière collecte réussie.

### Docker
- Découverte automatique et continue de tous les conteneurs locaux, y compris les conteneurs arrêtés.
- Liste, détail, état, configuration d'image, ports, réseaux et volumes observables.
- Métriques courantes et historiques indépendantes pour chaque conteneur.
- Historique des créations, suppressions, redémarrages et changements d'état.
- Fin du journal de chaque conteneur (stdout et stderr), en lecture seule, sans suivi continu (décision D-5).
- Démarrage, arrêt et redémarrage d'un conteneur, désactivés par défaut, réservés aux `operator` et `admin` (décision D-5). Aucune création, suppression, exec, `kill`, `pause`, nettoyage ni autre administration Docker.

### Sécurité (module optionnel)
- Lecture des alertes et des décisions de CrowdSec par sa LAPI, sur la machine ou ailleurs, avec un compte Machine ou une clé Bouncer (guide : [SECURITY_MODULE.md](./SECURITY_MODULE.md)).
- Lecture des alertes de Suricata par son fichier EVE JSON sur la machine, ou reçues par syslog d'un pare-feu ou d'une autre machine ; relevés du trafic (DNS, HTTP, TLS, flux, anomalies) sur demande, comptés à part.
- Synthèse, événements filtrables, pages CrowdSec et Suricata, gestion des sources par un administrateur avec test par étapes.
- Lecture seule : aucun bannissement, débannissement ni réglage de l'outil.
- Deux types de règles d'alerte (source injoignable, événements nombreux) ; aucun événement n'est notifié un par un.
- Une donnée inconnue est dite inconnue, jamais zéro ; alertes, décisions et adresses ne sont pas additionnées ; aucune corrélation n'est annoncée ; aucune sévérité n'est inventée.

### Historique, événements et paramètres
- Séries historiques brutes ou agrégées (1 min, 5 min, 1 h) avec bornes temporelles contrôlées.
- Événements de changements d'état Docker et d'unités systemd en échec ou rétablies ; le statut des collecteurs est exposé par la santé et les paramètres.
- Nom de la machine, fuseau horaire et langue système lisibles par tous et modifiables par un administrateur, désactivés par défaut (décision D-6).
- Journal systemd de la machine en lecture seule (filtres, recherche, suivi en direct, synthèse sur 24 h, export), champs sensibles masqués.
- Services, timers et sockets systemd en lecture seule (D-Bus) : inventaire, compteurs, filtres, détail d'une unité avec l'extrait de son journal, événements `service.failed` et `service.recovered`.
- Authentification locale, session, changement du mot de passe administrateur.
- Paramètres locaux de fréquence de collecte (configuration du service) et rétention réglable depuis l'interface : 7 jours par défaut, de 1 à 365 jours, effet immédiat, modification tracée dans le journal d'audit.

### Modules d'administration (v3, livrés)

Utilisateurs et accès, journaux système, services système, alertes et notifications, sauvegardes restic, tâches planifiées, redémarrage et extinction de la machine (module M, désactivé par défaut) : voir [SPEC_ADMINISTRATION.md](./SPEC_ADMINISTRATION.md), qui fixe aussi les interdits (aucun terminal, shell ni SSH ; utilisateurs propres au Manager ; aucune exécution de code arbitraire) et le modèle de privilèges. Les applications PaaS restent gérées par Coolify et sont reportées à une version ultérieure.

## 4. Sécurité et limites

- Authentification locale par identifiant et mot de passe, second facteur (application TOTP, passkey ou clé FIDO2, code de secours) si le compte en a un.
- Pas de communication de collecte entre machines, sauf la lecture d'événements de sécurité chez un outil configuré par un administrateur (décision D-16).
- Pas d'exécution de commandes arbitraires sur l'hôte ou dans les conteneurs.
- Le navigateur ne reçoit jamais accès au socket Docker ou à son proxy.
- L'API du Manager expose uniquement des DTO de consultation et d'authentification.
- Les données sensibles présentes dans les métadonnées Docker, notamment les variables d'environnement, ne sont pas publiées.

L'accès Docker est une capacité privilégiée de l'hôte. La solution cible est un proxy local en liste blanche de routes de lecture, dont le risque et les limites sont décrits dans [SECURITY.md](./SECURITY.md).

## 5. Exigences non fonctionnelles

- Collecte indépendante des requêtes HTTP et de la connexion d'un utilisateur.
- Tâches d'arrière-plan bornées, annulables à l'arrêt et sans goroutine orpheline.
- Résilience aux indisponibilités temporaires de Docker, du stockage et des capteurs.
- Conservation limitée des séries brutes, purge par lots et limites de requêtes.
- Historique consultable sans chargement non borné en mémoire.
- Migrations SQLite versionnées et sauvegarde/restauration documentées.
- Empreinte mémoire faible, adaptée à un serveur modeste.
- Interfaces responsive avec thèmes sombre et clair.

## 6. État de l'implémentation v2.1

Présent dans le dépôt : module Backend unique, authentification locale (compte initial `admin` / `admin` à changer), collecte système/Docker, API REST protégée, persistance Ent/SQLite, proxy Docker Unix filtré, interface Web et unités systemd. Le contrat exact de chaque route est API_CONTRACTS.md ; le calcul de chaque métrique est METRICS_COLLECTION.md.

Limites connues, à ne pas présenter comme fonctionnelles :

- Modules d'administration (SPEC_ADMINISTRATION.md) : sont livrés les comptes multiples et les rôles (phase 1A), les sessions, le verrouillage, la politique de sécurité et le journal d'audit consultable (phase 1B), la double authentification par application TOTP et codes de secours avec son coffre de secrets (phase 1C), la lecture du journal système (phase 2, module J), la consultation des services système (phase 3, module S en lecture) et leurs actions en liste blanche (phase 5 : démarrer, arrêter, redémarrer, recharger, exécuter un timer, « Redémarrer » depuis une alerte, règle polkit générée), les alertes et leurs notifications (phase 4 : règles, cycle de vie, acquittement, indicateurs, silences, canaux Telegram, Discord, Gotify, ntfy, SMTP et webhook signé, regroupement et renotification), les sauvegardes restic (phase 6 : dépôt local, rest-server, S3 ou SFTP avec la clé SSH propre au Manager et la clé d'hôte épinglée, sauvegardes manuelles et planifiées, historique, instantanés, rétention, vérification, restauration en quarantaine ou, après simulation, à l'emplacement d'origine (D-2), catalogue de tâches de maintenance planifiées (D-1 : nettoyage du journal), archive téléchargeable (D-2), copie cohérente de bases SQLite (D-3), rattachement d'un dépôt existant, diff entre instantanés, copie vers un dépôt de copie), les vulnérabilités des paquets système (module V : Grype dans l'unité dédiée `monoops-vulnscan.service`, scans planifiés et manuels, onglet de la page Machine avec la marche à suivre pour corriger, synthèse du tableau de bord, règle d'alerte ; Debian, Ubuntu, Alpine et distributions RPM à base SQLite) les jetons d'API en lecture, puis avec des portées d'action (décision D-4) (phase 8A), les passkeys et clés FIDO2 comme second facteur (phase 8B) et, si la politique l'autorise, la connexion par passkey seule (décision D-14), les tâches planifiées en lecture seule (phase 7 : crontabs du système, scripts run-parts, timers, dernières exécutions, inspecteur d'expression) ainsi que le redémarrage et l'extinction de la machine (module M, désactivé par défaut). Aucune entrée de navigation ne reste « à venir ».
- Aucun journal de conteneur.
- Le passage de PostgreSQL à SQLite ne migre pas les données existantes.
- Installation avec Docker : sauvegardes, vulnérabilités, tâches de maintenance et actions sur les services absentes, faute d'unités systemd fournies ; mise à jour annoncée, à lancer sur la machine ; services systemd visibles avec `compose.systemd.yaml` seulement. Docker rootless, Podman et SELinux non essayés.
- Module Sécurité : la réception HTTP pour un collecteur distant est prévue, pas livrée. Essayé avec CrowdSec 1.8.3 et Suricata 7.0.17 et 8.0.9 ; la réception syslog n'a pas été essayée avec un vrai OPNsense, rsyslog ni syslog-ng (SECURITY_MODULE.md § 8).
- La mise à jour de MonoOps depuis l'interface (SPEC_ADMINISTRATION.md § 8 quater) n'installe que la dernière release signée, sur un clic ; pas d'installation automatique, de version bêta ni de retour volontaire à une ancienne version.

## 7. Décisions produit

Tranchées le 22 novembre 2026 :

1. **Volume de stockage** : rétention par défaut ramenée à 7 jours et réglable par l'utilisateur dans l'interface. Depuis le 26 novembre 2026, les mesures brutes sont gardées 24 h et l'historique au-delà est fait de moyennes sur 5 minutes stockées, dans un format compact (≈ 46 Mo pour 7 jours au lieu de ≈ 2 Go, METRICS_COLLECTION.md § 4).
2. **Agrégation des historiques** : livrée (API_CONTRACTS.md § 5.3).
3. **Entrées « à venir »** : spécifiées dans SPEC_ADMINISTRATION.md ; « Applications PaaS » retirée (Coolify).

Ouvertes : voir SPEC_ADMINISTRATION.md § 10.

## 8. Historique

- 28 décembre 2026 : module Sécurité, avec CrowdSec puis Suricata (décision D-16).
- 27 décembre 2026 : installation avec Docker, au même rang que l'installation native (décision D-17).
- 27 décembre 2026 : lecture de la dernière release de MonoOps et mise à jour depuis l'interface, avec releases signées (décision D-15).
- 2.3 — 23 novembre 2026 : sessions consultables et révocables, expiration par inactivité, verrouillage de compte, réseaux autorisés, journal d'audit consultable et exportable, audit des refus (phase 1B) ; réinitialisation de mot de passe par un administrateur et changement imposé du mot de passe par défaut ; coffre de secrets, double authentification TOTP, codes de secours et second facteur exigible des administrateurs (phase 1C) ; lecture du journal système par `journalctl` (phase 2) ; services système en lecture par D-Bus et événements d'échec des unités (phase 3).
- 2.2 — 23 novembre 2026 : comptes multiples, rôles `viewer` / `operator` / `admin`, mot de passe initial à changer, rétention réservée aux administrateurs (phase 1A des modules d'administration) ; redémarrage et extinction de la machine par logind et polkit, réservés aux administrateurs et désactivés par défaut (module M).
- 2.1 — 22 novembre 2026 : stockage SQLite embarqué, compte initial `admin` / `admin`, contrats API exacts, état `stale`, vues courantes sur le dernier cycle complet, purge horaire, agrégation des historiques et filtre par label, rétention réglable (7 jours par défaut), spécification des modules d'administration v3.
- 2.0 — 21 novembre 2026 : périmètre mono-machine, abandon de l'Agent distant.
