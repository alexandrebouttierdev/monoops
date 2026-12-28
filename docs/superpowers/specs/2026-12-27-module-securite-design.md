# Module Sécurité (CrowdSec et Suricata) : audit et architecture

27 décembre 2026. Validée par le propriétaire le même jour, décisions du § 2 comprises. Lot 1 (Docker), lot 2 (socle et CrowdSec) et lot 3 (Suricata) réalisés ; lots 4 et 5 à faire. Ce qui a changé pendant la réalisation est signalé par « Réalisé ».

## 1. Audit

### 1.1 Ce qui existe et sera réutilisé

| Besoin de la mission | Déjà dans MonoOps |
|---|---|
| Notifier par Gotify, avec anti-doublons, débit limité et silences | Moteur d'alertes (`domain/alert.go`, `usecase/alerts.go`) et canaux (`adapters/notify`) : une alerte ouverte par règle et par cible, un message par minute et par canal, renotification réglable |
| Protéger les identifiants | Coffre AES-256-GCM (`adapters/secretbox`) : données associées, secrets jamais renvoyés |
| Appeler un service réseau avec prudence | `adapters/notify` et `githubrelease` : TLS vérifié, délais, réponses bornées, redirections refusées |
| Collecteurs indépendants et arrêtés proprement | Une goroutine détenue par chaque usecase (`Run(ctx)`), attendue à l'arrêt dans `cmd/manager/main.go` |
| Rôles, audit, erreurs, pagination par curseur | `domain/role.go`, `audit_logs`, `delivery/http/cursor.go`, `docs/API_CONTRACTS.md` |
| Widgets et états | `Panel`, `StateBar`, `MonitoringChart`, `Badge`, `EmptyState`, `ErrorState` ; chaque zone du dashboard lit ses données et échoue seule |

La refonte du dashboard est terminée et publiée sur `dev` (`2bb08b9`). Le module s'y ajoute sans modifier ses zones actuelles.

### 1.2 Contraintes du projet

- Architecture hexagonale par couches : `domain`, `usecase`, `ports`, `adapters`, `delivery/http`. L'arborescence `internal/features/security/` de la mission est indicative ; créer une seconde organisation pour un seul module nuirait au reste. Le frontend, lui, est déjà rangé par fonction : `src/features/security/`.
- SQLite avec **une seule connexion** : un flux Suricata non borné ralentirait toute l'application.
- Le Manager n'a aucune capacité : il ne peut pas écouter sur un port inférieur à 1024, donc pas sur le port syslog 514.
- `ProtectSystem=strict` et `ProtectHome=true` : un fichier EVE sous `/var/log` est lisible si ses droits le permettent, un fichier sous `/home` ne l'est jamais.
- Code et commentaires en anglais, documentation et interface en français (`AGENTS.md`). La mission demande des commentaires en français « conformément aux conventions du projet » : c'est la convention du projet qui s'applique.
- `/api/v1/security/policy` existe déjà (politique de connexion). Les nouvelles routes n'entrent pas en collision avec elle.

### 1.3 Faits vérifiés sur CrowdSec

Sources : documentation officielle, spécification et code de la LAPI (branche `master`, versions 1.4.6 et 1.6.0), puis **essai réel le 27 décembre 2026 sur CrowdSec 1.8.3** : attaque SSH simulée, sur un réseau sans accès Internet.

| Fait | Conséquence |
|---|---|
| Une clé **bouncer** ne lit que les décisions (401 sur les alertes). Un compte **machine** ne lit que les alertes (403 sur `/v1/decisions`), mais chaque alerte contient ses décisions | Deux modes de connexion, et l'interface dit ce que chacun permet. En mode machine, les décisions viennent des alertes |
| Un compte machine peut aussi modifier (suppression d'une décision acceptée lors de l'essai) ; **aucun compte en lecture seule n'existe** | La lecture seule vient de MonoOps : son client n'émet que la connexion et des `GET`, un test le vérifie. Le risque est écrit dans la documentation |
| Une alerte **n'a pas de sévérité** | MonoOps ne l'invente pas (§ 4.2) |
| La liste d'alertes est limitée à 100 par défaut, les plus récentes d'abord | Limite toujours explicite, fenêtre découpée si elle est atteinte |
| Un paramètre inconnu renvoie une **erreur 500** ; `origins` est refusé sur `/v1/alerts`, qui attend `origin` | Seuls sont utilisés des paramètres présents depuis la version 1.4.6. Une erreur 500 n'est pas présentée comme une panne de CrowdSec sans lire son message |
| Une seule attaque a produit **4 alertes et 4 décisions pour une seule IP** (quatre scénarios) | Alertes, décisions et IP uniques restent trois nombres distincts (§ 4.4) |
| `duration` est le temps **restant** à l'instant de la lecture ; une décision levée reste dans l'alerte avec `0s` | Terme calculé à la lecture, jamais à partir de la date de l'alerte |
| Une liste vide vaut `[]` pour les alertes et `null` pour les décisions | Les deux sont lus comme « aucun élément » |
| Un redémarrage de CrowdSec invalide la session (401) | Une nouvelle connexion, une seule fois, avant de déclarer une erreur |
| L'image officielle refuse de démarrer sans volume pour ses données et télécharge un analyseur au premier démarrage | À écrire dans le guide Docker |
| Les listes communautaires sont aussi des décisions, souvent des milliers | Exclues du décompte (`include_capi=false`), et l'interface le dit |
| La LAPI écoute par défaut sur `127.0.0.1:8080`, et MonoOps sur `:8080` | **Conflit de port** sur une même machine : à documenter |

### 1.4 Faits vérifiés sur Suricata et OPNsense

Sources : documentation et code, puis **essai réel sur Suricata 7.0.17 et 8.0.9** (images communautaires `jasonish/suricata`) : cinq règles de test, rotation, syslog local. **OPNsense n'a pas été essayé** : ses lignes viennent de sa documentation et de son code.

| Fait | Conséquence |
|---|---|
| La sévérité va de 1 (la plus haute) à 255 ; 1 à 4 sont les valeurs courantes | Table de correspondance (§ 4.2) |
| Une règle sans classe reçoit la sévérité 3 et une catégorie vide | Catégorie absente affichée comme absente |
| Les métadonnées sont des listes : `"signature_severity": ["Critical"]` | Lecture de la première valeur |
| La version 8.0 ajoute `ip_v`, `ts_progress` et `tc_progress`, sans rien retirer | Un champ inconnu est ignoré, jamais une erreur |
| Après le renommage, Suricata **continue d'écrire dans l'ancien fichier** jusqu'au signal HUP ; le nouveau n'existe pas encore | L'ancien fichier reste ouvert et lu jusqu'à l'apparition du nouveau |
| Le mode `syslog` de Suricata écrit dans le syslog **local** | L'envoi à distance passe par rsyslog ou syslog-ng |
| OPNsense n'envoie en syslog que les événements `alert` | DNS, HTTP, TLS et flux y demandent un autre mode |
| OPNsense envoie en UDP, TCP ou TLS, aux formats RFC 3164 ou RFC 5424, un message par ligne | Les deux formats sont acceptés |
| La charge utile, si elle est activée, contient les secrets en clair (un jeton de test y était lisible). L'URL de la requête est toujours présente, paramètres compris | Charge utile retirée et paramètres d'URL masqués avant stockage |

### 1.5 Natif et Docker

**Exigence du propriétaire : MonoOps fonctionne en natif et en Docker.** Avant le lot 1, il n'existait ni image, ni Dockerfile, ni fichier Compose ; le tableau décrit cet état de départ. Lot 1 fait le 27 décembre 2026 (`docs/superpowers/plans/2026-12-27-monoops-en-docker.md`).

Essai du 27 décembre 2026 : le Manager actuel, non modifié, lancé dans un conteneur sans capacité, en lecture seule, avec un utilisateur sans droits et la machine montée en lecture seule. **Il démarre, sert l'interface et accepte la connexion.** Le moteur de conteneurs de ce poste est Kiri, pas Docker Engine : les lignes marquées ¹ sont à refaire sur Docker Engine.

| Module | Constat en conteneur | À faire |
|---|---|---|
| Interface, connexion, API, base | Fonctionne | Image et volume de données |
| Processeur, mémoire, disques, système | Mêmes valeurs qu'en natif | Montages `/proc`, `/sys` et racine, variables `HOST_*` |
| Volumes | 1 trouvé sur 2, mais leur taille est lisible par la racine montée | Lire les montages de la machine et préfixer leurs chemins |
| Réseau | Seulement les interfaces du conteneur, sauf avec le réseau de la machine | `network_mode: host` |
| Nom de la machine | Identifiant du conteneur, même avec le réseau de la machine ¹ | `uts: host` (vérifié) |
| Paquets | 1 646, comme en natif | Racine de la machine configurable |
| Tâches cron | Lues dans le conteneur ; correctes avec la racine de la machine | Racine de la machine configurable |
| Journal | 5 démarrages, comme en natif ; accès annoncé à tort comme partiel | `journalctl` dans l'image, groupe du journal reconnu par son numéro |
| Services systemd, lecture | 296, comme en natif, **si** l'utilisateur existe sur la machine et si AppArmor l'autorise ; refusé avec le profil par défaut ¹ | Profil AppArmor dédié, ou option documentée avec son risque |
| Services, préférences, redémarrage : actions | Non essayé | Règle polkit à installer sur la machine, comme en natif ; désactivé par défaut |
| Conteneurs | Le proxy exige une activation par systemd ; accès au socket refusé sur ce poste ¹ | Écoute directe sur un socket partagé, dans un conteneur séparé |
| Sauvegardes, vulnérabilités | Non essayé ; lancées aujourd'hui par des unités systemd | Conteneurs compagnons exécutant les mêmes programmes, déclenchés par fichier |
| Mise à jour | Le programme ne peut pas remplacer son image | L'interface annonce la version et donne la commande `docker compose pull` puis `up -d` |

Un module qui n'est pas activé dit pourquoi et comment l'activer ; il n'affiche jamais une liste vide.

## 2. Décisions à valider

| N° | Règle actuelle | Proposition |
|---|---|---|
| **D-16** Sources distantes | « Une seule machine, pas d'hôte distant » (`AGENTS.md`, `PRODUCT_SPEC.md` § 1) | MonoOps continue de superviser **une seule machine**. Il accepte en plus des **événements de sécurité** venus d'autres équipements. Pas de métriques distantes, pas d'agent MonoOps |
| **D-17** Docker | « Sans Docker Compose » (`PRODUCT_SPEC.md` § 2) | **Natif et Docker au même rang** : image et Compose officiels livrés en premier, puis chaque lot essayé dans les deux modes. En natif, Compose reste inutile. Le Manager ne tourne en root dans aucun des deux |
| **D-18** Port entrant | Seul le port de l'interface est ouvert | Récepteur syslog **désactivé par défaut** dans `manager.yaml`, puis réglé dans l'interface ; expéditeurs autorisés obligatoires |
| **D-19** Collecteur distant | Aucun | Route d'ingestion HTTP pour des outils existants (Vector, Fluent Bit). Pas de programme MonoOps à installer ailleurs |

## 3. Architecture

```text
CrowdSec LAPI   <-- GET -- adapters/crowdsec ---+
Fichier EVE     <-- lit -- adapters/evefile ----+                          +-> security_events
Syslog TCP/UDP/TLS ------> adapters/syslogin ---+-> SecurityIngestUsecase -+-> security_event_counts
Vector, Fluent Bit --POST /security/ingest------+   valide, normalise,     +-> security_decisions
                                                    dédoublonne, borne
                                                              |
                         API /api/v1/security/* <-- SecurityUsecase --> moteur d'alertes --> Gotify
```

- Une **source** est une connexion configurée. Elle a son type, son état, sa goroutine et ses limites. Plusieurs sources du même type sont possibles, 20 au total.
- Un superviseur (`SecuritySourcesUsecase.Run`) démarre, redémarre et arrête chaque source. Une source en panne ou désactivée n'affecte pas les autres. Sans source, il n'y a ni goroutine, ni port ouvert, ni requête.
- Ajouter Wazuh ou Falco plus tard demandera un adaptateur et une fonction de normalisation, sans changer le reste.
- **Aucune dépendance nouvelle** : la bibliothèque standard de Go suffit.

### 3.1 CrowdSec

- `POST /v1/watchers/login`, puis `GET /v1/alerts`. Session d'une heure renouvelée avant son terme. En mode bouncer : `GET /v1/decisions` seulement. Une réponse 401 provoque une seule reconnexion.
- Toutes les 60 s par défaut (30 s à 1 h). La fenêtre recouvre la précédente de 5 min, les doublons sont écartés.
  **Réalisé autrement** : `since` filtre sur la date de *début* de l'activité ; une attaque lente, commencée avant la fenêtre, n'aurait jamais été lue. MonoOps lit donc les dernières alertes *créées* (100, puis 1 000 et 5 000 tant qu'aucune n'est connue) et écarte les doublons.
- **Réalisé en plus** : une seule source par LAPI. L'essai réel a montré que deux sources sur le même CrowdSec comptaient chaque décision deux fois.
- Les décisions actives sont relues en entier à chaque cycle : `has_active_decision=true` en mode machine, `/v1/decisions` en mode bouncer. Une décision disparue avant son terme est notée « levée », sinon « expirée ».
- « Tester » vérifie séparément l'adresse, le certificat, l'authentification et la lecture, et nomme l'étape en échec.

### 3.2 Suricata par fichier EVE

- Le fichier est choisi dans l'interface, à l'intérieur des répertoires de `security_eve_directories` (`manager.yaml`, donc réservé à root). Un lien symbolique qui en sort est refusé.
- Lecture par blocs, lignes de 1 Mio au plus (OPNsense peut y joindre 100 Ko de charge utile, encodée deux fois). La position est enregistrée **dans la même transaction** que les événements : pas de perte ni de doublon au redémarrage.
- Rotation par renommage (l'ancien fichier est suivi jusqu'à l'apparition du nouveau) et par troncature. Une nouvelle source commence à la fin du fichier.
- **Réalisé en plus** : la même lecture suit un fichier renommé pendant un arrêt de MonoOps, reconnu à son inode et à l'empreinte de son début.

### 3.3 Suricata par syslog

- Un port par source, 1024 au minimum. TLS recommandé, avec certificat client en option ; TCP et UDP possibles. UDP peut perdre et tronquer des messages : l'interface le dit.
- Syslog n'authentifie pas l'expéditeur. La liste des adresses autorisées est donc obligatoire, et le certificat client est la seule vraie authentification.
- 64 Kio par message, 16 connexions par source, délais d'inactivité. Un message illisible est compté, jamais conservé.
- **Réalisé autrement** : une connexion silencieuse n'est pas fermée, car une sonde peut n'avoir rien à dire pendant des heures et l'expéditeur perdrait son message suivant ; les connexions mortes sont trouvées par TCP. La réception est fermée tant que `security_syslog_enabled` n'est pas vrai.
- **Réalisé en plus** : MonoOps peut créer le certificat qu'il présente, avec le nom que l'expéditeur vérifiera.

### 3.4 Suricata par collecteur HTTP

- `POST /api/v1/security/ingest/{sourceID}`, JSON par lignes, 1 Mio au plus, jeton propre à la source. Ce jeton est affiché une seule fois, stocké haché, et n'ouvre aucune autre route.

## 4. Données

### 4.1 Tables (migration additive)

| Table | Contenu |
|---|---|
| `security_sources` | Type, nom, réglages, secrets scellés, position de lecture, dernier succès, dernière erreur |
| `security_events` | Événement normalisé : source, type, catégorie, sévérité, titre, IP et ports, protocole, signature ou scénario, action, date de l'événement, date de réception, JSON d'origine (16 Kio au plus, sans charge utile) |
| `security_event_counts` | Nombre d'événements par tranche de 5 min, source et sévérité, pour les courbes |
| `security_decisions` | Décisions CrowdSec : type, portée, valeur, origine, scénario, début, terme, fin constatée |

Dédoublonnage par index unique sur la source et une clé : identifiant et date de l'alerte pour CrowdSec, empreinte SHA-256 de la ligne pour Suricata. Une valeur absente reste nulle.

### 4.2 Sévérité

| MonoOps | Suricata |
|---|---|
| Critique | Métadonnée `signature_severity: Critical` de la règle |
| Élevée | Sévérité 1 |
| Moyenne | Sévérité 2 |
| Faible | Sévérité 3 |
| Information | Sévérité 4 et plus |

La valeur d'origine reste affichée. **CrowdSec n'en fournit pas** : ses alertes portent « Sans sévérité » et ont leur propre compteur. Pour qu'un scénario déclenche une notification critique, l'administrateur crée une règle d'alerte et choisit lui-même le niveau.

### 4.3 Volume

- Rétention de 30 jours, réglable, et 100 000 événements au plus : la première limite atteinte s'applique. **Réalisé en plus** : 50 000 relevés du trafic, avec leur propre limite, pour qu'ils ne chassent pas les alertes. Taille attendue de 100 à 200 Mo au maximum, **estimation à mesurer**.
- 200 événements par seconde et par source, écrits par lots. Au-delà, les événements sont comptés et l'interface affiche combien n'ont pas été conservés.
- Seul le type `alert` est activé par défaut. `anomaly`, `dns`, `http`, `tls`, `flow` et `stats` s'activent source par source, avec un avertissement sur le volume.

### 4.4 Ce qui est compté

Alertes, décisions et adresses IP uniques sont trois nombres distincts, jamais additionnés. La vue commune donne le total des événements **avec sa répartition par source**, et précise que deux outils peuvent signaler le même incident. Aucune corrélation n'est prétendue.

## 5. API

Tout est sous `/api/v1/security`, documenté dans `API_CONTRACTS.md`.

| Route | Droit |
|---|---|
| `GET /overview`, `/crowdsec`, `/suricata` (`?window=24h`) | Tout compte |
| `GET /events` (filtres, recherche, curseur), `GET /events/{id}` | Tout compte ; JSON d'origine pour `operator` et `admin` |
| `GET /decisions` | Tout compte |
| `GET /sources` | Tout compte, sans adresse ni secret pour les non-administrateurs |
| `POST /sources`, `PUT` et `DELETE /sources/{id}`, `POST /sources/{id}/test` | `admin` (`security:manage`), audité |
| `POST /ingest/{sourceID}` | Jeton de la source |

Un jeton d'API reçoit la nouvelle portée `security:read`. Le dashboard lit `GET /overview` : une route `/dashboard/security` ferait double emploi.

## 6. Interface

**Navigation** : groupe « Sécurité » avec Synthèse, Événements et Sources. CrowdSec et Suricata apparaissent quand une source de ce type existe.

**Dashboard** : une section « Sécurité » après les conteneurs, absente sans source.

| Sources configurées | Contenu |
|---|---|
| Aucune | Rien : le dashboard est identique à aujourd'hui |
| CrowdSec | Alertes et nouvelles alertes, décisions actives, IP uniques, scénarios fréquents, dernières détections |
| Suricata | Alertes par sévérité, signatures et catégories fréquentes, IP les plus présentes, dernières détections |
| Les deux | Courbe commune par source, derniers événements graves, puis les deux blocs |

Chaque bloc distingue : première collecte en cours, à jour, aucune détection sur la période, données anciennes (datées), source injoignable (dernières valeurs grisées), erreur. « Aucune détection » n'est affiché que si la collecte a réussi.

Les maquettes seront faites avec Claude Design, avec les composants et les couleurs de `DESIGN.md`, avant le code de l'interface.

## 7. Alertes et Gotify

Deux types de règles s'ajoutent au moteur existant :

- `security_source` : une source en erreur depuis N minutes. Une règle par défaut, active, 10 min.
- `security_events` : au moins N événements en M minutes, filtrés par source, sévérité, signature ou scénario. Fournie **désactivée** : une machine exposée à Internet reçoit des alertes en continu.

Gotify et les autres canaux, les silences et la limitation de débit s'appliquent sans changement.

## 8. Sécurité

- **Requêtes vers des services internes (SSRF)** : seul un administrateur configure une adresse. Chemins fixes, aucune redirection, réponse jamais renvoyée au navigateur. L'adresse IP est contrôlée **au moment de la connexion** : adresses de lien local (dont les métadonnées des hébergeurs), de multidiffusion et non spécifiées refusées. Les adresses privées sont permises, une LAPI étant presque toujours sur le réseau local.
- **TLS** : certificat toujours vérifié ; une autorité privée peut être fournie. HTTP en clair accepté sur la machine elle-même, et ailleurs après une confirmation explicite, car le mot de passe circule alors en clair.
- **Secrets** : scellés dans le coffre, liés à leur source, jamais journalisés. Changer l'adresse d'une source oblige à ressaisir son secret.
- **Contenu hostile** : signatures, URL et noms d'hôtes viennent d'attaquants. Ils sont bornés, nettoyés des caractères de contrôle et affichés en texte.
- **Aucune action** de bannissement ni de débannissement.

## 9. Lots de réalisation

Chaque lot contient code, tests, interface et documentation, passe `scripts/verify.sh` et peut être publié seul.

| Lot | Contenu |
|---|---|
| 0 | Maquettes Claude Design des pages et de la section du dashboard, à valider |
| 1 | **MonoOps en Docker** : image, Compose, racine de la machine, volumes, nom, cron, paquets, journal, services en lecture, proxy des conteneurs |
| 2 | Socle (sources, événements, API, règles d'alerte) et **CrowdSec**, pages et widgets |
| 3 | **Suricata** par fichier EVE et par syslog, pages, widgets, vue commune, guide OPNsense |
| 4 | Ingestion HTTP pour les collecteurs distants |
| 5 | **Docker, suite** : sauvegardes et vulnérabilités par conteneurs compagnons, actions sur les services |

Les lots 0 et 1 sont indépendants. À partir du lot 2, « fait » veut dire essayé en natif **et** en Docker.

Une installation existante ne change pas tant qu'aucune source n'est ajoutée.

## 10. Vérification

- Tests unitaires et `-race` : analyse EVE et syslog (avec fuzzing), normalisation, rotation et reprise, doublons, délais, coupures réseau, arrêt des collecteurs, droits, états du dashboard.
- Essais réels de chaque lot avec CrowdSec 1.8.3 et Suricata 7.0 et 8.0, dans des conteneurs jetables sur un réseau sans accès Internet. Les réponses capturées le 27 décembre 2026 servent de base aux données de test.
- **Chaque lot est essayé en natif et en Docker.** La matrice de compatibilité n'indique « testé » que pour ce qui l'a été, avec la version.
- Un vrai OPNsense n'est pas disponible dans l'environnement de développement : le guide sera marqué « non testé sur OPNsense » jusqu'à un essai par un utilisateur.
- Le lot 1 sera aussi essayé sur Docker Engine standard (l'intégration continue GitHub en fournit un), car ce poste utilise Kiri.

## 11. Hors périmètre

Blocage automatique, corrélation d'incidents, géolocalisation, gestion des règles Suricata ou des scénarios CrowdSec, Wazuh et Falco, supervision d'autres machines.
