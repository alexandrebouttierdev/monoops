# Module Sécurité — guide

MonoOps lit ce que vos outils de sécurité ont détecté et l'affiche à côté de l'état de la machine. Il **ne bloque rien, ne débannit rien et ne modifie aucun réglage** de ces outils.

| Outil | État |
|---|---|
| CrowdSec, par sa LAPI | Livré |
| Suricata (fichier EVE, syslog) | Prévu, pas encore livré |

Sans source configurée, rien ne change : le tableau de bord est le même, MonoOps n'ouvre aucun port et n'émet aucune requête vers ces outils.

Références : routes et champs exacts dans [API_CONTRACTS.md](./API_CONTRACTS.md) § 4.15, tables dans [DATA_MODEL.md](./DATA_MODEL.md), risques dans [SECURITY.md](./SECURITY.md).

## 1. Connecter CrowdSec

### 1.1 Choisir l'accès

CrowdSec distingue deux sortes d'identifiants. Une clé Bouncer n'est pas un accès général aux alertes.

| | Compte Machine (conseillé) | Clé Bouncer |
|---|---|---|
| Alertes, scénarios, adresses détectées | oui | **non** : l'interface les dit inconnues, jamais à zéro |
| Décisions en vigueur, levées, expirées | oui, lues dans les alertes | oui |
| Règle d'alerte « événements nombreux » | oui | non |
| Droit d'écrire dans CrowdSec | **oui**, MonoOps ne s'en sert pas | non |

CrowdSec n'a pas de compte Machine limité à la lecture. Celui de MonoOps pourrait donc lever une décision s'il était volé. MonoOps n'émet que la connexion (`POST /v1/watchers/login`) et des lectures (`GET`), ce qu'un test vérifie. Si ce risque ne vous convient pas, utilisez une clé Bouncer.

### 1.2 Créer l'identifiant

Sur la machine qui héberge la LAPI. Avec CrowdSec en conteneur, ajouter `docker exec <conteneur>` devant `cscli`, sans `sudo`.

Compte Machine :

```bash
sudo cscli machines add monoops --auto -f -
```

> **`-f -` est indispensable.** Sans lui, `cscli` écrit le nouveau compte dans `/etc/crowdsec/local_api_credentials.yaml`, à la place de celui dont CrowdSec se sert sur cette machine. Avec lui, l'identifiant et le mot de passe s'affichent seulement, sur la sortie d'erreur.

Clé Bouncer :

```bash
sudo cscli bouncers add monoops
```

Créez un identifiant réservé à MonoOps : il se supprime sans gêner le reste (`cscli machines delete monoops`, `cscli bouncers delete monoops`).

### 1.3 Ajouter la source

« Sécurité » › « Sources » › « Ajouter une source », avec un compte `admin`. **Tester** vérifie dans l'ordre l'adresse, le certificat, l'authentification et la lecture, et nomme l'étape qui échoue. Un test n'enregistre aucun réglage.

| Champ | Valeur |
|---|---|
| Nom | Libre, 1 à 100 octets |
| Adresse de la LAPI | `http://127.0.0.1:8080` sur la même machine, `https://crowdsec.example:8080` ailleurs |
| Identifiant et mot de passe, ou clé Bouncer | Ceux du § 1.2 |
| Lecture toutes les | 30 à 3 600 secondes, 60 par défaut |
| Certificat de l'autorité | Facultatif : au format PEM, pour une autorité privée |

- **Conflit de port** : la LAPI écoute par défaut sur `127.0.0.1:8080` et MonoOps sur `:8080`. Sur une même machine, changer l'un des deux : `MONOOPS_HTTP_ADDRESS` pour MonoOps, `listen_uri` dans la configuration de CrowdSec.
- **HTTP en clair** : accepté sans question vers la machine elle-même. Vers une autre machine, il faut le confirmer, car le mot de passe ou la clé circule alors en clair. Préférez HTTPS.
- **Certificat** : toujours vérifié. Il n'existe pas d'option pour l'ignorer ; pour une autorité privée, coller son certificat.
- **Une seule source par LAPI** : deux sources sur la même adresse compteraient chaque détection deux fois. La seconde est refusée. MonoOps compare les adresses saisies : il ne devine pas que deux noms différents mènent à la même LAPI.
- **Changer l'adresse, l'identifiant, le type d'accès ou l'autorité** oblige à ressaisir le secret : il n'est jamais envoyé à une nouvelle destination sans vous.
- 20 sources au plus.

### 1.4 Natif et Docker

Les réglages sont les mêmes. Avec le [Compose fourni](../README.md#installer-avec-docker), le Manager utilise le réseau de la machine : `127.0.0.1` désigne donc bien la machine, pas le conteneur.

| Où est CrowdSec | Adresse à saisir |
|---|---|
| Installé sur la même machine que MonoOps | `http://127.0.0.1:<port>` |
| En conteneur sur la même machine | Publier le port de la LAPI sur la machine seulement (`127.0.0.1:<port>:8080`), puis `http://127.0.0.1:<port>`. Le nom du conteneur n'est pas connu du Manager |
| Sur une autre machine | `https://…`, port ouvert à la seule adresse de MonoOps |

N'exposez jamais la LAPI sur Internet pour la relier à MonoOps.

Les secrets sont scellés par la clé du coffre. L'installation native la crée ; avec Docker, c'est le fichier `monoops-secrets-key` de l'installation. Sans elle, l'interface le signale et aucune source ne peut être ajoutée.

## 2. Ce que montre MonoOps

| Page | Contenu |
|---|---|
| Synthèse | Événements par heure ou par jour et par source, derniers événements, état des sources, résumé CrowdSec, sur 24 h, 7 jours ou 30 jours |
| Événements | Liste filtrée par sévérité, période et texte (scénario, adresse, pays, opérateur), détail d'un événement |
| CrowdSec | Alertes, décisions en vigueur, adresses, scénarios fréquents ; présente quand une source CrowdSec existe |
| Sources | Ajout, test, modification, désactivation, suppression, conservation |
| Tableau de bord | Section « Sécurité », absente sans source |

Comment lire ces nombres :

- **Alertes, décisions et adresses sont trois nombres différents**, jamais additionnés : une seule attaque peut produire plusieurs alertes et plusieurs décisions pour une même adresse.
- **« Sans sévérité »** n'est pas une sévérité faible : CrowdSec n'en donne pas et MonoOps ne l'invente pas.
- **Inconnu n'est pas zéro** : une source jamais lue, ou connectée par une clé Bouncer, n'affiche pas « 0 alerte ».
- **Source en panne** : ses derniers nombres restent affichés, avec la date de la dernière lecture réussie.
- **Décision levée** : elle a disparu de CrowdSec avant son terme. **Expirée** : elle l'a atteint.
- **Listes communautaires** (origines `CAPI` et `lists`) : non comptées. Ce sont souvent des milliers d'adresses qui n'ont jamais visité la machine.
- **Alertes simulées** : gardées et signalées comme telles ; leurs décisions, que CrowdSec n'applique pas, ne sont pas comptées.
- MonoOps ne relie pas entre eux les événements de sources différentes.

## 3. Droits

| | `viewer` | `operator` | `admin` |
|---|---|---|---|
| Synthèse, événements, décisions, état des sources | oui | oui | oui |
| JSON d'origine d'un événement | non | oui | oui |
| Adresse et identifiant d'une source | non | non | oui |
| Ajouter, tester, modifier, supprimer, régler la conservation | non | non | oui, inscrit au journal d'audit |

Un mot de passe ou une clé n'est jamais renvoyé, même à un administrateur. Un jeton d'API de portée `security:read` lit les mêmes données qu'un `viewer`.

## 4. Alertes et notifications

**Aucun événement n'est envoyé un par un** vers Gotify, Telegram ou un autre canal. Une notification vient toujours d'une règle, avec les silences, le regroupement et la limite d'un message par minute et par canal des autres alertes.

| Règle fournie | État | Condition |
|---|---|---|
| Source de sécurité injoignable | Active | Une source activée est en erreur depuis 10 minutes |
| Événements de sécurité nombreux | **Désactivée** | 20 événements ou plus en 15 minutes |

La seconde est désactivée parce qu'une machine exposée à Internet est attaquée toute la journée. Activez-la dans « Alertes » › « Règles » avec un seuil adapté, ou créez une règle plus précise : une source, un texte contenu dans le scénario (`ssh-bf` par exemple), un nombre et une période de 5 minutes à 24 heures. Un filtre par sévérité ne retient aucun événement de CrowdSec, qui n'en donne pas.

Une règle « événements nombreux » attend qu'une source réponde : une panne n'est pas prise pour un retour au calme.

## 5. Données gardées

- **30 jours** par défaut, réglables de 1 à 365 jours dans « Sources », et **100 000 événements** au plus : la première limite atteinte s'applique, les plus anciens partent d'abord. Les courbes restent justes quand des événements sont partis faute de place.
- Le JSON d'origine est gardé dans la limite de 16 Kio, avec les premières lignes de journal et les dix premières décisions seulement. Les paramètres des adresses web sont retirés. Les valeurs dont le nom évoque un secret (mot de passe, jeton, cookie, autorisation, clé d'API, corps de requête) sont remplacées par « [masqué] ». Un secret placé ailleurs, par exemple dans un chemin d'URL, n'est pas reconnu.
- Supprimer une source supprime ses événements et ses décisions de MonoOps, jamais ceux de CrowdSec.

## 6. Dépannage

L'interface donne la cause et le remède ; `lastError` porte ce code dans l'API et le journal de MonoOps.

| Code | Cause | À vérifier |
|---|---|---|
| `unknown_host` | Nom introuvable | Le nom, le DNS de la machine, ou utiliser une adresse IP |
| `address_refused` | Adresse que MonoOps ne contacte jamais (lien local, métadonnées d'un hébergeur, multidiffusion) | L'adresse réelle de la LAPI |
| `connection` | Rien ne répond | CrowdSec démarré, adresse d'écoute (`listen_uri`), port, pare-feu |
| `timeout` | Pas de réponse à temps | Un pare-feu qui jette les paquets donne ce résultat |
| `tls` | Certificat expiré, autre nom, autorité inconnue | Le certificat de l'autorité privée dans la source |
| `redirect` | La LAPI renvoie ailleurs | Saisir l'adresse finale : une redirection n'est jamais suivie |
| `authentication` | Identifiant refusé | Le compte existe encore (`cscli machines list`, `cscli bouncers list`) |
| `forbidden` | Compte reconnu, lecture refusée | Compte Machine ou clé Bouncer : le bon type est choisi |
| `http_status` | La LAPI répond par une erreur | Le journal de CrowdSec |
| `invalid_response` | Ce n'est pas la LAPI de CrowdSec | L'adresse et le port, souvent ceux de MonoOps lui-même |
| `secrets` | Clé du coffre absente ou remplacée | Modifier la source et ressaisir le secret |

Une source en erreur est relue de moins en moins souvent, au plus tard toutes les 5 minutes, ou à son intervalle s'il est plus long. « Tester » relit tout de suite.

## 7. Compatibilité

« Testé » : essayé en conditions réelles, avec cette version. Le reste n'est pas déclaré compatible.

| | MonoOps natif | MonoOps en Docker |
|---|---|---|
| CrowdSec 1.8.3, compte Machine, HTTP | Testé | Testé |
| CrowdSec 1.8.3, clé Bouncer, HTTP | Testé | Testé |
| CrowdSec 1.8.3, HTTPS avec autorité privée | Testé | Testé |
| CrowdSec avant 1.8.3 | Non testé | Non testé |
| CrowdSec sur une autre machine | Non testé | Non testé |
| Suricata, OPNsense | Non livré | Non livré |

Essais du 27 décembre 2026 sur Linux `amd64`, avec un CrowdSec en conteneur et des attaques simulées, sur un réseau sans accès à Internet : le service MonoOps lancé directement, puis l'image et le `compose.yaml` fournis. Le moteur de conteneurs était compatible avec Docker, mais n'était pas Docker Engine : cette combinaison reste à confirmer. Le client n'emploie que des paramètres de la LAPI présents depuis CrowdSec 1.4.6 selon son code, ce qui n'est pas un essai.

## 8. Limites

- 5 000 alertes au plus par lecture : après un long arrêt de MonoOps, les plus anciennes peuvent manquer.
- 20 000 décisions au plus par source, et avec un compte Machine celles des 5 000 dernières alertes qui en ont une en vigueur. Au-delà, l'interface signale que le nombre est incomplet.
- Une décision posée et levée entre deux lectures n'est pas vue avec une clé Bouncer.
- Une alerte supprimée dans CrowdSec reste dans MonoOps jusqu'à la fin de sa conservation.
- Pas de blocage, de débannissement, de corrélation d'incidents ni de gestion des scénarios.
