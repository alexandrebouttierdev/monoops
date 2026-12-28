# Module Sécurité — guide

MonoOps lit ce que vos outils de sécurité ont détecté et l'affiche à côté de l'état de la machine. Il **ne bloque rien, ne débannit rien et ne modifie aucun réglage** de ces outils.

| Outil | État |
|---|---|
| CrowdSec, par sa LAPI | Livré |
| Suricata, par son fichier EVE JSON | Livré |
| Suricata, par syslog (OPNsense, autre machine) | Livré ; **non essayé sur un vrai OPNsense** |

Ce qui a été essayé, et avec quelles versions : § 8.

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

## 2. Connecter Suricata

MonoOps lit les événements que Suricata écrit au format EVE JSON. Suricata peut être sur cette machine, sur un pare-feu ou sur une autre machine : rien n'oblige à l'installer à côté de MonoOps.

### 2.1 Choisir l'entrée

| | Fichier EVE | Syslog |
|---|---|---|
| Pour | Suricata sur la même machine que MonoOps | Un pare-feu (OPNsense) ou une autre machine |
| Port ouvert par MonoOps | Aucun | Un par source, fermé par défaut |
| Événements écrits pendant un arrêt de MonoOps | Relus au redémarrage | Perdus, sauf si l'expéditeur les garde en attente |
| Preuve de l'expéditeur | Droits du fichier | Son adresse, et son certificat si vous l'exigez |

Seules les **alertes** sont gardées au départ. Les relevés du trafic s'activent un par un (§ 2.6).

### 2.2 Par le fichier EVE

**1. Vérifier que Suricata écrit ce fichier.** Dans `suricata.yaml`, la sortie `eve-log` doit être activée avec `filetype: regular`, et le type `alert` présent dans `types`. Le fichier s'appelle en général `eve.json`, dans le dossier de `default-log-dir`.

**2. Vérifier que le dossier est autorisé.** Un administrateur de MonoOps ne peut choisir qu'un fichier des dossiers donnés dans la configuration de la machine, `/var/log/suricata` par défaut. Pour un autre dossier, un seul des deux réglages suivants, puis un redémarrage de MonoOps :

| Installation | Fichier | Réglage |
|---|---|---|
| Native | `/etc/monoops/manager.yaml` | `security_eve_directories: ["/var/log/suricata", "/srv/ids/log"]` |
| Docker | `monoops.env`, à côté de `compose.yaml` | `MONOOPS_SECURITY_EVE_DIRECTORIES=/var/log/suricata /srv/ids/log` |

Un lien symbolique est suivi s'il reste dans le dossier autorisé, refusé sinon. Avec Docker, un lien vers un chemin absolu est refusé.

**3. Donner le droit de lire.** MonoOps ne tourne pas en root. Cette commande montre le propriétaire, le groupe et les droits :

```bash
stat -c '%U %G %a' /var/log/suricata/eve.json
```

- Le dernier chiffre est 4 ou plus : tout compte peut lire le fichier, il n'y a rien à faire.
- Sinon, avec un groupe autre que `root`, faire entrer MonoOps dans ce groupe.

Installation native, en remplaçant `suricata` par le groupe affiché :

```bash
sudo usermod -aG suricata monoops && sudo systemctl restart monoops
```

Avec Docker, dans le dossier de `compose.yaml`. `EVE_GID` et `JOURNAL_GID` doivent être deux numéros différents :

```bash
printf 'EVE_GID=%s\n' "$(stat -c %g /var/log/suricata/eve.json)" >> .env
```

```bash
docker compose up -d
```

> **Le groupe est `root` ?** N'y ajoutez jamais MonoOps. Donnez le dossier et le fichier à un groupe à part, par exemple `eve-readers` (`groupadd --system`, `chgrp`, puis `chmod g+rxs` sur le dossier et `chmod g+r` sur le fichier), et fixez `filemode: 640` dans la sortie `eve-log` pour les fichiers suivants. Utilisez ensuite ce groupe ci-dessus.

Tous les dossiers qui mènent au fichier doivent aussi pouvoir être traversés par MonoOps : `namei -l /var/log/suricata/eve.json` les montre d'un coup.

**4. Ajouter la source** : « Sécurité » › « Sources » › « Ajouter une source » › « Suricata, fichier ». « Tester » vérifie le fichier, les droits, puis le format des dernières lignes. Avec Docker, donner le chemin **sur la machine** (`/var/log/suricata/eve.json`), jamais celui d'un conteneur.

**Suricata en conteneur** : monter son dossier de journaux depuis un dossier de la machine (`/var/log/suricata:/var/log/suricata`). Un volume nommé ne convient pas, son dossier n'est accessible qu'à root.

Ce que fait la lecture :

- Elle commence **à la fin du fichier** : les événements déjà écrits ne sont pas repris.
- Elle suit la rotation, par renommage comme par copie puis vidage (`copytruncate`). Sa position est enregistrée avec les événements : un arrêt, même brutal, ne crée ni trou ni doublon.
- Un fichier déjà compressé n'est plus lu. Si MonoOps peut être arrêté pendant une rotation, garder le dernier fichier non compressé (`delaycompress` dans logrotate). Après plusieurs rotations pendant un même arrêt, seuls le fichier en cours de lecture et le fichier actuel sont repris.
- `threaded: yes`, qui écrit un fichier par processeur, et les noms de fichier datés ne sont pas suivis.

### 2.3 Par syslog

**1. Permettre à MonoOps d'ouvrir un port.** C'est interdit par défaut. Un réglage, puis un redémarrage de MonoOps :

| Installation | Fichier | Réglage |
|---|---|---|
| Native | `/etc/monoops/manager.yaml` | `security_syslog_enabled: true` |
| Docker | `monoops.env`, à côté de `compose.yaml` | `MONOOPS_SECURITY_SYSLOG_ENABLED=true` |

Avec Docker, le port s'ouvre directement sur la machine : il n'y a rien à publier dans `compose.yaml`.

**2. Ajouter la source** : « Suricata, syslog ».

| Champ | Valeur |
|---|---|
| Protocole | **TLS** conseillé. TCP et UDP circulent en clair ; UDP peut aussi perdre des messages et couper les longs |
| Port | 1024 à 65535, un par source ; 6514 est le port habituel de syslog en TLS |
| Expéditeurs autorisés | Obligatoire : 16 adresses ou plages au plus, par exemple `192.0.2.1`. « Tout le monde » est refusé |
| Certificat présenté | Créé par MonoOps (valable 10 ans), ou le vôtre |
| Adresse de MonoOps vue par l'expéditeur | Le nom ou l'adresse IP **exacte** que vous saisirez chez l'expéditeur : il la compare au certificat |
| Autorité des expéditeurs | Facultatif : seuls les expéditeurs munis d'un certificat de cette autorité sont acceptés |

**3. Donner le certificat à l'expéditeur.** Après l'enregistrement, MonoOps l'affiche avec un bouton « Télécharger ». Ce n'est pas un secret. Sa clé privée reste scellée dans le coffre et n'est jamais affichée.

**4. Ouvrir le port dans le pare-feu de la machine, pour la seule adresse de l'expéditeur.** Ne l'exposez jamais sur Internet.

**5. Configurer l'expéditeur** (§ 2.4 et 2.5). L'état passe de « Port ouvert » à « À jour » au premier message lisible.

Une adresse d'expéditeur n'est pas une preuve d'identité : en UDP elle s'imite facilement, en TCP ou en TLS n'importe quel programme de la machine autorisée peut écrire. Seule l'autorité des expéditeurs, en TLS, prouve qui envoie.

Les messages peuvent être au format RFC 5424, RFC 3164 ou en JSON seul, séparés par des fins de ligne ou précédés de leur longueur (RFC 6587). Chacun fait 64 Kio au plus. Un message illisible est compté, jamais gardé.

### 2.4 OPNsense

> **Non essayé sur un vrai OPNsense.** Cette marche à suivre vient de sa documentation et de son code, lus le 28 décembre 2026. Les noms des menus sont ceux de l'interface en anglais.

1. Dans MonoOps, ajouter une source « Suricata, syslog » en TLS, avec l'adresse d'OPNsense comme expéditeur autorisé, et l'adresse de MonoOps telle que vous la saisirez dans OPNsense.
2. **Services › Intrusion Detection › Administration** : cocher « Enable eve syslog output », puis « Apply ».
3. **System › Trust › Authorities** : importer le certificat téléchargé depuis MonoOps. Sans cette étape, OPNsense refuse la connexion.
4. **System › Settings › Logging**, onglet « Remote » : ajouter une destination.

   | Champ | Valeur |
   |---|---|
   | Transport | `TLS(4)`, ou `TLS(6)` en IPv6 |
   | Applications | `suricata` |
   | Levels | `info` |
   | Hostname | L'adresse de MonoOps, identique à celle de son certificat |
   | Port | Celui de la source |
   | Certificate | Vide, sauf si vous exigez un certificat d'expéditeur |
   | RFC5424 | Au choix, les deux formats sont lus |

5. « Apply ». Après un changement de certificat, il peut falloir arrêter puis relancer le service syslog d'OPNsense.

À savoir :

- **Seules les alertes arrivent** : OPNsense n'envoie pas les autres types d'événements par syslog. Les relevés du trafic de MonoOps (§ 2.6) n'y apportent rien.
- **En mode IPS, les paquets bloqués ne sont pas envoyés**, selon l'aide d'OPNsense : ils restent dans son journal interne. L'absence d'une alerte dans MonoOps ne prouve donc pas que rien n'a été bloqué.
- Une destination sans filtre « Applications » enverrait tous les journaux du pare-feu. MonoOps les compterait comme illisibles.
- En cas d'échec TLS, la cause est dans le journal système général d'OPNsense.

### 2.5 Suricata sur une autre machine Linux

> **Non essayé avec rsyslog ni syslog-ng.** La réception a été essayée avec de vrais événements de Suricata, envoyés par `logger` et par OpenSSL. L'exemple suit la documentation de rsyslog.

Sur la machine de Suricata, dans `suricata.yaml`, ajouter une sortie qui n'envoie que les alertes au syslog local :

```yaml
outputs:
  - eve-log:
      enabled: yes
      filetype: syslog
      identity: "suricata"
      facility: local5
      level: Info
      types:
        - alert
```

Puis, dans la configuration de rsyslog (paquet `rsyslog-openssl` sous Debian), avec le certificat téléchargé depuis MonoOps :

```text
# En tête de /etc/rsyslog.conf : au-delà de 8 Kio, un message est coupé et devient illisible.
global(maxMessageSize="64k"
       defaultNetstreamDriverCAFile="/etc/rsyslog.d/monoops.crt")

# /etc/rsyslog.d/60-monoops.conf
if $programname == "suricata" then {
  action(type="omfwd" target="monoops.example" port="6514" protocol="tcp"
         StreamDriver="ossl" StreamDriverMode="1"
         StreamDriverAuthMode="x509/name" StreamDriverPermittedPeers="monoops.example"
         queue.type="LinkedList" queue.filename="monoops" queue.maxDiskSpace="100m"
         queue.saveOnShutdown="on" action.resumeRetryCount="-1")
}
```

La file d'attente garde les messages pendant un arrêt de MonoOps. Remplacer `monoops.example` par l'adresse portée par le certificat.

### 2.6 Relevés du trafic

En plus des alertes, une source peut garder des relevés : anomalies, DNS, HTTP, TLS, flux. Ce ne sont **pas des détections**. Ils sont comptés à part, n'ont pas de sévérité, n'entrent ni dans les courbes ni dans les règles d'alerte, et ont leur propre limite de 50 000. Une machine un peu active en produit des milliers par heure : n'activez que ce qui vous sert. Ils contiennent des noms de sites et des adresses, donc des données personnelles.

« Statistiques » n'ajoute aucun relevé : MonoOps en tire seulement le nombre de paquets que Suricata a perdus, et le signale sur la page Suricata.

MonoOps ne filtre que ce qu'il reçoit : ces types doivent aussi être activés dans `suricata.yaml`.

### 2.7 Sévérités

| MonoOps | Suricata |
|---|---|
| Critique | La règle porte `signature_severity: Critical` dans ses métadonnées |
| Élevée | Sévérité 1 |
| Moyenne | Sévérité 2 |
| Faible | Sévérité 3 |
| Information | Sévérité 4 et plus |

Le nombre d'origine reste affiché dans le détail de l'événement. La sévérité vient de l'auteur de la règle : elle ne dit pas si l'attaque a réussi.

## 3. Ce que montre MonoOps

| Page | Contenu |
|---|---|
| Synthèse | Événements par heure ou par jour et par source, derniers événements, état des sources, résumés CrowdSec et Suricata, sur 24 h, 7 jours ou 30 jours |
| Événements | Liste filtrée par outil, sévérité, période et texte (scénario ou signature, catégorie, adresse, pays, opérateur), détail d'un événement ; les relevés du trafic se choisissent à part |
| CrowdSec | Alertes, décisions en vigueur, adresses, scénarios fréquents ; présente quand une source CrowdSec existe |
| Suricata | Alertes par sévérité, signatures, catégories, adresses et protocoles fréquents, dernières alertes, état de la réception ; présente quand une source Suricata existe |
| Sources | Ajout, test, modification, désactivation, suppression, conservation |
| Tableau de bord | Section « Sécurité », absente sans source |

Comment lire ces nombres :

- **Alertes, décisions et adresses sont trois nombres différents**, jamais additionnés : une seule attaque peut produire plusieurs alertes et plusieurs décisions pour une même adresse.
- **Alertes, signatures et flux réseau** aussi : une même signature peut produire des centaines d'alertes, et un même flux plusieurs alertes. Les flux ne sont connus que si vous gardez ce relevé (§ 2.6).
- **Alertes graves** : les alertes « Critique » et « Élevée ». CrowdSec, sans sévérité, n'en a donc jamais.
- **« Sans sévérité »** n'est pas une sévérité faible : CrowdSec n'en donne pas et MonoOps ne l'invente pas. Suricata en donne une (§ 2.7).
- **Inconnu n'est pas zéro** : une source jamais lue, connectée par une clé Bouncer, ou en syslog avant son premier message, n'affiche pas « 0 alerte ».
- **« Rien reçu »** : une source Suricata sans aucun événement depuis 6 heures. Ce n'est pas une panne prouvée, le réseau est peut-être calme, mais l'expéditeur est à vérifier.
- **Source en panne** : ses derniers nombres restent affichés, avec la date de la dernière lecture réussie.
- **Décision levée** : elle a disparu de CrowdSec avant son terme. **Expirée** : elle l'a atteint.
- **Listes communautaires** (origines `CAPI` et `lists`) : non comptées. Ce sont souvent des milliers d'adresses qui n'ont jamais visité la machine.
- **Alertes simulées** : gardées et signalées comme telles ; leurs décisions, que CrowdSec n'applique pas, ne sont pas comptées.
- **Origine et destination** : l'adresse classée est celle d'où vient le trafic qui a déclenché l'alerte. Selon la règle, ce peut être votre propre machine qui répond.
- **Heure** : celle de l'outil. Si un Suricata avance de plus de 5 minutes sur MonoOps, l'heure de réception la remplace ; le JSON d'origine garde la sienne.
- MonoOps ne relie pas entre eux les événements de sources différentes. CrowdSec et Suricata peuvent signaler la même attaque : leur total n'est pas un nombre d'incidents.

## 4. Droits

| | `viewer` | `operator` | `admin` |
|---|---|---|---|
| Synthèse, événements, décisions, état des sources | oui | oui | oui |
| JSON d'origine d'un événement | non | oui | oui |
| Adresse et identifiant d'une source | non | non | oui |
| Ajouter, tester, modifier, supprimer, régler la conservation | non | non | oui, inscrit au journal d'audit |

Un mot de passe ou une clé n'est jamais renvoyé, même à un administrateur. Un jeton d'API de portée `security:read` lit les mêmes données qu'un `viewer`.

## 5. Alertes et notifications

**Aucun événement n'est envoyé un par un** vers Gotify, Telegram ou un autre canal. Une notification vient toujours d'une règle, avec les silences, le regroupement et la limite d'un message par minute et par canal des autres alertes.

| Règle fournie | État | Condition |
|---|---|---|
| Source de sécurité injoignable | Active | Une source activée est en erreur depuis 10 minutes |
| Événements de sécurité nombreux | **Désactivée** | 20 événements ou plus en 15 minutes |
| Alerte de sécurité critique | **Désactivée** | 1 alerte « Critique » ou plus en 5 minutes |

Les deux dernières sont désactivées parce qu'une machine exposée à Internet est attaquée toute la journée. Activez-les dans « Alertes » › « Règles » avec un seuil adapté, ou créez une règle plus précise : une source, un texte contenu dans le scénario ou la signature (`ssh-bf` par exemple), une sévérité « et plus grave », un nombre et une période de 5 minutes à 24 heures. Un filtre par sévérité ne retient aucun événement de CrowdSec, qui n'en donne pas. Les relevés du trafic ne déclenchent jamais une règle.

Une règle « événements nombreux » attend qu'une source réponde : une panne n'est pas prise pour un retour au calme. « Source injoignable » ne se déclenche pas quand un expéditeur syslog se tait : MonoOps ne peut pas distinguer son silence d'un réseau calme.

## 6. Données gardées

- **30 jours** par défaut, réglables de 1 à 365 jours dans « Sources », et **100 000 événements** au plus : la première limite atteinte s'applique, les plus anciens partent d'abord. Les relevés du trafic ont leur propre limite de 50 000 : ils ne chassent jamais une alerte. Les courbes restent justes quand des événements sont partis faute de place.
- Le JSON d'origine est gardé dans la limite de 16 Kio, avec les premières lignes de journal et les dix premières décisions seulement. Les paramètres des adresses web sont retirés. Les valeurs dont le nom évoque un secret (mot de passe, jeton, cookie, autorisation, clé d'API, corps de requête) sont remplacées par « [masqué] ». Un secret placé ailleurs, par exemple dans un chemin d'URL, n'est pas reconnu.
- Pour Suricata, le contenu des paquets (`payload`, `packet`, corps des requêtes et des réponses) est retiré avant l'enregistrement.
- Supprimer une source supprime ses événements et ses décisions de MonoOps, jamais ceux de CrowdSec ni le fichier de Suricata.

## 7. Dépannage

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
| `secrets` | Clé du coffre absente ou remplacée | Modifier la source et ressaisir le secret, ou créer un nouveau certificat |
| `file_missing` | Le fichier EVE n'existe pas | Le chemin écrit dans `suricata.yaml` ; avec Docker, le chemin sur la machine |
| `file_denied` | MonoOps n'a pas le droit de lire le fichier ou de traverser un dossier | § 2.2, étape 3. La lecture reprend ensuite où elle s'était arrêtée |
| `file_refused` | Hors des dossiers autorisés, lien qui en sort, ou pas un fichier ordinaire | `security_eve_directories` |
| `file_read` | Erreur du système pendant la lecture | Le disque ou le partage qui porte le fichier |
| `not_eve` | Les dernières lignes ne sont pas des événements EVE | Choisir `eve.json`, et non `fast.log` ou `suricata.log` |
| `port_in_use` | Un autre programme écoute déjà sur ce port | Choisir un autre port |
| `port_refused` | Le système refuse d'ouvrir ce port | Choisir un autre port |
| `certificate_expired` | Le certificat présenté par MonoOps est expiré | En créer un nouveau, puis le donner à l'expéditeur |
| `syslog_disabled` | La réception syslog est fermée par la configuration | `security_syslog_enabled: true`, puis redémarrer |

Une source CrowdSec en erreur est relue de moins en moins souvent, au plus tard toutes les 5 minutes, ou à son intervalle s'il est plus long. Une source Suricata l'est après 5 secondes, puis de moins en moins souvent, au plus tard toutes les 5 minutes. « Tester » vérifie tout de suite ; modifier la source la relance aussitôt.

**Le port est ouvert, mais rien n'arrive.** La page Suricata compte ce qui est reçu, sur la période choisie :

| Compteur | Sens | À vérifier s'il monte |
|---|---|---|
| Messages ou lignes lus | Événements lisibles, tous types confondus | Il monte sans nouvelle alerte : l'expéditeur envoie d'autres types, que la source ne garde pas |
| Illisibles | Pas un événement EVE, ou message coupé | L'expéditeur envoie d'autres journaux (filtrer sur `suricata`), ou coupe les longs messages (`maxMessageSize` de rsyslog) |
| Non conservés | Arrivés à plus de 200 par seconde | Désactiver un relevé du trafic, ou réduire les règles de Suricata |
| Envois refusés | Expéditeur non autorisé, échec TLS, ou plus de 16 connexions à la fois | La liste des expéditeurs ; chez l'expéditeur, le certificat et l'adresse saisie. Le journal de MonoOps donne la dernière adresse refusée |

Tout reste à zéro : le message n'atteint pas MonoOps. Vérifier le pare-feu de la machine, le port, et que l'expéditeur a bien une alerte à envoyer.

## 8. Compatibilité

« Testé » : essayé en conditions réelles, avec cette version. Le reste n'est pas déclaré compatible.

| | MonoOps natif | MonoOps en Docker |
|---|---|---|
| CrowdSec 1.8.3, compte Machine, HTTP | Testé | Testé |
| CrowdSec 1.8.3, clé Bouncer, HTTP | Testé | Testé |
| CrowdSec 1.8.3, HTTPS avec autorité privée | Testé | Testé |
| CrowdSec avant 1.8.3 | Non testé | Non testé |
| CrowdSec sur une autre machine | Non testé | Non testé |
| Suricata 7.0.17, fichier EVE | Testé | Testé |
| Suricata 8.0.9, fichier EVE | Testé | Testé |
| Suricata avant 7.0 | Non testé | Non testé |
| Réception syslog TCP, UDP et TLS, envoi par `logger` et OpenSSL | Testé | Testé |
| Suricata envoyant lui-même au syslog (`filetype: syslog`) | Non testé | Non testé |
| rsyslog, syslog-ng | Non testé | Non testé |
| **OPNsense** | **Non testé** | **Non testé** |

CrowdSec, essais du 27 décembre 2026 sur Linux `amd64`, avec un CrowdSec en conteneur et des attaques simulées, sur un réseau sans accès à Internet : le service MonoOps lancé directement, puis l'image et le `compose.yaml` fournis. Le moteur de conteneurs était compatible avec Docker, mais n'était pas Docker Engine : cette combinaison reste à confirmer. Le client n'emploie que des paramètres de la LAPI présents depuis CrowdSec 1.4.6 selon son code, ce qui n'est pas un essai.

Suricata, essais du 28 décembre 2026 dans les mêmes conditions, avec du trafic HTTP réel vu par Suricata en conteneur : alertes de chaque sévérité, rotation par renommage et par `copytruncate`, arrêt brutal de MonoOps avec une rotation pendant l'arrêt, droits retirés puis rendus, expéditeur non autorisé, certificat refusé ou absent, messages coupés, rafale de 6 000 messages.

Un essai réussi ou raté sur OPNsense, rsyslog ou syslog-ng intéresse le projet : dites-le dans une *issue* GitHub, sans y copier vos adresses ni vos journaux.

## 9. Limites

- 5 000 alertes au plus par lecture : après un long arrêt de MonoOps, les plus anciennes peuvent manquer.
- 20 000 décisions au plus par source, et avec un compte Machine celles des 5 000 dernières alertes qui en ont une en vigueur. Au-delà, l'interface signale que le nombre est incomplet.
- Une décision posée et levée entre deux lectures n'est pas vue avec une clé Bouncer.
- Une alerte supprimée dans CrowdSec reste dans MonoOps jusqu'à la fin de sa conservation.
- Suricata : 200 événements gardés par seconde et par source. Un fichier attend son tour, sans perte ; en syslog, le surplus est compté puis abandonné.
- Suricata par syslog : les messages envoyés pendant un arrêt ou un redémarrage de MonoOps sont perdus, sauf si l'expéditeur a une file d'attente.
- Deux événements EVE au texte identique, à la microseconde près, sont le même événement : c'est ce qui évite les doublons après une coupure.
- MonoOps enregistre l'heure de la dernière réception au plus toutes les 30 secondes.
- Suricata par requêtes HTTP depuis un collecteur distant : prévu, pas livré.
- Pas de blocage, de débannissement, de corrélation d'incidents ni de gestion des scénarios et des règles.
