# Refonte du Dashboard et de l'habillage — conception

Date : 27 décembre 2026. Direction A « Anneau » validée par le propriétaire du projet le même jour, avec une demande en plus : **voir les états des conteneurs Docker**.

Maquettes : <https://claude.ai/artifact/1Rrwe1BN2RaCeKpUcdRCEt> (canevas privé, trois pages : direction proposée, autres pistes, états et composants). Les valeurs qu'elles montrent sont des exemples.

## Intention

Faire de MonoOps un outil de supervision dense, précis et reconnaissable, sans changer ses couleurs, ses fonctions ni son API. La vue d'ensemble doit répondre, dans l'ordre, à : la machine va-t-elle bien, où en sont les ressources, que s'est-il passé, quels services tournent.

## Audit

Fait sur le code et sur l'application réelle, avec un Manager isolé relié à une vraie machine (Ubuntu, 8 cœurs, Docker).

| Constat | Conséquence pour l'utilisateur |
|---|---|
| L'état général ne regarde que les collecteurs système et Docker | « Statut général : optimal » et « Aucune anomalie détectée » avec un CPU à 99 %, une charge de 15 sur 8 cœurs et **33 alertes ouvertes** |
| Aucune alerte n'apparaît sur la vue d'ensemble ; la cloche ouvre les événements | Il faut penser à ouvrir la page Alertes |
| Les images Snap montées en lecture seule (`/dev/loop*`, toujours à 100 %) comptent comme des volumes | « 35 volumes » pour 2 vrais ; totaux de stockage faussés |
| L'axe du temps commence au premier point reçu, pas au début de la période | Une courbe de 5 minutes ressemble à une courbe d'une heure |
| Une interruption de collecte est reliée par un trait | Une panne de collecte est invisible |
| Le bouton de déconnexion porte l'icône marche/arrêt | Ambigu dans un outil qui sait éteindre la machine |
| La durée de fonctionnement de l'en-tête n'est pas rafraîchie (`useHost` sans intervalle) | Valeur figée |
| `DashboardPage.tsx` fait 622 lignes | Au-delà du seuil de découpage (200 lignes, CODE_RULES § 4) |

## Directions explorées

| Direction | Principe | Pour | Contre |
|---|---|---|---|
| **A · Anneau** (recommandée) | Quatre grandes jauges, puis graphiques, activité, services | Lecture immédiate, place pour la température et les volumes, chaque zone du brief a la sienne | Les graphiques commencent sous les jauges |
| B · Pupitre | Un anneau concentrique unique, une mesure à la fois en graphique | Forte identité | Seuils absents, comparaison des mesures impossible, mini-courbes sans échelle |
| C · Strates | Une bande par ressource : jauge et graphique alignés | Tout tient sur un écran, corrélation excellente | Jauges plus petites, ni température ni détail des volumes, activité à l'étroit |

La direction A reprend de C le repère commun au survol : pointer un instant sur un graphique le montre sur tous.

## L'élément distinctif : l'anneau

Le logo de MonoOps est un anneau (la machine) avec un voyant (son état). La jauge et l'état général reprennent ce dessin.

- Arc de 270° dans la couleur de la mesure, voyant au bout de l'arc, dans la couleur du niveau.
- Échelle extérieure fine : zones d'alerte lues dans les **règles d'alerte réelles et activées** (`GET /alert-rules`). Modifier un seuil dans Alertes déplace la zone. Sans règle (cas du CPU par défaut), repères 80 et 90 % de `usageTone`, et la ligne « Règle d'alerte » indique « aucune ».
- Le niveau est toujours écrit : Normal, Élevé, Critique, Périmé, Indisponible.
- SVG dessiné par l'application, sans dépendance. ECharts reste utilisé pour les courbes.

### Du seuil au niveau

| Jauge | Valeur | Règle lue | Conversion |
|---|---|---|---|
| Processeur | `cpu.percent{core=all}` | `cpu.percent` | directe |
| Mémoire | `memory.used / memory.total` | `memory.available_percent` `<` n | 100 − n |
| Stockage | somme utilisée / somme totale, un `device` compté une fois | `filesystem.percent` | directe ; le niveau est celui du **volume le plus rempli**, pas de la moyenne |
| Température | capteur le plus chaud, nommé | `temperature.celsius` | directe ; échelle 0 à 100 °C |

Une règle `warning` donne « Élevé », une règle `critical` « Critique ». Plusieurs règles de même gravité : le seuil le plus tôt atteint. Une règle limitée à certains labels est ignorée pour la jauge globale. La température disparaît, et les jauges passent à trois, si aucun capteur n'est exposé.

## État général

Première ligne vraie :

| Condition | Titre | Voyant |
|---|---|---|
| Aucune réponse du Manager | Manager injoignable | rouge, anneau en tirets, dernières valeurs grisées avec leur âge |
| Le Manager répond par une erreur | Actualisation en échec | ambre, anneau grisé, dernières valeurs grisées |
| Collecteur système en démarrage | Première collecte en cours | neutre |
| Collecteur système indisponible | Mesures interrompues | rouge, anneau grisé |
| Au moins une alerte critique ouverte, non silencée | N alertes critiques | rouge |
| Collecteur système périmé | Mesures en retard | ambre, anneau grisé |
| Une alerte d'avertissement ouverte | N alertes à traiter | ambre |
| Liste des alertes illisible | Alertes illisibles | ambre |
| Collecteur Docker périmé ou indisponible | Docker ne répond pas | ambre |
| Un conteneur à vérifier (redémarrage, pause, hors service, contrôle de santé en échec) | N conteneurs à vérifier | ambre |
| Une ressource au niveau critique qu'aucune règle d'alerte ne surveille (cas du CPU par défaut) | Processeur à surveiller | ambre |
| Sinon | Tout fonctionne | vert |

Les alertes silencées restent listées et comptées à part. Les alertes d'information ne changent pas le voyant.

## Contenu et données

Toutes les sources existent. Aucune modification de l'API ni du backend.

| Zone | Source |
|---|---|
| Faits : durée, charge, réseau, alertes | `/dashboard`, `/host/metrics/current`, `/alerts?state=open` |
| Jauges | `/host/metrics/current`, `/alert-rules` |
| Processeur : courbe, minimum, moyenne, maximum | `/host/metrics/cpu.percent` ; min et max réels des agrégats quand le pas n'est pas brut |
| Mémoire : utilisée, disponible, total | `/host/metrics/memory.used`, `memory.total` |
| Réseau : entrant, sortant | `/host/metrics/network.rx_bytes_per_second` et `tx_…`, filtrés sur l'interface choisie ; sélecteur s'il y en a plusieurs |
| Volumes : occupation, seuil, variation | `/host/metrics/current`, `/host/metrics/filesystem.used` par volume |
| Conteneurs Docker | `/containers` : répartition par état, puis chaque conteneur avec son état, son image, sa durée et ses redémarrages |
| Activité | `/alerts?state=open`, `/alerts?state=resolved`, `/events` : alertes ouvertes d'abord, puis par date ; filtres Tout, Alertes, Événements |
| Services système | `/system/units` : répartition, unités en échec nommées ; état et âge des collecteurs |
| Bas de page | `/vulnerabilities/summary`, cumuls et erreurs par interface |

**Périodes** : 15 min, 1 h, 6 h, 24 h, puis 7 j seulement si la rétention réelle est d'au moins 7 jours. Le pas suit la règle existante `stepForRange`. L'axe couvre toujours la période demandée. Un écart de plus de trois fois l'écart habituel entre deux points coupe la courbe. Le lissage d'ECharts est borné par les points voisins : il ne dépasse jamais une mesure.

**Images Snap** : un volume dont le périphérique est `/dev/loop*` et le point de montage sous `/snap/` ou `/var/lib/snapd/snap/` sort des totaux de la vue d'ensemble. La page indique leur nombre ; la page Stockage continue de les lister.

**États des conteneurs** : panneau pleine largeur, placé juste après l'historique. Il distingue en ligne, redémarrage, en pause, arrêté, créé et hors service, les états anormaux en premier. Si le collecteur Docker ne répond plus, le panneau dit que les états affichés sont les derniers connus et donne leur âge.

**Alertes groupées** : les alertes d'une même règle déclenchées dans la même minute forment une seule ligne d'activité avec leur nombre, pour qu'un incident ne chasse pas le reste.

**Fonctions conservées** : actualisation manuelle, lien vers Machine, système et noyau, dernière collecte, charge 1/5/15, cache et swap, cumuls, erreurs et pertes par interface, conteneurs mis en avant, points d'attention, événements récents, état des collecteurs, vulnérabilités.

## Fraîcheur et erreurs

- La pastille de l'en-tête donne l'âge des données et passe à « Mesures en retard », « Actualisation en échec » ou « Manager injoignable ».
- Un rafraîchissement en échec garde la dernière valeur, grisée, avec son âge et un moyen de réessayer.
- Une mesure absente s'affiche « — », jamais 0.
- Chaque panneau échoue seul : un historique illisible laisse les jauges en place.

## Habillage

- **Barre latérale** : Supervision (Vue d'ensemble, Métriques, Alertes, Événements), Machine (Machine, Stockage, Réseau, Services système, Journaux système, Tâches planifiées, Sauvegardes), Docker, Administration. Mêmes liens et mêmes droits qu'aujourd'hui. Repliable à 64 px, choix mémorisé dans le navigateur. Nombre d'alertes ouvertes sur « Alertes ».
- **En-tête** : titre, fraîcheur, rafraîchissement automatique, cloche vers les alertes avec leur nombre, thème, menu du profil contenant « Se déconnecter » avec une icône de sortie.

Les autres pages gardent leur contenu et profitent des nouveaux jetons, de la barre latérale et de l'en-tête. Leur refonte se fera ensuite, une par une.

## Système de design

Couleurs de marque, d'état et de série **inchangées**. Seules les surfaces bougent légèrement :

| Jeton | Sombre | Clair |
|---|---|---|
| `background` | inchangé | `#f6f6f3` → `#f4f4f0` |
| `surface` | inchangé | `#fbfbf9` → `#fafaf7` |
| `card` | `#141413` → `#171716` | inchangé |
| `elevated` | `#1d1d1b` → `#20201e` | `#efefeb` → `#ecece7` |
| `inset` (nouveau) | `#111110` | `#f7f7f4` |
| `line-strong` | `#34342f` → `#383833` | `#d2d2ca` → `#cfcfc6` |
| `text-muted` | `#8c8c84` → `#8f8f87` | `#6b6b64` → `#66665f` |

Contraste calculé du texte discret : au moins 5,01:1 en sombre et 4,88:1 en clair, sur toutes les surfaces. L'avertissement clair (`#9a6500`) est à 4,50:1 sur le fond de page. Sur leur propre teinte, les états clairs passent sous 4,5:1 : quatre jetons `-ink`, plus foncés, y servent au texte. L'orange clair de la mémoire (4,19:1) sert aux tracés, jamais au texte.

Dégradés limités à l'arc des jauges et au remplissage sous les courbes. Ombre légère sur le panneau des jauges, marquée seulement sur les menus et infobulles. Texte, espacements, rayons et mouvement : planche « Jetons ». Tout sera documenté dans `DESIGN.md` à la racine.

**Mouvement** : l'arc rejoint sa nouvelle valeur en 600 ms, les survols durent 150 ms. Rien ne bouge avec `prefers-reduced-motion`.

**Accessibilité** : WCAG 2.2 AA, focus visible de 2 px, jauges et courbes décrites en texte, cibles d'au moins 24 px, périodes et filtres au clavier. Sur mobile, chaque jauge devient une ligne avec ses détails à droite et la barre latérale reste un panneau.

## Découpage technique

| Fichier | Rôle |
|---|---|
| `src/lib/gauge.ts` | Géométrie de l'arc, seuils tirés des règles, niveau |
| `src/lib/health.ts` | État général |
| `src/lib/activity.ts` | Fusion des alertes et des événements |
| `src/lib/timeRange.ts` | Périodes permises par la rétention, résolution affichée |
| `src/lib/host.ts`, `format.ts`, `charts.ts`, `containers.ts`, `metrics.ts` | Images Snap, capteur le plus chaud, débits en bits, axe borné, coupures, répartition des états |
| `src/components/ui/MetricGauge.tsx`, `StatusRing.tsx` | Jauge et anneau d'état |
| `src/components/ui/Panel.tsx`, `StateBar.tsx` | Panneau, barre de répartition par état |
| `src/components/charts/MonitoringChart.tsx` | Courbe avec ses chiffres et ses états |
| `src/features/dashboard/*` | `HealthHeader`, `ResourceGauges`, `HistorySection`, `VolumesPanel`, `ContainersPanel`, `ActivityPanel`, `ServicesPanel`, `VulnerabilitiesSummary`, `InterfacesSummary`, un hook par zone, `queries.ts` (requêtes partagées), `volumes.ts` (niveau d'un volume) |
| `src/components/layout/*` | Barre latérale repliable, en-tête, pastille de fraîcheur, menu du profil, liens (`navigation.ts`) |
| `src/hooks/*` | Alertes ouvertes, panneau de navigation, état de la connexion, actualisation, horloge, barre repliée, mouvement réduit |

Les hooks assemblent un modèle de vue ; les composants l'affichent (CODE_RULES § 4.3). Aucune dépendance ajoutée.

**Tests** : fonctions pures (seuils, niveaux, état général, périodes, coupures, images Snap, fusion) ; composants dans chaque état ; vue d'ensemble avec 33 alertes ouvertes, API en panne, collecteur périmé, sans capteur ni Docker. Les attentes existantes sur l'ancien libellé « Statut général » seront remplacées.

**Documents à mettre à jour avec le code** : `DESIGN.md` (nouveau), `CODE_RULES.md` § 4.5 (dégradés et ombres), `PRODUCT_SPEC.md`, `TESTING.md`, `README.md` si nécessaire.

## Non-objectifs

- Refondre les autres pages, ajouter une fonction ou modifier l'API, la collecte ou les règles d'alerte.
- WebSocket ou bibliothèque de graphiques supplémentaire.

## Constaté, hors de ce travail

La règle par défaut « Disque presque plein » ouvre une alerte par image Snap (33 sur la machine d'essai). La vue d'ensemble les montrera, parce qu'elles sont réelles. Les supprimer demande une modification du backend (collecte ou moteur d'alertes), à décider séparément. Debian 13, cible du projet, n'installe pas Snap par défaut.

## Décisions

1. **Direction** : A, choisie par le propriétaire.
2. **Conteneurs Docker** : panneau dédié, demandé par le propriétaire.
3. **Langue des commentaires** : anglais dans le code, comme l'impose `CODE_RULES.md` ; `DESIGN.md` en français.
4. **Débits en bits par seconde** sur la vue d'ensemble seulement. Les pages Réseau et Machine restent en octets par seconde jusqu'à leur propre refonte.
5. **CODE_RULES § 4.5** : dégradés et ombre autorisés dans les limites décrites plus haut.

Les points 3 à 5 ont été annoncés au propriétaire avec la proposition, sans objection de sa part.
