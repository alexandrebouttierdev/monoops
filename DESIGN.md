# Système de design — MonoOps

Ce document décrit l'apparence de l'interface : jetons, composants, états et règles d'emploi. Les règles d'écriture du code sont dans [docs/CODE_RULES.md](docs/CODE_RULES.md) § 4 ; l'étude qui a mené à ces choix est dans [la conception de la refonte](docs/superpowers/specs/2026-12-27-refonte-dashboard-design.md).

La vue d'ensemble, la barre latérale et l'en-tête suivent ce système. Les autres pages en utilisent les jetons et migreront une par une (§ 9).

## 1. Principes

1. **Répondre dans l'ordre des questions.** La machine va-t-elle bien, où en sont les ressources, comment en est-on arrivé là, qu'est-ce qui tourne, que s'est-il passé.
2. **Dire l'âge des données.** Une valeur ancienne est grisée et datée. Une valeur absente s'écrit « — », jamais 0. Un échec de lecture se voit à l'endroit de la donnée manquante.
3. **Réserver la couleur au sens.** L'interface est en graphite. Une teinte désigne une série ou un état, rien d'autre.
4. **Écrire ce que la couleur montre.** Aucun état ne repose sur la couleur seule.
5. **Ne montrer que du réel.** Pas de valeur d'exemple, pas de période plus longue que la rétention, pas de seuil inventé présenté comme une règle.

## 2. L'anneau

Le logo est un anneau (la machine) portant un voyant (son état). Deux composants reprennent ce dessin et font l'identité de l'interface.

- **`StatusRing`** : l'état général, en tête de la vue d'ensemble. Anneau plein et voyant coloré si les données sont fraîches, grisé si elles sont anciennes, en tirets si le Manager est injoignable.
- **`MetricGauge`** : un arc de 270°. L'arc est la mesure, dans la couleur de sa série ; il passe en ambre ou en rouge quand le niveau monte. Le voyant au bout de l'arc est le niveau. La fine échelle extérieure montre les zones d'alerte.

Les zones viennent des **règles d'alerte activées**. Sans règle pour une mesure en pourcentage, les repères sont 80 % et 90 %, et le détail indique « Règle d'alerte : aucune ». Le calcul est dans `src/lib/gauge.ts`.

L'anneau ne sert qu'à cela. Ne pas en faire un motif décoratif, un indicateur de chargement ni une jauge pour une valeur sans maximum.

## 3. Couleurs

Les jetons sont des variables CSS de `frontend/src/styles.css`, exposées à Tailwind (`bg-card`, `text-text-muted`…). Aucune couleur n'est écrite en dur dans un composant. ECharts ne lit pas les variables CSS : `useChartTheme` (`src/lib/theme.tsx`) porte les mêmes valeurs, à modifier en même temps.

### Surfaces et texte

| Jeton | Sombre | Clair | Emploi |
|---|---|---|---|
| `background` | `#0e0e0d` | `#f4f4f0` | Fond de page |
| `surface` | `#121211` | `#fafaf7` | Barre latérale |
| `card` | `#171716` | `#ffffff` | Panneaux, menus |
| `elevated` | `#20201e` | `#ecece7` | Survol, élément choisi, piste des jauges |
| `inset` | `#111110` | `#f7f7f4` | Creux : zone vide dans un panneau |
| `line` | `#262624` | `#e4e4de` | Bordures et séparateurs |
| `line-strong` | `#383833` | `#cfcfc6` | Bordure au survol, contour des menus |
| `text-primary` | `#edede6` | `#171715` | Valeurs, titres |
| `text-secondary` | `#b4b4ab` | `#4a4a44` | Texte courant |
| `text-muted` | `#8f8f87` | `#66665f` | Libellés, contexte |
| `accent` / `on-accent` | `#edede6` / `#0e0e0d` | `#171715` / `#ffffff` | Bouton primaire, focus, série neutre |

### Séries et états

| Jeton | Sombre | Clair | Emploi |
|---|---|---|---|
| `cpu` | `#78a9ff` | `#2458c6` | Processeur |
| `ram` | `#f2a65a` | `#c2610f` | Mémoire, en tracé seulement |
| `net` | `#7cc4c0` | `#0f766e` | Réseau entrant (sortant : `accent`) |
| `success` | `#52c48d` | `#1e7f4f` | Normal, en ligne, à jour |
| `warning` | `#e8b85a` | `#9a6500` | À surveiller, ancien |
| `danger` | `#f26b5e` | `#c8372d` | Critique, en échec, injoignable |
| `info` | `#78a9ff` | `#2458c6` | Information |

**Texte sur sa propre teinte.** Un badge ou un avis pose un état sur un fond à 12 ou 16 % de la même couleur. En thème clair, le jeton d'état y descend sous 4,5:1. Utiliser alors `success-ink`, `warning-ink`, `danger-ink` ou `info-ink` (`bg-warning/12 text-warning-ink`). En thème sombre, ces jetons valent l'état lui-même.

**Contrastes calculés** (WCAG 2.2 AA : 4,5:1 pour le texte, 3:1 pour un tracé) :

| Couple | Sombre | Clair |
|---|---|---|
| `text-muted`, sur la surface la moins favorable (`elevated`) | 5,01 | 4,88 |
| `text-secondary`, sur `elevated` | 7,82 | 7,53 |
| `warning` sur le fond de page | 10,52 | 4,50 |
| `danger` sur le fond de page | 6,47 | 4,71 |
| Texte `-ink` sur sa teinte à 16 %, dans un panneau (le moins favorable) | 4,84 | 5,27 |
| Tracé `ram` sur un panneau | 8,87 | 4,19 |

`success`, `warning` et `danger` ne s'écrivent pas en texte sur `elevated` en thème clair : ils y sont entre 4,18 et 4,39.

## 4. Typographie

Instrument Sans pour l'interface et les chiffres, toujours tabulaires. IBM Plex Mono pour les identifiants techniques seulement : hôte, conteneur, chemin, interface, noyau.

| Rôle | Taille | Graisse |
|---|---|---|
| Titre de page, état général | 28 px | 600 |
| Valeur d'une jauge | 40 px, ou 27 px dans une jauge étroite | 600 |
| Titre de section | 18 px | 600 |
| Titre de panneau | 14,5 px | 600 |
| Texte courant | 13 à 14 px | 400 |
| Note, légende | 12 à 12,5 px | 400 |

12 px est le minimum. Libellés en casse normale, jamais en capitales espacées. La hiérarchie vient de la taille et de l'encre, pas du nombre de graisses.

## 5. Espacement, formes et profondeur

- **Pas de 4 px.** 16 px entre deux panneaux d'une même rangée, 20 px entre deux zones, 16 à 20 px à l'intérieur d'un panneau.
- **Largeur** : contenu limité à 1480 px. Barre latérale de 240 px, ou 64 px repliée.
- **Rayons** : `sm` 4, `md` 7 (boutons, lignes), `lg` 10 (champs), `xl` 12 (panneaux), `2xl` 14 (tableau des jauges).
- **Profondeur** : bordure fine partout. `shadow-panel` pour le seul panneau des jauges ; `shadow-overlay` pour les menus et fenêtres superposées.
- **Dégradés** : deux emplois, l'arc d'une jauge et le remplissage sous une courbe, chacun d'une seule teinte vers la transparence.

## 6. Mouvement

| Élément | Durée | Courbe |
|---|---|---|
| Arc et voyant d'une jauge | 600 ms | `ease-dial` |
| Survol, changement de couleur | 150 à 300 ms | par défaut |
| Barre latérale | 200 ms | par défaut |
| Notification | 160 ms | `ease-out` |

Un mouvement accompagne un changement de valeur ou une action. Rien ne tourne ni ne clignote en continu, sauf un chargement ou une actualisation en cours. Avec `prefers-reduced-motion`, plus rien ne bouge : une règle globale coupe les transitions CSS et `useReducedMotion` celles d'ECharts.

## 7. Composants

| Composant | Rôle | À savoir |
|---|---|---|
| `ui/Panel` | Surface titrée | `level="section"` ouvre une partie de page (`h2`), `block` est un de ses éléments (`h3`) |
| `ui/MetricGauge` | Mesure bornée avec seuils | `state` : `ok`, `stale`, `none` ; décrite en texte pour les lecteurs d'écran |
| `ui/StatusRing` | État général | Une fois par page |
| `ui/StateBar` | Répartition d'un ensemble par état | Chaque état est écrit avec son nombre ; un état à zéro n'a pas de couleur |
| `ui/StatusDot` | Voyant d'une ligne | Toujours à côté du mot |
| `ui/Badge` | Étiquette courte | Texte en `-ink` |
| `ui/Sparkline` | Tendance sans axe | À côté d'une valeur écrite, jamais seule |
| `ui/SegmentedTabs` | Période, filtre | Cinq choix au plus |
| `ui/Select` | Liste | `compact` dans les en-têtes |
| `ui/LinkButton` | Lien vers une page, à l'aspect d'un bouton | Partage `buttonClass` avec `ui/Button` ; un bouton agit, un lien change de page |
| `ui/PanelLink` | Lien d'un panneau vers la page qui le détaille | Dans l'en-tête du panneau, avec un chevron |
| `charts/MonitoringChart` | Courbe avec ses chiffres et ses états | Reçoit une option ECharts préparée par un hook |
| `ui/ErrorState`, `ui/LoadingState`, `ui/EmptyState` | États d'une zone | Voir § 8 |
| `layout/AppSidebar`, `layout/TopBar`, `layout/ProfileMenu` | Habillage | Liens et droits dans `layout/navigation.ts` |
| `layout/UpdateNotice` | Mise à jour de MonoOps, en bas de la barre latérale | Absent s'il n'y a rien à signaler ; un texte et une icône, jamais la couleur seule |

### Courbes

- L'axe du temps couvre **toute la période demandée**, même si les mesures commencent plus tard.
- Une interruption de collecte **coupe la courbe** (`breakGaps`) ; elle n'est jamais reliée.
- Un pourcentage va de 0 à 100. La mémoire est tracée jusqu'à sa capacité, repérée par un trait en tirets. Le réseau est en miroir : entrant au-dessus, sortant en dessous.
- Les courbes de la vue d'ensemble partagent leur repère : pointer un instant sur l'une le montre sur toutes.
- Les chiffres utiles sont écrits dans l'en-tête du panneau et servent de légende.
- Les périodes viennent de `availableRanges` : une période que la rétention ne couvre pas n'est pas proposée.

## 8. États

| État | Présentation |
|---|---|
| Chargement | Silhouette de la zone, à ses dimensions |
| Vide | Phrase dans un creux (`inset`) : ce qui manque, sans reproche |
| Erreur sans donnée | `ErrorState` avec la cause et « Réessayer » |
| Erreur avec d'anciennes valeurs | Les valeurs restent, avec un avis et « Réessayer » |
| Ancien | Valeurs grisées, « Périmé », âge dans l'en-tête |
| Manager injoignable | Anneau en tirets, pastille rouge datée, dernières valeurs grisées |

Une zone échoue seule. La page entière n'affiche une erreur que si rien ne peut être montré.

**Textes.** Dire ce qui se passe, puis ce qu'on peut faire : « Docker ne répond pas. États connus il y a 5 min. » Phrases courtes, casse normale, pas de point d'exclamation. Le même mot pour la même chose partout : « en ligne », « arrêté », « en échec », « injoignable ».

## 9. Adapter une page existante

1. Remplacer les cartes par `Panel`, avec le niveau de titre qui convient.
2. Remplacer la carte d'un pourcentage par `MetricGauge` si la mesure a un maximum ; garder un chiffre simple sinon.
3. Passer les courbes à `MonitoringChart` et `historyOption`.
4. Vérifier les états du § 8, puis 1440, 820 et 390 px, dans les deux thèmes, au clavier et avec `prefers-reduced-motion`.
5. Ne retirer aucune information ni action de la page.

À reprendre à cette occasion : les voyants qui clignotent en continu (`pulse`) de Conteneurs, Machine, Configuration et de la connexion ; les avis en `bg-danger/10 text-danger` et `bg-success/10 text-success` de la connexion et de la configuration (texte à passer en `-ink`), et les débits, encore en octets par seconde sur Réseau et Machine alors que la vue d'ensemble est en bits par seconde.

## 10. Affichage et accessibilité

| Largeur | Disposition |
|---|---|
| 1280 px et plus | Quatre jauges de front, courbes sur deux colonnes, barre latérale repliable |
| 640 à 1279 px | Jauges deux par deux, courbes empilées ; sous 1024 px, barre latérale en panneau |
| Moins de 640 px | Une jauge par ligne avec ses détails à droite ; pastille de fraîcheur abrégée |

- Focus visible de 2 px, décalé de 2 px, sur tout élément interactif.
- Cibles d'au moins 24 px ; 32 px pour les boutons d'icône, qui ont tous un `aria-label`.
- Une jauge et une courbe portent une description textuelle de leur contenu.
- Le menu du profil est un `popover` natif : Échap et le clic extérieur le ferment.
- Sur petit écran, la navigation prend le focus à l'ouverture et le rend à la fermeture ; Échap la ferme (`useNavigationPanel`).
- Un seul `h1` par page. Sur la vue d'ensemble, c'est l'état général.
