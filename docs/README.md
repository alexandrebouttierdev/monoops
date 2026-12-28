# Documentation MonoOps

MonoOps est un outil auto-hébergé de supervision et d'administration d'une machine Linux. Cette page sert de point d'entrée : choisissez votre parcours, puis ouvrez le document adapté.

> **Périmètre à connaître :** MonoOps supervise la machine sur laquelle son Manager s'exécute. Il ne déploie pas d'agent de supervision distant et ne centralise pas les métriques de plusieurs serveurs. Le module Sécurité constitue une exception limitée : il peut lire les événements CrowdSec ou Suricata provenant d'un autre équipement, sans administrer ces outils.

## Commencer

| Votre objectif | À consulter |
|---|---|
| Comprendre ce que fait MonoOps et ses limites | [Présentation et fonctionnalités](../README.md#fonctionnalités) |
| Installer MonoOps sur Linux avec systemd | [Installation native](../README.md#installer-ou-mettre-à-jour) |
| Déployer MonoOps avec Docker Compose | [Installation Docker](../README.md#installer-avec-docker) |
| Effectuer la première connexion et découvrir les fonctions | [Guide d'utilisation](../README.md#guide-dutilisation) |
| Configurer les variables et les options | [Configuration](../README.md#configuration) |
| Sauvegarder la base, récupérer un accès ou diagnostiquer un problème | [Exploitation](../README.md#exploitation) |
| Connecter CrowdSec, Suricata ou OPNsense | [Guide du module Sécurité](./SECURITY_MODULE.md) |

## Guides fonctionnels

- [Module Sécurité](./SECURITY_MODULE.md) — connexion à CrowdSec et Suricata, réception syslog, configuration OPNsense, droits, alertes, données conservées et dépannage.
- [Modules d'administration](./SPEC_ADMINISTRATION.md) — comptes, rôles, journal système, services, alertes, sauvegardes, tâches planifiées et actions autorisées.
- [Collecte et formules des métriques](./METRICS_COLLECTION.md) — origine et calcul des mesures système et Docker.
- [Exigences de sécurité](./SECURITY.md) — authentification, privilèges, frontière Docker, données et déploiement.
- [Modèle de données](./DATA_MODEL.md) — tables SQLite, relations, séries temporelles et migrations.

## Références techniques

| Document | Utilité |
|---|---|
| [Architecture](./ARCHITECTURE.md) | Couches, composants, collecte, planification et modes de déploiement |
| [Contrats API](./API_CONTRACTS.md) | Routes, paramètres, réponses, erreurs et pagination |
| [Spécification produit](./PRODUCT_SPEC.md) | Périmètre, décisions produit, fonctionnalités livrées et limites |
| [Stratégie de tests](./TESTING.md) | Tests backend, frontend et parcours transverses |
| [Règles de code](./CODE_RULES.md) | Conventions Go, React/TypeScript, sécurité, dépendances et Git |
| [Système de design](../DESIGN.md) | Identité visuelle, composants, états et accessibilité |

## Statut et niveau de validation

Les documents n'ont pas tous le même objectif :

- **Guide utilisateur** : explique comment installer, configurer et exploiter une fonction.
- **Spécification produit** : décrit le périmètre décidé et distingue les fonctions livrées des limites.
- **Référence technique** : décrit le comportement exact du code, notamment les contrats API, le modèle de données et les règles de sécurité.

Une fonction indiquée comme optionnelle peut nécessiter un paquet système, une unité systemd, une règle polkit ou un réglage explicite. Une intégration indiquée comme « non essayée » est implémentée mais n'a pas été validée sur l'équipement réel mentionné. Consultez toujours la section **Limites** du guide concerné avant un déploiement en production.

## Contribuer

Avant toute modification, lire [AGENTS.md](../AGENTS.md) et [les règles de code](./CODE_RULES.md). Les changements de code doivent être accompagnés des tests et de la mise à jour des documents concernés. Les commits suivent Conventional Commits ; la documentation et l'interface sont rédigées en français.
