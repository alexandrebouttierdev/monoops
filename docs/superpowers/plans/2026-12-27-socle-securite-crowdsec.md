# Socle Sécurité et CrowdSec : plan de réalisation

> Lot 2 de `docs/superpowers/specs/2026-12-27-module-securite-design.md`. Maquettes validées le 27 décembre 2026. Exécuté dans la session, tests d'abord.

**But :** voir dans MonoOps ce que CrowdSec détecte et bloque, en lecture seule, en natif et en Docker, sans rien changer pour une installation sans source.

**Principe :** une source = une connexion configurée = une goroutine. Le superviseur les démarre, les redémarre et les arrête. Les données sont lues, bornées, nettoyées, puis stockées ; les pages ne lisent que la base.

## Contraintes

- Aucune dépendance Go ou npm nouvelle. Migration additive.
- Sans source : aucune goroutine de collecte, aucun port, aucune requête, dashboard inchangé.
- Le client CrowdSec n'émet que la connexion (`POST /v1/watchers/login`) et des `GET` ; un test le vérifie.
- Secrets scellés, liés à leur source, jamais journalisés ni renvoyés. Changer l'adresse oblige à ressaisir le secret.
- Une valeur que l'accès ne permet pas de lire est absente, jamais zéro.
- L'interface ne montre que ce qui fonctionne : pas d'option Suricata avant le lot 3.

## Écart avec l'architecture, constaté à l'essai

`since` filtre les alertes sur la date de **début** de l'attaque, pas sur leur création (vérifié sur CrowdSec 1.8.3). Une attaque lente, commencée dix heures plus tôt et signalée à l'instant, échappe donc à une fenêtre de 5 minutes. MonoOps lit à la place les dernières alertes **créées**, la liste étant triée par création décroissante, et élargit la lecture (100, puis 1 000, puis 5 000) tant qu'il n'en reconnaît aucune.

## Tâches

### 1. Données et domaine

- `migrations/022_security_sources.sql` : `security_sources`, `security_events`, `security_event_counts`, `security_decisions`, réglage de conservation, deux types de règles d'alerte et leurs règles par défaut.
- `domain/security_source.go` : source, réglages, secrets, états, étapes du test, validation. `domain/security_event.go` : événement, décision, sévérité, filtres, synthèse, nettoyage du texte hostile.
- Tests : validation en tableau, HTTP en clair, nettoyage, bornes.

### 2. Client CrowdSec

- `adapters/crowdsec` : connexion, alertes, décisions, test en quatre étapes. Adresse IP contrôlée au moment de la connexion, aucune redirection, aucun proxy, réponse bornée et lue élément par élément.
- Tests avec les réponses réelles de CrowdSec 1.8.3 : session renouvelée une seule fois, erreurs classées, adresses refusées, uniquement `POST login` et `GET`.

### 3. Stockage

- `adapters/sqlite/security_source_repository.go` (Ent) et `security_event_store.go` (SQL, comme les métriques : insertion sans doublon et agrégats).
- Tests sur une vraie base : doublons, comptage, décisions levées et expirées, curseur, purge par âge et par nombre.

### 4. Collecte

- `usecase/security_sources.go` : superviseur, cycle, espacement après échec, configuration, test. `usecase/security_events.go` : lecture et purge.
- Tests : démarrage, arrêt, changement, panne isolée, clé Bouncer sans alertes.

### 5. API et alertes

- `delivery/http/security_module.go` : routes du § 5 de l'architecture, droit `security:manage`, portée de jeton `security:read`, audit.
- Règles `security_source` et `security_events`, textes des notifications.
- Tests par rôle, absence d'adresse et de secret pour les non-administrateurs.

### 6. Interface

- `src/lib/api/securityModule.ts`, `src/lib/securityModule.ts`, `src/features/security/` : Synthèse, Événements, CrowdSec, Sources ; section du Dashboard ; types de règles d'alerte.
- États : première lecture, à jour, aucune alerte, données datées, injoignable, clé Bouncer.

### 7. Essais réels, documentation, contrôles

- CrowdSec 1.8.3, sans accès Internet, avec le programme natif puis avec l'image Docker.
- Contrat d'API, modèle de données, architecture, sécurité, périmètre, tests, README, guide CrowdSec avec matrice de compatibilité.
- `scripts/verify.sh`, `scripts/container_test.sh`, audits.

## Hors de ce lot

Suricata (lot 3), ingestion HTTP (lot 4), toute action sur les décisions.
