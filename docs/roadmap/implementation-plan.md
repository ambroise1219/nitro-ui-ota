# Plan d'implémentation

Les listes ci-dessous sont les objectifs historiques. Le tableau d’état final distingue les fonctionnalités livrées localement et les écarts.

Le code ne commence qu'après l'établissement de l'architecture et des contrats v1 dans les documents Phase 0. Chaque phase doit produire un résultat démontrable.

## Phase A — Audit et architecture

Statut : terminée; les documents Phase 0 sont écrits. La phase suivante commence après revue de l'architecture.

- Inventaire des dépôts, du client NitroUI, de l'ancien Expo, de la console Ops et de l'infrastructure réelle.
- Vérification du pipeline HBC/Static Hermes sur iOS et Android.
- Vérification des APIs de bootstrap natives et des assets.
- Analyse Apple App Store et Google Play.
- Architecture cible, modèle multi-tenant, protocoles, threat model, ADR et plan de validation.

Critère de sortie : les contrats et décisions sont documentés; les limites iOS/Android et les prérequis de production sont explicites.

## Phase B — Control Plane

- Initialiser le service TypeScript/Fastify et l'API OpenAPI v1.
- Créer les migrations PostgreSQL et les politiques RLS.
- Implémenter organizations, projects, applications, plateformes, environments, runtimes, channels et RBAC.
- Implémenter stockage objet S3, upload direct, validation des artefacts et immutabilité.
- Implémenter ReleaseManifest, DeploymentEnvelope, Ed25519, keyset et rotation.
- Implémenter release state machine, publication idempotente, promotion et rollback.
- Implémenter Client API, rollout déterministe, ingestion d'événements et audit.
- Écrire tests d'isolation tenant, autorisations, signature, hash, idempotence et concurrence.

Critère de sortie : un client de test peut récupérer un manifeste signé pour une application et un runtime compatibles; les autres tenants et runtimes sont rejetés.

## Phase C — Client NitroUI

- Contribuer ou maintenir le hook `BundleResolver` iOS et `resolveBundleFile()` Android dans NitroUI.
- Générer et embarquer `runtime.json` pendant le build natif.
- Ajouter vérification native Ed25519 et SHA-256 avant activation.
- Ajouter stockage privé, téléchargement staging, pointeur atomique et rétention.
- Ajouter `markReady()` natif après le premier rendu et les contrôles critiques.
- Implémenter startup guard, rollback précoce, offline fallback et révocation.
- Ajouter registre d'assets externes basé sur le manifeste.
- Valider sur simulateur et appareils réels iOS/Android.

Critère de sortie : une mise à jour signée est téléchargée, vérifiée, activée au prochain démarrage, confirmée; un crash avant confirmation déclenche le rollback.

## Phase D — CLI

- `ota login`, `ota logout`, `ota apps list`, `ota apps create`.
- `ota app configure`, `ota runtime inspect`, `ota doctor`.
- `ota build --app ... --platform ...` avec adaptateur NitroUI et comparaison du framework fingerprint.
- `ota release create`, `ota release validate`, `ota release inspect`, `ota release publish`.
- `ota rollout set`, `pause`, `resume`, `ota rollback`, `ota channels list`.
- Configuration versionnable sans secrets; tokens via environnement ou stockage local sécurisé.
- Codes de sortie stables et sortie JSON pour CI/CD.

Critère de sortie : un pipeline CI peut produire, valider et publier une release staging sans console graphique.

## Phase E — Console Juridicto

- Ajouter la section Mises à jour à la console Ops existante.
- Ajouter le BFF same-origin avec validation session + CSRF et assertion signée vers le Control Plane.
- Afficher dashboard, apps, runtimes, releases, channels, deployments, rollouts, installations, événements et audit.
- Implémenter permissions OTA distinctes pour lecture, applications, publication, déploiements, rollback et clés.
- Confirmer les opérations sensibles et journaliser chaque mutation.

Critère de sortie : l'équipe administre une release complète depuis Ops; les actions non autorisées sont refusées par le backend.

## Phase F — Durcissement

- Scénarios de panne obligatoires : coupure réseau, fichier incomplet, hash invalide, signature invalide, manifeste corrompu, mauvais app ID, mauvais runtime, crash précoce, crash avant santé, espace insuffisant, serveur indisponible, release révoquée, publications concurrentes, arrêt pendant activation et rollback.
- Tests de charge sur update-check, upload, événement et download.
- Audit de sécurité et vérification de l'isolation multi-tenant.
- Observabilité, alertes, seuils de rollout, rétention et procédure d'incident.
- CI native iOS/Android, tests sur appareils et publication des packages.
- Documentation self-hosting, contribution, mise à niveau, sauvegarde et récupération.

Critère de sortie : scénario end-to-end complet sur deux applications indépendantes et preuve qu'un runtime incompatible ne reçoit jamais une release.

## Jalons de validation

1. Binaire natif Juridicto de production avec identifiants et signatures de production valides.
2. Release staging sur iOS et Android avec fingerprint exact.
3. Téléchargement, vérification et activation sur appareils physiques.
4. Confirmation de santé et rollback automatique après crash simulé.
5. Rollback manuel depuis Ops.
6. Deuxième application enregistrée et servie par le même Control Plane sans changement du moteur.
7. Test d'isolation croisée entre applications et tenants.

Pas de publication store, de déploiement externe, de rotation de clés de production ni de migration irréversible sans autorisation explicite.


## État de réalisation du vertical slice

| Phase | Implémenté et testé localement | Non livré ou non validé |
|---|---|---|
| A | Architecture et audit | Actualisation avant production |
| B | RLS, rôles, API release/channel, upload via Control Plane, validation/signature, rollout monotone, rollback, attestation serveur, événements/reçus et compteurs | S3 réel, keysets/révocation automatisés, idempotence générale, gestion avancée des clés/analytics |
| C | Empreinte/runtime strict, build HBC, client transactionnel de référence, patch natif signé et récupération testée sur hôte | Intégration native du transport, attestation acquise sur appareil, télémétrie native, registry assets, builds/appareils, stabilité après premier rendu |
| D | CLI de configuration, runtime, build, release et rollout/rollback; exécution contre le serveur réel de test | Login interactif/OIDC et stockage sécurisé local des jetons ne sont pas livrés |
| E | Façade de console externe dans le dépôt consommateur, publication d'une release prête, rollout/rollback, compteurs et rôles testés localement | Déploiement, gestion des clés et upload dans la console; pas de dépendance du moteur sur ce consommateur |
| F | Tests locaux de panne et de concurrence, PostgreSQL réel, signatures, CLI, HBC, Swift/Java hôtes | Charge, audit indépendant, restore réel, CI sur appareils et stockage externe |

Voir [recette reproductible](../operations/vertical-ota.md), [récupération et gates](../operations/recovery.md) et [attestation](../security/attestation.md). Les résultats hôtes ne permettent pas de déclarer une validation physique, ni une autorisation des stores.
