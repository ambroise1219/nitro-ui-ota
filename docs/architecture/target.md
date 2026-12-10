# Architecture cible

## 1. Frontières

Le système est un produit d'infrastructure autonome. Il ne contient aucune règle métier Juridicto. Une organisation peut gérer plusieurs projets, chaque projet plusieurs applications, chaque application plusieurs plateformes et environnements.

Les responsabilités sont séparées en quatre blocs :

1. Control Plane : identité, autorisations, applications, runtimes, channels, releases, déploiements, rollbacks, clés, événements et audit.
2. Artifact Storage : objets immuables adressés par leur SHA-256, stockage S3 compatible et distribution CDN facultative.
3. OTA Client : bootstrap natif, vérification, téléchargement, activation transactionnelle, confirmation et rollback.
4. Developer/Admin Tools : CLI autonome et consoles clientes du Control Plane.

```mermaid
flowchart LR
  Dev[Développeur / CI] --> CLI[OTA CLI]
  CLI --> Build[NitroUI Build Adapter]
  Build --> HBC[HBC + asset pack + runtime descriptor]
  CLI --> AdminAPI[Control Plane Admin API]
  HBC --> Store[(S3-compatible Artifact Store)]
  AdminAPI --> DB[(PostgreSQL)]
  AdminAPI --> Store
  Ops[Juridicto Ops Console] --> BFF[Session BFF / signed assertion]
  BFF --> AdminAPI
  AdminAPI --> ClientAPI[Client Update API]
  ClientAPI --> Store
  Client[Mobile App] --> ClientAPI
  Client --> Bootstrap[Native OTA Bootstrap]
  Bootstrap --> Verify[Ed25519 + SHA-256 + runtime check]
  Verify --> Runtime[NitroUI / Hermes Runtime]
  Runtime --> Health[Startup confirmation]
  Health --> ClientAPI
```

Le Control Plane est un service modulaire unique avec un worker léger. Le stockage et la base sont des dépendances externes isolées. Il n'y a pas de microservices par domaine en v1.

## 2. Stack retenue

| Composant | Technologie | Motif |
|---|---|---|
| Control Plane | Node.js LTS + TypeScript + Fastify | Runtime serveur mature, API HTTP et OpenAPI, partage des contrats TypeScript. |
| Validation | JSON Schema + Zod | Contrats versionnés, validation aux frontières et génération des types. |
| Base de données | PostgreSQL dédié | Transactions, contraintes, concurrence de publication, RLS et audit. |
| Accès SQL | `pg` + migrations SQL versionnées | Schéma explicite, contrôle des requêtes et pas de magie ORM. |
| Stockage | S3 compatible; filesystem pour dev/test | Upload direct, objets immuables, séparation du disque VPS. |
| Signatures serveur/CLI | Ed25519 via API crypto standard | Algorithme largement supporté et clé privée séparée des clients. |
| CLI | TypeScript; Bun requis pour l'adaptateur NitroUI | Ergonomie moderne et accès au bundler NitroUI utilisé par le projet. |
| Client | Swift + Kotlin natifs, façade TypeScript | La vérification et le choix du bundle doivent précéder l'exécution JS. |
| Console initiale | Module dans la console Ops existante | Réutilise son design system et son authentification via un BFF mince. |

Pas de Redis au premier jalon. Les événements asynchrones et tâches de validation utilisent une table outbox PostgreSQL et un worker séparé. Un cache peut être ajouté si les mesures démontrent un besoin.

## 3. Modèle multi-tenant

```mermaid
erDiagram
  ORGANIZATION ||--o{ PROJECT : owns
  PROJECT ||--o{ APPLICATION : contains
  APPLICATION ||--o{ APP_PLATFORM : supports
  APPLICATION ||--o{ ENVIRONMENT : has
  APP_PLATFORM ||--o{ RUNTIME_PROFILE : builds
  APP_PLATFORM ||--o{ CHANNEL : exposes
  ENVIRONMENT ||--o{ CHANNEL : scopes
  RUNTIME_PROFILE ||--o{ RELEASE : targets
  APPLICATION ||--o{ RELEASE : owns
  RELEASE ||--o{ RELEASE_ARTIFACT : contains
  ARTIFACT ||--o{ RELEASE_ARTIFACT : referenced_by
  CHANNEL ||--o{ DEPLOYMENT : receives
  RELEASE ||--o{ DEPLOYMENT : deployed_as
  DEPLOYMENT ||--o{ UPDATE_EVENT : observes
  APPLICATION ||--o{ INSTALLATION : tracks
  ORGANIZATION ||--o{ AUDIT_EVENT : records
```

Entités principales :

- `Organization` : frontière de sécurité et de facturation future éventuelle.
- `Project` : groupe logique d'applications.
- `Application` : identité stable de l'app; les identifiants bundle/package restent propres à chaque plateforme.
- `AppPlatform` : iOS, Android ou autre runtime pris en charge.
- `Environment` : development, staging, production ou environnement personnalisé.
- `RuntimeProfile` : runtime natif immuable identifié par un fingerprint.
- `Channel` : flux de distribution propre à une application, plateforme et environnement.
- `Release` : ensemble immuable d'artefacts pour une application, une plateforme et un runtime.
- `Deployment` : décision de distribuer une release sur un channel, avec séquence, rollout et politique.
- `Installation` : identifiant aléatoire pseudonyme créé par le client.
- `UpdateEvent` et `AuditEvent` : télémétrie technique et journal administratif.

Une release ne dépend pas d'un channel. Sa promotion vers staging ou production crée un nouveau deployment qui référence le même release. Un rollback crée lui aussi un nouveau deployment, avec une séquence plus élevée, qui pointe vers une ancienne release saine.

Toutes les tables appartenant à un tenant portent `organization_id`. PostgreSQL RLS est activé comme défense en profondeur; le rôle SQL applicatif n'est ni superuser ni propriétaire des tables. Les clés étrangères et contraintes uniques incluent le tenant.

## 4. Identité du runtime

Le build natif génère un descripteur canonique et un `runtimeFingerprint` SHA-256 embarqué dans le binaire. L'OTA CLI génère le même descripteur pour chaque bundle. Le serveur ne sert que les releases dont le fingerprint correspond exactement à celui du client.

Le fingerprint contient les éléments qui affectent réellement la compatibilité. La version/build native restent aussi dans le descripteur et la télémétrie; ils n'imposent un fingerprint distinct que s'ils changent le runtime embarqué. Cela permet de distinguer deux binaires incompatibles ayant le même numéro de version sans interdire le partage d'un runtime réellement identique.

Le fingerprint contient :

- `applicationId`/`bundleIdentifier`, plateforme et architecture.
- minimum OS/API et configuration de compilation.
- versions NitroUI, `nitro-core`, React, renderer, navigation et modules natifs.
- identifiant SHA-256 du Static Hermes Framework produit par `splitStaticFramework()`.
- version Hermes, hash du compilateur, version HBC et flags de compilation.
- configuration du bundler, plugins, dépendances verrouillées et patches natifs.
- version du contrat de résolution des assets et version du format de manifeste.

Le `framework.id` actuel de NitroUI est un hash SHA-256 du code du framework JavaScript précompilé et est vérifié par le bundle. Il ne couvre pas tous les binaires Swift/Kotlin. Le descripteur OTA doit donc compléter cette identité avec les modules natifs et les paramètres du binaire.

Le fingerprint est une identité exacte, pas une plage de versions. Une compatibilité plus large ne pourra être déclarée que par une règle explicite testée et signée.

### Contrat RuntimeAdapter

Chaque runtime implémente le même contrat fonctionnel. Le contrat est exposé par le SDK partagé, mais ses opérations de confiance restent natives :

```ts
interface RuntimeAdapter {
  describeRuntime(): RuntimeDescriptor
  capabilities(): RuntimeCapabilities
  resolveBootBundle(): BootSelection
  verifyAndStageRelease(input: SignedReleaseInput): Promise<StagedRelease>
  activateOnNextLaunch(releaseId: string): Promise<void>
  confirmStartup(releaseId: string): Promise<void>
  rollbackToPrevious(reason: RollbackReason): Promise<void>
}
```

`resolveBootBundle()` ne fait aucun appel réseau et ne peut retourner qu'un bundle embarqué ou une release locale déjà validée. `verifyAndStageRelease()` vérifie signatures, hashes, application, plateforme et fingerprint avant de rendre un artefact activable. Le runtime NitroUI est le premier adaptateur; les autres runtimes ne sont ajoutés qu'après validation d'un besoin concret.

## 5. Build NitroUI

L'adaptateur NitroUI utilise `nitro-ui-bundler/release` et `bundleStaticFramework()` pour iOS et Android. Il ne doit pas utiliser `bundleRelease()` seul pour une release OTA destinée à un binaire Static Hermes.

Le pipeline de build natif doit produire :

1. le binaire natif signé par le pipeline de l'application;
2. `runtime.json`, qui décrit le fingerprint embarqué;
3. le `frameworkId` et les paramètres Hermes;
4. le manifeste des modules natifs et assets embarqués;
5. les symboles et source maps conservés en stockage privé pour le diagnostic.

Le build OTA doit régénérer le code framework attendu, comparer son identifiant au `runtime.json` du binaire cible, puis ne publier que le HBC applicatif et les assets externes. Toute divergence bloque la release.

Les source maps contiennent le code source et ne sont jamais distribuées aux clients. Elles sont associées à l'identifiant exact de l'artefact.

## 6. Signature et publication

Deux objets signés sont nécessaires :

- `ReleaseManifest` immuable : application, plateforme, fingerprint, format du bundle, artefacts, tailles, hashes, date, auteur et clé de signature.
- `DeploymentEnvelope` : channel, environnement, séquence monotone, release cible, rollout, classe de changement, politique de distribution et expiration.

Les deux sont sérialisés en JSON canonique RFC 8785 et signés avec Ed25519. Chaque artefact est référencé par SHA-256 et taille. La signature du manifeste authentifie ainsi le lien entre la release et chacun de ses fichiers.

Une clé racine hors ligne signe le jeu de clés publiques. Les clés de release en ligne sont rotatives et révocables. Le client n'embarque que la clé publique racine et les clés publiques nécessaires; aucune clé privée n'est présente dans l'application.

## 7. Cycle de release

```mermaid
stateDiagram-v2
  [*] --> Draft
  Draft --> Uploaded
  Uploaded --> Validating
  Validating --> Ready
  Validating --> Rejected
  Ready --> Published
  Published --> Superseded
  Published --> Revoked
  Ready --> Revoked
  Rejected --> Draft
```

Le statut de release décrit la validité des artefacts. Le statut de deployment décrit la distribution : active, paused, completed ou superseded. La publication est une transaction qui vérifie les permissions, le runtime, les artefacts, les signatures, la policy profile et l'idempotency key avant de faire avancer le pointeur du channel.

## 8. Rollout déterministe et rollback

Chaque rollout possède un identifiant et un sel stable. Le serveur calcule un bucket déterministe à partir d'un HMAC de l'identifiant d'installation et du rollout. Augmenter le pourcentage garde les installations déjà éligibles dans le groupe; un nouveau rollout crée un nouveau groupe.

Les seuils automatiques de pause/rollback exigent un volume minimum, une fenêtre d'observation et un taux d'échec configurable. Un événement isolé ne déclenche jamais un rollback.

Un rollback est un nouveau deployment signé avec une séquence plus élevée qui référence la release précédente. Cela permet au client de rejeter les anciens pointeurs rejoués tout en acceptant un retour arrière autorisé.

## 9. Client OTA et démarrage

Le client natif démarre toujours depuis le dernier bundle validé localement ou le bundle embarqué. La vérification réseau ne bloque jamais l'ouverture de l'application.

1. Lire le pointeur local et détecter une activation précédente non confirmée.
2. Vérifier le manifeste de deployment, sa signature, sa séquence, son app ID, sa plateforme, son channel et son runtime fingerprint.
3. Télécharger dans un dossier temporaire privé.
4. Vérifier SHA-256, taille, format, signature et présence de tous les artefacts.
5. Déplacer atomiquement les fichiers vérifiés vers le répertoire de release.
6. Écrire un pointeur `pending` atomique; ne jamais écraser le bundle en cours d'exécution.
7. Au prochain démarrage, marquer la tentative et lancer le bundle candidat.
8. Attendre le signal `markReady()` émis après le premier rendu et les contrôles critiques.
9. Confirmer la release et conserver la précédente pendant une période de rétention.
10. Si le démarrage suivant trouve une tentative non confirmée, revenir à la précédente release saine.

Le stockage utilise les répertoires privés de l'application, avec permissions restrictives et exclusion des sauvegardes système si approprié. Le bundle embarqué reste un fallback permanent.

## 10. Assets

Les artefacts d'une release peuvent contenir un bundle HBC et un ensemble d'assets externes adressés par hash. Un registre d'assets OTA permet au code applicatif de résoudre les identifiants vers les fichiers locaux validés.

Les ressources importées et intégrées au binaire natif restent immuables. Une mise à jour d'un module natif, d'une permission, d'un renderer, d'une police ou image native importée impose un nouveau binaire. Le premier jalon n'implémente pas de delta updates ni de déduplication sophistiquée.

## 11. API et authentification

Deux espaces d'API sont séparés :

- Admin : applications, runtimes, environments, channels, releases, artifacts, deployments, keys, permissions, audit et analytics. Authentification utilisateur/CLI, RBAC, pagination, idempotence et audit.
- Client : update check, récupération de manifestes, téléchargement d'artefacts et remontée d'événements. Identifiant public d'application uniquement pour le routage; aucune permission d'administration.

Le client mobile n'a aucun secret d'administration. Les installations utilisent un identifiant aléatoire pseudonyme. L'attestation App Attest/Play Integrity pourra être ajoutée après le premier jalon.

Pour Juridicto, la console Ops utilise un BFF same-origin qui valide le cookie de session et le CSRF puis transmet une assertion signée et courte au Control Plane. Le Control Plane conserve ses propres rôles et audit logs. Le BFF ne contient aucune logique de release.

## 12. Stockage et exploitation

Le Control Plane utilise PostgreSQL dédié. Les artefacts sont stockés dans un bucket S3 compatible privé, avec clés content-addressed, politique empêchant l'écrasement, checksums, rétention et URLs pré-signées. Un CDN peut être ajouté devant les objets immuables sans modifier le protocole.

Le VPS actuel est à environ 92 % d'occupation disque. Le bucket de production doit donc être externe au filesystem Juridicto. Un backend filesystem reste disponible pour les tests locaux.

Le service est déployé comme conteneur distinct, avec rootfs read-only, utilisateur non privilégié, limites de ressources, secrets injectés au runtime, réseau privé vers PostgreSQL et exposition HTTPS via le reverse proxy. Les clés privées ne sont jamais montées dans le conteneur de la console.

## 13. Console

Le module initial est intégré à la console Ops Juridicto en réutilisant ses composants, tokens, navigation, tableaux, notifications et patterns de formulaire. Il affiche dashboard, applications, runtimes, channels, releases, deployments, rollout, installations, événements, audit et gestion des clés selon permissions.

Le backend Juridicto ne devient pas le Control Plane. Le BFF est une passerelle d'identité et de transport. Une console indépendante pourra utiliser directement l'API Admin plus tard.

## 14. Périmètre v1

Dans le premier jalon : NitroUI iOS/Android, bundle HBC, assets externes explicitement déclarés, Ed25519, SHA-256, PostgreSQL, stockage S3, CLI, API admin/client, channels, rollout déterministe, pause/reprise, rollback, événements et module Ops.

Reportés : Expo/React Native adaptateurs, deltas, CDN propriétaire, billing, gestion commerciale, multi-région, attestation forte obligatoire, auto-scaling et console autonome.

Le projet reste open source et auto-hébergeable; aucun fournisseur cloud unique ne fait partie du protocole.
