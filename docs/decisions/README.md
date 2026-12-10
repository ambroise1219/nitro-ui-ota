# Décisions architecturales (ADR)

## ADR-001 — Control Plane indépendant

Statut : décision historique; voir l’état d’implémentation ci-dessous.

Le moteur OTA est un service autonome. Juridicto fournit un client console et un BFF d'identité. Aucune règle métier, base SQLite ou logique de release Juridicto ne pénètre dans le Control Plane. Cette frontière permet de connecter une seconde application sans modifier le moteur.

## ADR-002 — PostgreSQL et stockage S3 compatible

Statut : décision historique; voir l’état d’implémentation ci-dessous.

PostgreSQL dédié porte les données transactionnelles, RLS, audit et concurrence de publication. Les artefacts immuables sont stockés dans un bucket S3 compatible externe, adressés par SHA-256. Le filesystem local sert uniquement aux tests. Redis est reporté tant qu'un besoin mesuré n'existe pas.

Motif : le backend Juridicto est SQLite et l'hôte de production a environ 92 % de disque utilisé; ses volumes ne sont pas une cible adaptée aux artefacts OTA.

## ADR-003 — Runtime fingerprint exact et HBC app-only

Statut : décision historique; voir l’état d’implémentation ci-dessous.

Une release est liée à un fingerprint natif exact. NitroUI compile l'application en HBC séparé du Static Hermes Framework. Le bundler OTA doit utiliser `bundleStaticFramework()` et comparer l'identifiant du framework au descripteur embarqué. `bundleRelease()` seul n'est pas accepté pour un client NitroUI Release utilisant Static Hermes.

Motif : les numéros de version et la version Hermes seule ne garantissent pas que les modules natifs et le framework précompilé sont compatibles.

## ADR-004 — Signatures et séquence de deployment

Statut : décision historique; voir l’état d’implémentation ci-dessous.

Ed25519 signe le manifeste de release et l'enveloppe de deployment; SHA-256 authentifie chaque artefact. Une racine hors ligne signe les clés de release rotatives. Les deployments portent une séquence monotone par channel/runtime. Un rollback est un nouveau deployment qui référence une release antérieure.

Motif : cette séparation authentifie à la fois le contenu immuable et la décision de distribution, tout en empêchant le rejeu d'un ancien pointeur.

## ADR-005 — Adaptateur NitroUI et hooks natifs

Statut : décision historique; voir l’état d’implémentation ci-dessous.

Le client OTA ne remplace pas le runtime NitroUI. iOS doit obtenir un point d'extension de résolution de bundle en production; Android doit exposer un `resolveBundleFile()` protégé appelé par `NitroActivity.startBundled()`. Le cycle de vie et la session Hermes restent gérés par NitroUI.

Motif : le `DevLoader` iOS est documenté pour le serveur de développement et le démarrage Android est privé. Réimplémenter l'hôte entier augmenterait le risque de régression.

## ADR-006 — Profils de conformité des stores

Statut : décision historique; voir l’état d’implémentation ci-dessous.

Chaque deployment déclare un profil de distribution et une classe de changement. Les builds App Store iOS bloquent les changements qui introduisent ou modifient des fonctionnalités selon la règle 2.5.2; les changements natifs passent par une release store. Android n'accepte que du code interprété dans le cadre de l'exception Play, sans téléchargement de DEX/JAR/SO/APK.

Motif : le moteur ne doit pas être un moyen de contourner la revue Apple ou Google.

## ADR-007 — Reçus de distribution et preuve de santé limitée

Statut : implémenté dans le vertical slice local.

Chaque livraison éligible produit un reçu immuable dans la transaction tenant. Les événements attestés sont liés à ce reçu; l'administrateur ne peut pas insérer des événements client. Le rollback exige un signal de démarrage confirmé pour un déploiement antérieur du même runtime, sans échec ultérieur pour l'installation témoin. La confirmation reste déclarative, pas une preuve physique de santé.

## ADR-008 — Générations immuables et activation transactionnelle

Statut : implémenté localement, validation appareil en attente.

Le build publie une génération complète via un changement atomique de lien, conserve les anciennes générations épinglées, et utilise des descripteurs de fichier contrôlés pendant le calcul des empreintes. Le client de référence persiste activation et séquence avec SQLite; les hooks natifs ont un journal propre et un fallback embarqué. Les répertoires parents et les outils doivent être contrôlés par l'opérateur : la protection portable ne constitue pas un snapshot atomique hostile. Voir le guide d'exploitation et les README des packages pour les limites.


## ADR-009 — Contract boundaries of the implemented slice

Status: implemented and locally tested; production acceptance pending.

- ADR-001: the engine is independent; application-specific consoles are external consumers with server-side scoped tokens, not engine modules.
- ADR-002: PostgreSQL dedicated roles, RLS and filesystem/S3 storage ports are implemented. The actual download endpoint uses short-lived HMAC digest capabilities, not direct S3 URLs. Real S3 acceptance remains pending.
- ADR-003: the strict runtime descriptor and signed build provenance registration are implemented. Fingerprints omit descriptive native version/build; see [runtime identity](../architecture/runtime-identity.md).
- ADR-004: release and deployment are separately signed. The release manifest is immutable and the channel sequence increases on publish, rollout change and rollback. Clients preserve the high-water mark across runtime updates within the same application/platform/environment/channel scope. Signed root keysets and automated revocation remain planned.
- ADR-005: a version-pinned patch adds signed native staging and a durable boot journal with host-tested recovery. It is not a complete native downloader, attestation transport or general canonical JSON parser.
- ADR-006: public-store distribution requires an explicit evaluator; the default configuration has none. Attestation and compatibility are not store authorization.

The [operations guide](../operations/vertical-ota.md) and [recovery guide](../operations/recovery.md) specify actual behavior and outstanding acceptance gates.
