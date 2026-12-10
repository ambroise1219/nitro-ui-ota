# Décisions architecturales (ADR)

## ADR-001 — Control Plane indépendant

Statut : proposé.

Le moteur OTA est un service autonome. Juridicto fournit un client console et un BFF d'identité. Aucune règle métier, base SQLite ou logique de release Juridicto ne pénètre dans le Control Plane. Cette frontière permet de connecter une seconde application sans modifier le moteur.

## ADR-002 — PostgreSQL et stockage S3 compatible

Statut : proposé.

PostgreSQL dédié porte les données transactionnelles, RLS, audit et concurrence de publication. Les artefacts immuables sont stockés dans un bucket S3 compatible externe, adressés par SHA-256. Le filesystem local sert uniquement aux tests. Redis est reporté tant qu'un besoin mesuré n'existe pas.

Motif : le backend Juridicto est SQLite et l'hôte de production a environ 92 % de disque utilisé; ses volumes ne sont pas une cible adaptée aux artefacts OTA.

## ADR-003 — Runtime fingerprint exact et HBC app-only

Statut : proposé.

Une release est liée à un fingerprint natif exact. NitroUI compile l'application en HBC séparé du Static Hermes Framework. Le bundler OTA doit utiliser `bundleStaticFramework()` et comparer l'identifiant du framework au descripteur embarqué. `bundleRelease()` seul n'est pas accepté pour un client NitroUI Release utilisant Static Hermes.

Motif : les numéros de version et la version Hermes seule ne garantissent pas que les modules natifs et le framework précompilé sont compatibles.

## ADR-004 — Signatures et séquence de deployment

Statut : proposé.

Ed25519 signe le manifeste de release et l'enveloppe de deployment; SHA-256 authentifie chaque artefact. Une racine hors ligne signe les clés de release rotatives. Les deployments portent une séquence monotone par channel/runtime. Un rollback est un nouveau deployment qui référence une release antérieure.

Motif : cette séparation authentifie à la fois le contenu immuable et la décision de distribution, tout en empêchant le rejeu d'un ancien pointeur.

## ADR-005 — Adaptateur NitroUI et hooks natifs

Statut : proposé.

Le client OTA ne remplace pas le runtime NitroUI. iOS doit obtenir un point d'extension de résolution de bundle en production; Android doit exposer un `resolveBundleFile()` protégé appelé par `NitroActivity.startBundled()`. Le cycle de vie et la session Hermes restent gérés par NitroUI.

Motif : le `DevLoader` iOS est documenté pour le serveur de développement et le démarrage Android est privé. Réimplémenter l'hôte entier augmenterait le risque de régression.

## ADR-006 — Profils de conformité des stores

Statut : proposé.

Chaque deployment déclare un profil de distribution et une classe de changement. Les builds App Store iOS bloquent les changements qui introduisent ou modifient des fonctionnalités selon la règle 2.5.2; les changements natifs passent par une release store. Android n'accepte que du code interprété dans le cadre de l'exception Play, sans téléchargement de DEX/JAR/SO/APK.

Motif : le moteur ne doit pas être un moyen de contourner la revue Apple ou Google.
