# OTA Platform

Plateforme ouverte et auto-hébergeable de distribution de mises à jour pour plusieurs applications mobiles et plusieurs runtimes.

Le moteur, l'API, le stockage, les signatures, la CLI et les SDK sont indépendants des applications clientes. Juridicto est le premier client prévu et sa console Ops sera la première interface d'administration.

## État

Le vertical slice local est implémenté : Control Plane Fastify/PostgreSQL avec isolation RLS, artefacts immuables, signatures Ed25519, cycle release/channel/rollout/rollback, attestation Apple et Google côté serveur, CLI, client transactionnel de référence et patch natif NitroUI 0.3.0.

Le scénario d'acceptation local utilise deux applications isolées, de vraies requêtes HTTP, PostgreSQL jetable, la CLI compilée et des signatures vérifiées. Les tests hôtes Swift/Java ne sont pas des tests de démarrage sur téléphone. Le transport mobile natif, les fournisseurs d'attestation en conditions réelles, le stockage S3 réel et les validations de distribution restent des prérequis à la production. Aucun service de production n'a été déployé.

## Démarrage local

Prérequis : Bun (version indiquée dans package.json), Node.js 22 ou ultérieur, PostgreSQL 17 et Python 3 pour le script de recette isolée.

```sh
bun install --frozen-lockfile
bun run --filter '*' --if-present typecheck
bun run --filter '*' --if-present build
PG_BIN=/path/to/postgresql-17/bin scripts/test-postgres-local.sh
```

La suite crée sa propre base locale et des identités jetables. Voir le guide d'exploitation pour activer les tests optionnels du vrai bundler NitroUI et des outils natifs hôtes.

## Documentation

- [Audit technique historique Phase 0](docs/audit/phase-0.md)
- [Architecture cible](docs/architecture/target.md)
- [Identité runtime et provenance](docs/architecture/runtime-identity.md)
- [Contrats du protocole v1](docs/protocol/v1.md) · [Référence HTTP API v1](docs/protocol/api-v1.md)
- [Control Plane et API release](apps/control-plane/README.md) · [Cycle de release](apps/control-plane/RELEASE-LIFECYCLE.md)
- [Threat model](docs/security/threat-model.md) · [Attestation native](docs/security/attestation.md)
- [Décisions architecturales](docs/decisions/README.md)
- [Plan d'implémentation et jalons](docs/roadmap/implementation-plan.md)
- [Développement local](docs/development.md) · [Exploitation et recette](docs/operations/vertical-ota.md) · [Récupération et gates](docs/operations/recovery.md)
- [CLI](packages/cli/README.md) · [Adaptateur NitroUI](packages/nitro-adapter/README.md)
- [Client transactionnel](packages/client-core/README.md) · [Patch natif](packages/nitroui-native-patch/README.md)

## Principes

- Isolation stricte par organisation, projet et application.
- Releases et artefacts immuables.
- Compatibilité vérifiée par empreinte de runtime, pas seulement par version de l'application.
- Signature Ed25519 et empreintes SHA-256 vérifiées nativement avant activation.
- Activation transactionnelle au prochain démarrage, confirmation de santé et rollback local.
- API d'administration distincte de l'API publique des clients mobiles.
- Stockage S3 compatible; stockage local réservé au développement.
- Pas de facturation SaaS ni de dépendance à Expo Updates dans le cœur du système.

## Licence

Le projet est destiné à être open source et auto-hébergeable. Le dépôt est public, mais aucune licence open source n’a encore été choisie ni ajoutée. La visibilité publique n’accorde pas à elle seule une licence de réutilisation.
