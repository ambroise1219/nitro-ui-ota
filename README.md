# OTA Platform

Plateforme ouverte et auto-hébergeable de distribution de mises à jour pour plusieurs applications mobiles et plusieurs runtimes.

Le moteur, l'API, le stockage, les signatures, la CLI et les SDK sont indépendants des applications clientes. Juridicto est le premier client prévu et sa console Ops sera la première interface d'administration.

## État

- Phase 0 — audit technique et architecture cible : terminée et documentée.
- Aucun moteur OTA ni service de production n'a encore été déployé.
- Le client NitroUI de Juridicto est un build de prévisualisation; il ne constitue pas encore un binaire de production apte à recevoir des OTA.

## Documentation

- [Audit technique Phase 0](docs/audit/phase-0.md)
- [Architecture cible](docs/architecture/target.md)
- [Contrats du protocole v1](docs/protocol/v1.md)
- [Threat model](docs/security/threat-model.md)
- [Décisions architecturales](docs/decisions/README.md)
- [Plan d'implémentation](docs/roadmap/implementation-plan.md)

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

Le projet est destiné à être open source et auto-hébergeable. Le choix de licence reste à décider avant la première publication publique.
