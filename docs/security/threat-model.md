# Threat model

This document describes security objectives, not a certification. See the implementation status and residual risks below, and [the attestation contract](attestation.md).

## 1. Invariants de sécurité

1. Aucun code n'est activé avant vérification cryptographique, intégrité, application, plateforme et runtime.
2. Aucune application ne peut lire les releases, artefacts, deployments ou données d'une autre application/organisation.
3. Aucun secret d'administration ni clé privée n'est embarqué dans un client mobile.
4. Une release publiée et ses artefacts sont immuables.
5. Le client peut toujours démarrer hors ligne avec le bundle embarqué ou la dernière release validée.
6. Une activation ne remplace jamais le bundle actuellement exécuté.
7. Un rollback est une nouvelle décision signée et monotone, pas une réécriture d'historique.
8. Toute mutation d'administration est auditée.
9. Les événements client sont pseudonymisés et minimisés.

## 2. Actifs à protéger

- Clé racine publique embarquée et clé privée racine hors ligne.
- Clés privées de signature des releases.
- Manifeste de release et enveloppe de deployment.
- Bundles HBC, assets et source maps privées.
- Fingerprint runtime et descripteur natif.
- Données multi-tenant et rôles.
- Tokens CLI et assertions de service.
- Pointeur local, bundle actif et release précédente saine.
- Événements de déploiement et audit logs.

## 3. Frontières de confiance

- CI/build → CLI : les artefacts doivent provenir d'un build identifié et reproductible.
- CLI/admin → Control Plane : authentification forte, RBAC, idempotence et audit.
- Control Plane → PostgreSQL : rôle SQL limité, RLS, transactions et contraintes tenant.
- Control Plane → S3 : clés d'objet content-addressed, URLs pré-signées et validation des checksums.
- Réseau → client : HTTPS, mais aucune confiance dans le transport seul.
- Client → runtime natif : frontière critique; vérification et activation exécutées nativement avant Hermes.
- Console Juridicto → BFF → Control Plane : proxy same-origin avec session, CSRF et jetons serveur distincts/scopés; aucun header utilisateur non vérifié.

## 4. Menaces et protections

| Menace | Impact | Protection requise |
|---|---|---|
| Compromission d'un compte administrateur | Publication de code malveillant | MFA/OIDC, RBAC fin, séparation publication/clés/rollback, confirmations, audit append-only. |
| Compromission d'une clé de release | Signature de faux bundles | Clé racine hors ligne, clés de release rotatives, révocation signée, arrêt d'urgence, clé privée isolée. |
| Compromission de la clé racine | Perte de la racine de confiance | Procédure de rotation par nouvelle version native; sauvegarde hors ligne multi-personne. |
| Modification du manifeste | Exécution d'une release altérée | JSON canonique, Ed25519, vérification native avant téléchargement/activation. |
| Altération d'un artefact ou stockage compromis | Injection de code | SHA-256 + taille signés dans le manifeste, objets immuables, bucket privé, URLs courtes. |
| Attaque par rejeu | Retour forcé à une ancienne release | Séquence de deployment monotone persistée; rollback autorisé = nouveau deployment signé. |
| Distribution à une mauvaise application | Exécution dans un autre produit | App public ID + platform + bundle identifier + fingerprint vérifiés côté serveur et client. |
| Runtime incompatible | Crash ou comportement natif incohérent | Fingerprint exact incluant framework Hermes et modules natifs; rejet avant activation. |
| Accès inter-tenant | Fuite d'artefacts ou administration | RLS PostgreSQL, tenant ID dans les clés/contraintes, autorisation sur chaque requête, tests croisés. |
| Vol d'un token CLI | Publication non autorisée | Tokens courts/scopés, stockage hashé, révocation, rotation, pas de token dans les logs. |
| Coupure réseau pendant download | Fichier incomplet | Dossier staging, reprise/abandon, hash final, pointeur atomique seulement après validation. |
| Crash au premier démarrage | Application inutilisable | Marqueur de tentative natif, confirmation de santé, rollback au lancement suivant. |
| Rollback malveillant | Retour à un code vulnérable | Déploiement signé monotone, rôle séparé, motif et audit; vérifier révocation de la release ciblée. |
| Installation ID falsifié | Métriques/cohortes manipulées | ID aléatoire pseudonyme, HMAC côté serveur, limites de débit; attestation liée à la requête obligatoire en production; l’identité d’installation Android reste déclarative. |
| Pipeline CI compromis | Publication d'un artefact malveillant | Provenance du build, permissions CI minimales, secrets séparés, signature uniquement après validation. |
| Violation des règles store | Rejet ou retrait de l'application | Profil de distribution par plateforme, classification de changement, blocage des changements natifs/fonctionnels interdits. |

## 5. Clés et rotation

La clé racine privée est générée et conservée hors ligne. Son rôle est de signer le keyset de clés publiques de release. Le Control Plane peut accéder à une clé de release active via un mécanisme de signature isolé ou un secret manager; il ne stocke jamais la clé privée dans PostgreSQL.

Chaque clé de release a un identifiant, une date de début/fin et un état. La rotation ajoute une nouvelle clé au keyset signé par la racine. La révocation retire immédiatement la confiance accordée à une clé. Le client met à jour et cache le keyset vérifié. Si la racine est compromise, un changement de racine exige une nouvelle version native.

## 6. Isolation multi-tenant

Les routes Admin résolvent l'organisation et le projet depuis l'identité authentifiée, jamais depuis un champ `organizationId` libre fourni par le navigateur. Les requêtes DB utilisent une transaction avec contexte tenant; RLS applique la même frontière. Les tests vérifient l'accès direct par UUID, URL d'artefact, identifiant de release et pagination.

Les endpoints clients n'exposent qu'un identifiant public d'application et une réponse de mise à jour minimale. L'identifiant public n'autorise aucune opération d'administration et ne donne pas accès aux métadonnées privées.

## 7. Stockage local et activation

Les fichiers sont téléchargés dans un répertoire privé temporaire. Le client vérifie la signature du manifeste, l'identité du runtime, le hash et la taille de chaque artefact. Après validation, il déplace les fichiers dans un dossier immuable de release et remplace atomiquement le pointeur d'activation.

Le bundle précédent reste disponible jusqu'à confirmation du nouveau démarrage et expiration de la période de rétention. Si le processus meurt avant confirmation, le prochain lancement détecte l'état pending et choisit le bundle sain précédent. Une erreur OTA ne doit jamais bloquer l'exécution du bundle embarqué.

## 8. Vie privée et télémétrie

L'identifiant d'installation est généré aléatoirement et stocké dans le Keychain/Keystore. Aucune donnée personnelle, identifiant matériel ou donnée métier n'est nécessaire. Les événements portent un type, un horodatage, des IDs de release/deployment et un code d'erreur. La rétention automatisée n’est pas livrée; l’intégrateur doit définir la politique de conservation.

## 9. Réponse à incident

1. Mettre en pause le rollout concerné.
2. Révoquer la release ou la clé compromise.
3. Publier un nouveau deployment signé pointant vers la dernière release saine.
4. Conserver les événements et audit logs pour l'analyse.
5. Vérifier les fingerprints, les artefacts et les journaux de build.
6. Si la racine de confiance ou le runtime natif est compromis, publier une nouvelle version store.

Les actions d'urgence sont auditées et requièrent des permissions distinctes.


## 10. Implementation status and residual risks

- PostgreSQL tenant RLS, application/project checks, restricted admin/client/attestation/token roles, immutable manifests and delivery receipts are implemented and exercised on a disposable real database. Database credentials and same-user host compromise are outside the RLS threat boundary.
- Bearer tokens are hashed and scoped. Full identity federation/MFA, automated keyset distribution/revocation, HSM signing and generic mutation idempotency are not implemented. The current server signs with a configured active key and the clients use explicit trusted key maps. Pause and a new signed deployment cannot invalidate already downloaded/staged bundles or already issued capabilities.
- Server-side storage revalidation and short-lived digest capabilities are implemented; direct S3 presigning, bucket IAM and real S3 concurrency/durability still require acceptance. Capability URLs are bearer secrets; sharing one grants access to that digest until expiry.
- Client-core reference staging verifies signatures and hashes, durably stores sequence and activation state, and runs real process-death tests. The native patch verifies both signed payloads at stage and rechecks bytes during boot, but assumes private journal integrity; it is not a full native downloader or attestation bridge. A native renderer opens a pathname, leaving a residual verification/use race on compromised storage. First visible root is not a proof of long-term health. Deleting or restoring old local state can undermine the high-water sequence.
- Attestation proves the configured app/request at the provider boundary, not hardware-level proof of every telemetry claim. Event receipts constrain reported deployments and health signals but cannot eliminate dishonest or compromised-client reports. Google device/account risk and Apple receipt fraud checks are not wired into the default server.
- Security review and load tests, real devices, real S3 and store-policy evaluation remain production gates. See [operations](../operations/vertical-ota.md).
