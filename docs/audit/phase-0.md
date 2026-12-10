# Phase 0 — Audit technique

Date : 10 décembre 2026  
Statut : audit du code, du SDK et de l'hôte terminé; architecture cible documentée avant implémentation.  
Périmètre de travail : `/ota` (dossier initialement vide) et le worktree Juridicto `/lexivo/.worktrees/juridicto-mobile-nitroui`.

## Conclusion exécutive

Une distribution OTA de code JavaScript Hermes est techniquement réalisable pour NitroUI, mais le SDK ne fournit actuellement aucun contrat de chargement OTA de production. Le pipeline de build sépare le bundle applicatif HBC du framework Hermes natif précompilé. Une mise à jour doit donc être compilée contre exactement le même framework natif et le même runtime.

iOS expose un `DevLoader` public destiné au serveur de développement. Son usage comme chargeur OTA de production n'est pas documenté ni garanti. Android expose l'exécution d'un fichier local, mais `NitroActivity` garde son démarrage privé et son cycle de vie interne. L'intégration durable nécessite un petit point d'extension upstream dans NitroUI.

Apple limite fortement l'exécution de code téléchargé qui introduit ou modifie les fonctionnalités. Google Play prévoit une exception pour le code interprété dans une VM ou un interpréteur, sous réserve qu'il ne permette aucune violation des règles. La plateforme doit donc intégrer des profils de conformité par canal et ne jamais servir à contourner la revue des stores.

## 1. Dépôts et état observé

| Élément | Emplacement | État constaté |
|---|---|---|
| Client NitroUI | `JuridictoNative/` | Application native React/TypeScript; branche `feat/mobile-nitroui-native`; HEAD `d5369fc8dceca03d7f5288884238035d6313f915`. |
| Ancien client Expo | `mobile/` | Conserve `expo-updates` et les canaux EAS; ce mécanisme ne sert pas le nouveau client NitroUI. |
| Console | `web/` | React + TypeScript + Vite; console Ops existante sous `/ops`. |
| Backend métier | `juridicto/` | Python/FastAPI; SQLite; aucun moteur OTA autonome. |
| Infrastructure | `compose.production.yaml` | Conteneur Juridicto isolé, stockage persistant local, sauvegardes via rclone optionnel. |
| Nouveau projet OTA | `/ota` | Dossier initialement vide; aucun code préexistant à préserver. |

Le worktree mobile contenait déjà un dossier `JuridictoNative/reports/` non suivi. Il a été préservé. Aucun fichier du dépôt Juridicto n'a été modifié pendant l'audit.

## 2. Application NitroUI

- NitroUI installé : `0.3.0`.
- React : `19.3.0`.
- TypeScript : `7.0.2`.
- `nitro-core` : `1.0.0-alpha.nightly.137.gd4793c40b8b8`.
- Hermes embarqué : `260318099.0.0`.
- Le compilateur Hermes produit un bytecode HBC version `100`.
- Le projet conserve les répertoires natifs iOS et Android dans Git; il ne s'agit pas d'un projet Expo managed.
- `bun run nitro-ui upgrade --json` n'a signalé aucune migration native en attente.

Modules natifs et packages détectés : `nitro-ui-runtime`, `nitro-ui-renderer`, `nitro-ui-navigation`, `nitro-ui-core`, `nitro-ui-glass`, `nitro-mmkv`, `nitro-networking`, `JuridictoAuth`, `JuridictoControls`, `JuridictoMediaPicker`, `NitroStorage` et le fournisseur de layout.

### Bootstrap iOS

`ios/NitroUI/AppDelegate.swift` enregistre les modules natifs avant d'appeler le démarrage NitroUI. `SceneDelegate` hérite de `NitroUISceneDelegate`. En Release, `NitroUIAppDelegate` charge `main.hbc` depuis le bundle de l'application; en Debug, il charge `main.js` depuis le serveur de développement.

`NitroUIAppDelegate` expose `static var devLoader`, et le protocole `DevLoader` expose `showLauncher`, `handleMemoryPressure`, `bind` et `unbind`. La documentation du protocole indique explicitement qu'il charge le JavaScript depuis un serveur de développement. Le runtime par défaut et `runJavaScript()` sont privés. L'API `JSRuntime.runJavaScript(fromFileURL:)` permet d'exécuter un fichier local, mais cela ne constitue pas un contrat OTA de production.

Conclusion iOS : faisable techniquement avec un chargeur natif personnalisé; pas de point d'extension OTA de production officiellement documenté. Il faut demander ou contribuer un contrat `BundleResolver`/`BundleProvider` au SDK, avec sélection d'URL locale avant l'exécution et signal de démarrage.

### Bootstrap Android

`MainActivity` hérite de `NitroActivity`. L'activité crée une session Hermes retenue par un `ViewModel`, crée la fenêtre NitroUI et gère l'attachement/détachement du renderer. `NitroActivity.startBundled()` est privé et charge actuellement le bundle embarqué depuis les assets de l'APK.

`JSRuntime.evaluateFile(path)` est public. En revanche, `JSRuntime.setActive()` et la gestion de pression mémoire sont internes; la session et le démarrage de l'activité ne sont pas des points d'extension publics. Remplacer l'activité entière obligerait à reproduire une partie de son cycle de vie.

Conclusion Android : ajouter dans NitroUI un hook minimal, par exemple `protected open fun resolveBundleFile(): File`, appelé par `startBundled()` avant `evaluateFile()`. NitroUI garde ainsi la session, le renderer et le cycle de vie; l'adaptateur OTA ne choisit que le fichier vérifié à exécuter.

Une vérification complémentaire du dépôt amont NitroUI au 10 décembre 2026 confirme que `NitroActivity.startBundled()` reste privé, que `JSRuntime.setActive()` reste interne et qu'aucun `BundleResolver` de production n'est présent sur la branche principale consultée.

### Bundle HBC et Static Hermes

Le build Release compile le reconciler React et le renderer NitroUI dans un framework natif Static Hermes. Le code propre à l'application est livré séparément en HBC. Le fichier Android embarqué s'appelle `main.js`, mais son contenu est du bytecode Hermes en Release; iOS utilise `main.hbc`.

`nitro-ui-bundler/release` expose `bundleStaticFramework()`. Cette fonction appelle `splitStaticFramework()`, génère le code du framework natif et compile le code applicatif restant en HBC. Le séparateur calcule un identifiant SHA-256 du code du framework et l'intègre au bundle applicatif. Ce contrôle détecte un framework incompatible au démarrage, mais il faut exporter cet identifiant dans un descripteur natif pour rejeter la release avant activation.

Piège de build : `nitro-ui bundle --release` sans sortie de framework appelle `bundleRelease()` et ne reproduit pas la séparation Static Hermes du binaire de production. Le build OTA doit utiliser `bundleStaticFramework()` avec les mêmes dépendances, plugins, patches et options que le build natif. Le CLI actuel expose directement cette option pour Android; le build iOS passe par l'intégration Xcode. L'API bundler permet de produire les deux plateformes.

### Vérification exécutée

Compilation de test exécutée dans des répertoires temporaires sous `/tmp/ota-audit/`, avec le code source actuel de Juridicto et `bundleStaticFramework()` :

| Plateforme | Bundle HBC | Framework source généré | Résultat |
|---|---:|---:|---|
| iOS | environ 344 Ko | environ 8,8 Mo | Compilation réussie |
| Android | environ 344 Ko | environ 8,8 Mo | Compilation réussie |

Les deux bundles portent le format HBC version `100`; le compilateur utilisé est Hermes `260318099.0.0`. Cette vérification valide le pipeline de bundling. Elle ne valide pas encore l'exécution sur appareil, le bootstrap natif OTA ni le rollback.

### Empreinte de runtime requise

Le fingerprint ne peut pas se limiter à `versionName` ou à la version NitroUI. Il doit inclure au minimum : identifiant d'application et plateforme; architecture; minimum OS/API; version NitroUI et `nitro-core`; versions React, renderer, navigation et modules natifs; empreinte du Static Hermes Framework; version et hash du compilateur Hermes; bytecode HBC; flags de compilation; plugins de bundling; lockfile et patches natifs; version du résolveur d'assets; format du manifeste. La version/build native reste dans le descripteur et la télémétrie; elle ne crée un fingerprint distinct que si elle change réellement le runtime embarqué.

Le hash `framework.id` calculé par NitroUI couvre les factories JavaScript du framework précompilé, mais pas l'ensemble des binaires Swift/Kotlin ni les modules natifs locaux. Le fingerprint OTA doit donc ajouter ces informations et être généré pendant le build natif puis embarqué dans le binaire.

### Assets et ressources

Les images importées sont transformées en ressources natives iOS/Android. Les polices `.ttf` et `.otf` importées sont également intégrées aux ressources natives; modifier ces fichiers impose actuellement une reconstruction native. Les SVG importés sont convertis ou intégrés comme ressources natives selon la plateforme.

Le renderer expose un `ImageLoader` pouvant fournir des octets distants sous forme d'`ArrayBuffer`, ainsi qu'une API d'enregistrement de polices à partir de données. Ces API rendent possible un système d'assets OTA, mais le projet actuel n'a pas de registre d'assets OTA. Les imports statiques existants ne peuvent pas être remplacés automatiquement par des fichiers téléchargés.

Décision v1 : conserver les ressources natives embarquées comme baseline; prendre en charge des assets externes explicitement référencés dans le manifeste et chargés par le registre OTA. Pas de mise à jour d'assets natifs ni de différentiel complexe au premier jalon.

## 3. OTA déjà présent dans Juridicto

`mobile/src/updates.tsx` utilise Expo Updates dans l'ancien client Expo. `mobile/eas.json` définit ses canaux EAS. Ce mécanisme ne s'applique pas à `JuridictoNative/`.

`JuridictoNative/src/services/featuresLogic.ts` transporte les champs `latest_ota_version`, `channel` et `min_native_version`. Seule la contrainte `min_native_version` est réellement utilisée par le client. La vue Ops décrit les informations OTA/EAS comme informatives. Aucun endpoint de publication, stockage de bundle, manifeste signé, téléchargeur ou mécanisme d'activation n'existe pour NitroUI.

Le polling de configuration distante de l'application est un mécanisme métier séparé. Il ne doit pas être détourné pour les contrôles OTA : un échec OTA doit rester non bloquant et le bundle local doit toujours démarrer.

## 4. Console Ops et authentification

La console existante est une SPA React/TypeScript sous `/ops`, construite avec Vite et les composants/design tokens de `web/`. `web/src/features/ops/Sections.tsx` définit les sections et les rôles visibles; `OpsApp.tsx` porte le routage. `web/src/lib/opsApi.ts` appelle le backend same-origin avec la session navigateur et le mécanisme CSRF existant.

Le backend Ops valide une session navigateur et un rôle opérateur. Les rôles actuels sont grossiers (`ops_admin`, `support`, `analyst`) et ne couvrent pas les permissions OTA demandées. La console ne doit pas devenir le Control Plane : elle doit rester un client du Control Plane.

Intégration proposée : un BFF très mince sous `/ops/api/ota` valide la session et le CSRF existants, puis transmet au Control Plane une assertion de service signée et de courte durée. Le Control Plane applique son propre RBAC par organisation/projet/application et conserve ses propres audit logs. Plus tard, une console indépendante pourra s'authentifier directement via OIDC sans réécrire le moteur.

Permissions OTA à distinguer : consultation; gestion des applications/runtimes/channels; publication; gestion des rollouts; rollback; administration des clés. Masquer un bouton dans React ne constitue jamais une autorisation : chaque action est vérifiée côté Control Plane.

## 5. Backend et infrastructure de production

Le backend Juridicto est Python/FastAPI avec SQLite dans `/app/runtime/juridicto.sqlite3`; SQLite fonctionne en WAL avec `synchronous=FULL`, `busy_timeout=10s`, cache et mmap configurés. Le service Juridicto n'utilise actuellement ni PostgreSQL, ni Redis, ni S3. Son conteneur est `code-juridicto-1`, publié uniquement sur `127.0.0.1:8000`, avec rootfs en lecture seule, `cap_drop=ALL`, limite mémoire de 8 Gio et volumes persistants pour runtime et sauvegardes.

État instantané de l'hôte : 8 vCPU, 23 Gio de RAM, environ 26 Gio libres sur un disque de 290 Gio (92 % utilisé). Les volumes runtime et backups sont sur le même filesystem; la base SQLite de Juridicto fait environ 4,08 Gio. La mémoire disponible est suffisante au moment du relevé, mais la marge CPU/RAM est partagée avec les autres applications hébergées.

Des conteneurs PostgreSQL et Redis existent pour d'autres applications ou des services Dokploy inactifs. Aucun service DB dédié à Juridicto/OTA n'est provisionné. Ne pas réutiliser les bases ou Redis des autres produits. Aucun stockage objet S3/MinIO ni CDN n'a été identifié dans les conteneurs inspectés.

Décision d'infrastructure : Control Plane indépendant avec PostgreSQL dédié et stockage S3 compatible externe. Pas de Redis au premier jalon; utiliser une table outbox PostgreSQL et un worker léger. Le stockage local reste disponible pour les tests uniquement. Le bucket OTA doit être distinct du volume `/srv/lexivo/runtime` et des sauvegardes Juridicto.

Le dossier live `/srv/lexivo/code` ne contient pas de dépôt Git et l'image du conteneur n'expose pas de label OCI de commit. Le hash applicatif exact du déploiement live n'a donc pas pu être prouvé; le fichier Compose live correspond au fichier du worktree par SHA-256.

## 6. CI et qualité

`.github/workflows/ci.yml` déclenche les checks sur pull request et sur push `main`. Il couvre backend, web et E2E, mais aucun job `JuridictoNative`, NitroUI, Android/iOS, signature, OTA, publication ou test sur simulateur/appareil.

La PR #234 (`feat/mobile-nitroui-native`, HEAD `d5369fc8dceca03d7f5288884238035d6313f915`) a été fusionnée vers `develop` le 7 décembre 2026. Son unique run CI identifié (#47767526572) a échoué : lint Ruff avec 7 diagnostics, tests web avec 6 échecs sur 458, E2E annulés. Le typecheck web a réussi. Le merge ne constitue donc pas une validation CI verte.

Avant toute distribution OTA, il faudra rétablir les tests existants et ajouter des jobs natifs/OTA : compilation HBC déterministe, comparaison fingerprint, tests signature/hash, compatibilité, scénarios de panne et tests sur appareils.

## 7. Règles des stores

### Apple App Store

La règle 2.5.2 des App Review Guidelines indique qu'une application ne peut pas télécharger, installer ou exécuter du code qui introduit ou modifie des fonctionnalités de l'application. Le texte ne fournit pas d'autorisation générale pour un système OTA JavaScript. Le moteur peut techniquement vérifier et exécuter un bundle, mais cela ne garantit pas que chaque mise à jour soit admissible à l'App Store.

Le profil App Store iOS doit exiger une classification et une attestation humaine du changement. Toute fonctionnalité nouvelle ou modifiée, tout changement de module natif, permission ou runtime passe par une nouvelle version store. Les mises à jour de données/ressources ne sont acceptables que si elles ne changent pas les fonctionnalités. L'éligibilité de chaque classe de changement doit être confirmée auprès d'Apple/review; aucun contournement n'est prévu.

### Google Play

La politique Google Play sur le comportement abusif du périphérique et du réseau interdit le téléchargement de code exécutable tel que DEX, JAR ou `.so`, mais prévoit une exception pour le code interprété dans une machine virtuelle ou un interpréteur, sous réserve que ce mécanisme ne permette pas de violer les règles Google Play. Un bundle Hermes HBC est un artefact destiné à un interpréteur; cela ne vaut pas approbation préalable de l'usage.

Le client Android OTA ne téléchargera jamais d'APK, DEX, JAR, `.so` ou module natif. Il vérifiera l'authenticité avant exécution, stockera les bundles dans le stockage privé de l'application et gardera les mêmes contrôles de politique que l'application native. L'API Android de transfert de données initié par l'utilisateur ne convient pas aux téléchargements OTA silencieux; elle est réservée aux transferts déclenchés par l'utilisateur. Les téléchargements différables devront utiliser un mécanisme adapté comme WorkManager ou s'effectuer lorsque l'application est active.

### Limite commune

Les changements natifs, permissions, capacités, SDK embarqués, ABI ou renderer exigent une nouvelle version distribuée par le store. Les canaux internes/sideload peuvent avoir des profils différents, sans changer les invariants de sécurité du client.

## 8. Risques et prérequis

1. Pas de hook OTA de production dans NitroUI 0.3.0 : contribution minimale requise au runtime iOS et Android.
2. HBC incompatible si le build ne reproduit pas exactement le Static Hermes Framework, le compilateur, les plugins et les patches.
3. Apple 2.5.2 limite les changements de fonctionnalité distribués par code téléchargé.
4. Le binaire NitroUI actuel est un preview (`com.juridicto.nitropreview`); l'ancien Expo utilise `com.juridicto.app`. L'Android Release du projet NitroUI est configuré avec la signature Debug. Aucun déploiement OTA de production ne peut s'appuyer sur ce binaire.
5. L'hôte de production a seulement ~26 Gio libres sur le filesystem; ne pas y stocker les artefacts OTA.
6. Pas de CI native/OTA et la CI de la PR mobile a échoué.
7. Aucun test sur appareil n'a encore validé le chargement d'un HBC téléchargé, le crash précoce, le rollback ou le mode hors ligne.
8. Le `framework.id` interne de NitroUI n'est pas exporté comme descripteur de runtime; le build doit émettre un manifeste natif de fingerprint.

## 9. Décisions proposées

- Service Control Plane indépendant en TypeScript/Node LTS + Fastify, API OpenAPI versionnée.
- PostgreSQL dédié avec isolation par `organization_id` et RLS comme défense en profondeur.
- Stockage S3 compatible externe, artefacts adressés par SHA-256; CDN facultatif.
- CLI TypeScript; intégration NitroUI via l'API `bundleStaticFramework()` et un sidecar runtime descriptor.
- Client natif Swift/Kotlin avec vérification cryptographique avant activation; NitroUI premier adaptateur.
- Releases immuables; déploiements signés séparément avec séquence monotone; rollback = nouveau déploiement pointant vers une release saine précédente.
- Ed25519 pour les signatures, SHA-256 pour chaque artefact, clé racine hors ligne et clés de release rotatives.
- Console Juridicto intégrée via BFF; RBAC OTA détenu par le Control Plane.
- Pas de Redis, deltas, billing SaaS ou adaptateurs runtimes additionnels en v1.

## Sources officielles

- [NitroUI — Overview](https://nitro-ui.com/docs)
- [NitroUI — Builds and upgrades](https://nitro-ui.com/docs/builds)
- [NitroUI — Native modules](https://nitro-ui.com/docs/native-modules)
- [NitroUI — dépôt source](https://github.com/margelo/nitro-ui)
- [Apple — App Review Guidelines, section 2.5.2](https://developer.apple.com/app-store/review/guidelines/)
- [Google Play — Device and Network Abuse](https://support.google.com/googleplay/android-developer/answer/16559646)
- [Android — Risks of dynamic code loading](https://developer.android.com/privacy-and-security/risks/dynamic-code-loading)
