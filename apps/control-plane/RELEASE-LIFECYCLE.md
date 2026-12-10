# Release and deployment administration (v1)

All endpoints require an admin bearer token; the organization comes from the token, and project tokens are restricted to their own project. The prefix is `/api/v1/admin/applications/:applicationId`, where the application ID is an internal UUID. Release IDs in path parameters and bodies use the public `rel_…` identifier. Channel IDs are UUIDs.

| Method and suffix | Scope | Input | Successful response |
|---|---|---|---|
| `POST /releases` | `ota.releases.publish` | `platform`, `runtimeFingerprint`, `sourceCommit`, `buildId` | 201 `Release` |
| `GET /releases` | `ota.read` | — | 200 `{items: Release[]}` |
| `PUT /releases/:releaseId/artifacts/:sha256` | `ota.releases.publish` | Raw `application/octet-stream`; `x-ota-artifact-kind`, `x-ota-artifact-size`, `x-ota-artifact-content-type` headers | 201 `Artifact`, 200 if identical existing attachment |
| `POST /releases/:releaseId/validate` | `ota.releases.publish` | `{}` | 200 `SignedReleaseManifest` |
| `GET /channels` | `ota.read` | — | 200 `{items: Channel[]}` |
| `POST /channels` | `ota.deployments.manage` | `platform`, `environment`, `name` | 201 `Channel` |
| `POST /channels/:channelId/publish` | `ota.releases.publish` | `releaseId`, `rolloutPercentage`, `distributionProfile`, `changeClass` | 201 `Deployment` |
| `PATCH /channels/:channelId/rollout` | `ota.deployments.manage` | `rolloutPercentage`, `rolloutPaused` | 201 `Deployment` |
| `POST /channels/:channelId/rollback` | `ota.deployments.rollback` | `releaseId` | 201 `Deployment` |
| `GET /channels/:channelId/deployments` | `ota.read` | — | 200 `{items: Deployment[]}` |
| `GET /channels/:channelId/metrics` | `ota.read` | — | 200 `{counts: Record<eventType, number>}` |

List endpoints currently return at most 100 items. Metrics count distinct installation IDs per event type over the channel history, not a rate or a guarantee of device health.

A release moves from draft to uploaded after its first artifact. Uploads verify the claimed size and SHA-256 before storing and re-read the immutable storage object before committing the database link. Upload size is bounded to 64 MiB, with a maximum of 256 artifacts and 256 MiB per release; a release must include exactly one bundle. Bytes are buffered by Fastify within this bound; storage objects can remain unreferenced if the subsequent database transaction fails. Validation re-reads each artifact, signs the canonical manifest with the active key, and atomically stores it before transitioning to ready. Repeated validation returns the original signed manifest; key rotation does not change it. Retain verification keys for previously signed releases. The migration intentionally does not fabricate signatures for existing ready releases: legacy unsigned rows fail closed and must be recreated through the signed lifecycle.

A channel serializes publication and rollout changes using a database row lock. Each change supersedes the prior deployment and creates a fresh, monotonically increasing sequence. Rollout edits retain the rollout ID and salt, so increasing percentage does not reshuffle the cohort. Paused rollouts use the immutable `rolloutPaused` flag on the current active deployment. Deployments expire after 24 hours; operators can issue a new sequence via a rollout update. Rollback requires a distinct ready release for the same runtime, an earlier deployment in the same channel, and a recorded startup confirmation without a later failure/rollback for that installation and deployment. It creates a fresh 100% rollout with a higher sequence. Health evidence is client self-report, not absolute proof of application health.

Public-store distribution requires a versioned external policy approval; native, permission and SDK changes cannot be published OTA. The client update check re-evaluates public policy and signs the deployment envelope with the active key, but returns the stored release signature verbatim. Storage URLs are limited to five minutes and the deployment expiry.
