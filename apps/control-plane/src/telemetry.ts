import { randomUUID } from "node:crypto";
import type { ClientEventsBatchRequest, ClientEventsBatchResponse, UpdateCheckResponse } from "@ota/protocol";
import type { PoolClient } from "pg";

export class EventIngestionError extends Error {
  constructor(readonly code: string, readonly statusCode: number, message: string) {
    super(message);
  }
}

/** Must run in the same tenant transaction as the successful update check. */
export async function recordDelivery(
  client: PoolClient,
  organizationId: string,
  applicationId: string,
  installationId: string,
  response: UpdateCheckResponse,
): Promise<void> {
  if (response.status !== "update") return;
  const recorded = await client.query(
    `INSERT INTO delivery_receipts
      (organization_id, application_id, deployment_id, release_id, installation_id, runtime_fingerprint)
     SELECT d.organization_id, d.application_id, d.id, d.release_id, $4, $5
     FROM deployments d JOIN runtime_profiles r
       ON r.organization_id = d.organization_id AND r.id = d.runtime_profile_id AND r.application_id = d.application_id
     JOIN releases rel ON rel.organization_id = d.organization_id AND rel.id = d.release_id
     WHERE d.organization_id = $1 AND d.application_id = $2 AND d.deployment_id = $3
       AND r.fingerprint = $5 AND rel.release_id = $6
     ON CONFLICT DO NOTHING`,
    [organizationId, applicationId, response.deployment.deploymentId, installationId,
      response.deployment.runtimeFingerprint, response.release.releaseId],
  );
  if (!recorded.rowCount) {
    const existing = await client.query(
      `SELECT 1 FROM delivery_receipts dr
       JOIN deployments d ON d.organization_id = dr.organization_id AND d.id = dr.deployment_id
       JOIN releases r ON r.organization_id = dr.organization_id AND r.id = dr.release_id
       WHERE dr.organization_id = $1 AND dr.application_id = $2 AND d.deployment_id = $3
         AND dr.installation_id = $4 AND dr.runtime_fingerprint = $5 AND r.release_id = $6`,
      [organizationId, applicationId, response.deployment.deploymentId, installationId,
        response.deployment.runtimeFingerprint, response.release.releaseId],
    );
    if (!existing.rowCount) throw new Error("Unable to record compatible delivery.");
  }
}

interface EventReference {
  deployment_id: string | null;
  release_id: string | null;
}
interface ExistingEvent extends EventReference {
  application_id: string;
  installation_id: string;
  runtime_fingerprint: string;
  event_type: string;
  occurred_at: Date;
  error_code: string | null;
  detail: string | null;
}

/** Caller must verify provider identity and consume the challenge before invoking this transaction. */
export async function ingestClientEvents(
  client: PoolClient,
  organizationId: string,
  applicationId: string,
  batch: ClientEventsBatchRequest,
  identity: { assertionCounter?: number; attestationKeyId?: string },
  now = Date.now(),
): Promise<ClientEventsBatchResponse> {
  const installation = await client.query(
    `UPDATE installations i SET last_seen_at = now(),
       attestation_key_id = COALESCE(i.attestation_key_id, $5),
       attestation_counter = COALESCE($6::bigint, i.attestation_counter)
     FROM applications a
     WHERE i.organization_id = $1 AND i.application_id = $2 AND i.installation_id = $3 AND i.platform = $4
       AND a.organization_id = i.organization_id AND a.id = i.application_id AND a.status = 'active'
       AND ($5::text IS NULL OR i.attestation_key_id = $5)
       AND ($6::bigint IS NULL OR i.attestation_counter < $6::bigint)
     RETURNING i.id`,
    [organizationId, applicationId, batch.installationId, batch.platform,
      identity.attestationKeyId ?? null, identity.assertionCounter ?? null],
  );
  if (!installation.rowCount) throw new EventIngestionError("INSTALLATION_MISMATCH", 409, "Installation is not registered for this application and platform, or the assertion was replayed.");

  let accepted = 0;
  let duplicates = 0;
  // A deterministic order prevents concurrent retries from locking event IDs in different order.
  const ordered = [...batch.events].sort((a, b) => a.eventId < b.eventId ? -1 : a.eventId > b.eventId ? 1 : 0);
  for (const event of ordered) {
    const occurredAt = Date.parse(event.occurredAt);
    if (!Number.isFinite(occurredAt) || occurredAt > now + 5 * 60_000) {
      throw new EventIngestionError("VALIDATION_ERROR", 400, "Event timestamp is invalid.");
    }
    let reference: EventReference = { deployment_id: null, release_id: null };
    if (event.deploymentId && event.releaseId) {
      const linked = await client.query<EventReference>(
        `SELECT dr.deployment_id, dr.release_id
         FROM delivery_receipts dr
         JOIN deployments d ON d.organization_id = dr.organization_id AND d.id = dr.deployment_id
         JOIN releases r ON r.organization_id = dr.organization_id AND r.id = dr.release_id
         JOIN app_platforms p ON p.organization_id = d.organization_id AND p.id = d.app_platform_id
         WHERE dr.organization_id = $1 AND dr.application_id = $2 AND dr.installation_id = $3
           AND d.deployment_id = $4 AND r.release_id = $5 AND dr.runtime_fingerprint = $6
           AND p.platform = $7 AND dr.delivered_at <= $8::timestamptz + interval '5 minutes'`,
        [organizationId, applicationId, batch.installationId, event.deploymentId, event.releaseId,
          event.runtimeFingerprint, batch.platform, event.occurredAt],
      );
      if (!linked.rowCount) throw new EventIngestionError("VALIDATION_ERROR", 409, "Event does not match a previously delivered compatible deployment.");
      reference = linked.rows[0]!;
    } else {
      const runtime = await client.query(
        `SELECT 1 FROM runtime_profiles r JOIN app_platforms p
           ON p.organization_id = r.organization_id AND p.id = r.app_platform_id
         WHERE r.organization_id = $1 AND r.application_id = $2 AND r.fingerprint = $3 AND p.platform = $4`,
        [organizationId, applicationId, event.runtimeFingerprint, batch.platform],
      );
      if (!runtime.rowCount) throw new EventIngestionError("RUNTIME_MISMATCH", 409, "Event runtime is not registered for this application.");
    }
    const insert = await client.query(
      `INSERT INTO update_events
        (id, organization_id, application_id, event_id, installation_id, deployment_id, release_id,
         runtime_fingerprint, event_type, occurred_at, error_code, metadata)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb)
       ON CONFLICT (organization_id,event_id) DO NOTHING RETURNING id`,
      [randomUUID(), organizationId, applicationId, event.eventId, batch.installationId,
        reference.deployment_id, reference.release_id, event.runtimeFingerprint, event.type, event.occurredAt, event.errorCode ?? null,
        JSON.stringify(event.detail === undefined ? {} : { detail: event.detail })],
    );
    if (insert.rowCount) {
      accepted++;
      continue;
    }
    const previous = await client.query<ExistingEvent>(
      `SELECT application_id, installation_id, deployment_id, release_id, runtime_fingerprint,
              event_type, occurred_at, error_code, metadata->>'detail' AS detail
       FROM update_events WHERE organization_id = $1 AND event_id = $2`,
      [organizationId, event.eventId],
    );
    const row = previous.rows[0];
    if (!row || row.application_id !== applicationId || row.installation_id !== batch.installationId ||
        row.deployment_id !== reference.deployment_id || row.release_id !== reference.release_id ||
        row.runtime_fingerprint !== event.runtimeFingerprint || row.event_type !== event.type ||
        row.occurred_at.getTime() !== occurredAt || row.error_code !== (event.errorCode ?? null) ||
        row.detail !== (event.detail ?? null)) {
      throw new EventIngestionError("IDEMPOTENCY_CONFLICT", 409, "Event ID conflicts with a previous event.");
    }
    duplicates++;
  }
  return { schemaVersion: 1, accepted, duplicates };
}
