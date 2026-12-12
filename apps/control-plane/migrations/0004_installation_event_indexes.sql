-- Admin reads of per-installation events (admin-installations.ts): one device's timeline, its latest event,
-- and the events of one deployment per installation.
CREATE INDEX update_events_installation_timeline_idx
  ON update_events (organization_id, application_id, installation_id, occurred_at DESC);
CREATE INDEX update_events_deployment_installation_idx
  ON update_events (organization_id, deployment_id, installation_id)
  WHERE deployment_id IS NOT NULL;
