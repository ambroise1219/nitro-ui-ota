-- A receipt proves the server offered a deployment to an attested installation,
-- not that the device successfully ran the release. Receipts are immutable.
CREATE TABLE delivery_receipts (
  organization_id uuid NOT NULL REFERENCES organizations(id),
  application_id uuid NOT NULL,
  deployment_id uuid NOT NULL,
  release_id uuid NOT NULL,
  installation_id text NOT NULL,
  runtime_fingerprint text NOT NULL CHECK (runtime_fingerprint ~ '^sha256:[a-f0-9]{64}$'),
  delivered_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, application_id, deployment_id, installation_id),
  FOREIGN KEY (organization_id, deployment_id, application_id, release_id)
    REFERENCES deployments(organization_id, id, application_id, release_id),
  FOREIGN KEY (organization_id, application_id, installation_id)
    REFERENCES installations(organization_id, application_id, installation_id)
);
ALTER TABLE delivery_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE delivery_receipts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON delivery_receipts
  USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);
CREATE TRIGGER delivery_receipts_immutable BEFORE UPDATE OR DELETE ON delivery_receipts
  FOR EACH ROW EXECUTE FUNCTION reject_immutable_row_mutation();
REVOKE ALL ON delivery_receipts FROM PUBLIC, ota_admin, ota_client, ota_attestation, ota_token_admin;
GRANT SELECT, INSERT ON delivery_receipts TO ota_client;
GRANT SELECT ON delivery_receipts TO ota_admin;

-- The administrative API can observe adoption, not manufacture client health.
REVOKE INSERT ON update_events, installations FROM ota_admin;

CREATE FUNCTION guard_delivery_receipt_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM deployments d
    JOIN runtime_profiles r ON r.organization_id = d.organization_id AND r.id = d.runtime_profile_id
    JOIN installations i ON i.organization_id = d.organization_id AND i.application_id = d.application_id
      AND i.installation_id = NEW.installation_id AND i.app_platform_id = d.app_platform_id
    WHERE d.organization_id = NEW.organization_id AND d.application_id = NEW.application_id
      AND d.id = NEW.deployment_id AND d.release_id = NEW.release_id AND r.fingerprint = NEW.runtime_fingerprint
  ) THEN
    RAISE EXCEPTION 'delivery receipt must match the installation and runtime' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER delivery_receipts_insert_guard BEFORE INSERT ON delivery_receipts
  FOR EACH ROW EXECUTE FUNCTION guard_delivery_receipt_insert();

CREATE FUNCTION guard_event_delivery_insert() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM installations i
    WHERE i.organization_id = NEW.organization_id AND i.application_id = NEW.application_id
      AND i.installation_id = NEW.installation_id
  ) THEN
    RAISE EXCEPTION 'event must match a known installation' USING ERRCODE = '23514';
  END IF;
  IF NEW.deployment_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM delivery_receipts dr
    WHERE dr.organization_id = NEW.organization_id AND dr.application_id = NEW.application_id
      AND dr.deployment_id = NEW.deployment_id AND dr.release_id = NEW.release_id
      AND dr.installation_id = NEW.installation_id AND dr.runtime_fingerprint = NEW.runtime_fingerprint
  ) THEN
    RAISE EXCEPTION 'event must match a prior compatible delivery' USING ERRCODE = '23514';
  END IF;
  IF NEW.event_type <> 'update_check' AND NEW.deployment_id IS NULL THEN
    RAISE EXCEPTION 'lifecycle events require a deployment' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER update_events_delivery_guard BEFORE INSERT ON update_events
  FOR EACH ROW EXECUTE FUNCTION guard_event_delivery_insert();
