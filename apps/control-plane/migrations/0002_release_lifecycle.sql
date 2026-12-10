-- Store one signed release manifest permanently; never regenerate it on update checks.
CREATE TABLE release_manifests (
  organization_id uuid NOT NULL REFERENCES organizations(id),
  application_id uuid NOT NULL,
  release_id uuid NOT NULL,
  manifest jsonb NOT NULL CHECK (jsonb_typeof(manifest) = 'object' AND manifest ? 'signature'),
  PRIMARY KEY (organization_id, release_id),
  FOREIGN KEY (organization_id, release_id, application_id)
    REFERENCES releases(organization_id, id, application_id)
);
ALTER TABLE release_manifests ENABLE ROW LEVEL SECURITY;
ALTER TABLE release_manifests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON release_manifests
  USING (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
  WITH CHECK (organization_id = NULLIF(current_setting('app.organization_id', true), '')::uuid);
REVOKE ALL ON release_manifests FROM PUBLIC, ota_admin, ota_client;
GRANT SELECT, INSERT ON release_manifests TO ota_admin;
GRANT SELECT ON release_manifests TO ota_client;
CREATE TRIGGER release_manifests_immutable BEFORE UPDATE OR DELETE ON release_manifests
  FOR EACH ROW EXECUTE FUNCTION reject_immutable_row_mutation();

CREATE FUNCTION guard_release_manifest_insert() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE current_status text;
BEGIN
  SELECT status INTO current_status FROM releases
  WHERE organization_id = NEW.organization_id AND application_id = NEW.application_id AND id = NEW.release_id
  FOR UPDATE;
  IF current_status IS DISTINCT FROM 'validating' THEN
    RAISE EXCEPTION 'manifest can only be stored while validating' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER release_manifests_insert_guard BEFORE INSERT ON release_manifests
  FOR EACH ROW EXECUTE FUNCTION guard_release_manifest_insert();

-- The immutable channel row is the mutex for all deployment writers. Column-level grant
-- allows SELECT FOR UPDATE; the existing immutable trigger still rejects any update.
GRANT UPDATE (id) ON channels TO ota_admin;
CREATE OR REPLACE FUNCTION guard_deployment_sequence() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE last_sequence bigint;
BEGIN
  PERFORM id FROM channels WHERE organization_id = NEW.organization_id AND id = NEW.channel_id FOR UPDATE;
  SELECT COALESCE(MAX(sequence), 0) INTO last_sequence FROM deployments
  WHERE organization_id = NEW.organization_id AND channel_id = NEW.channel_id;
  IF NEW.sequence <= last_sequence THEN
    RAISE EXCEPTION 'deployment sequence must increase for each channel' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION require_release_manifest_on_ready() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.status = 'ready' AND NOT EXISTS (
    SELECT 1 FROM release_manifests WHERE organization_id = NEW.organization_id
    AND application_id = NEW.application_id AND release_id = NEW.id
  ) THEN
    RAISE EXCEPTION 'ready release requires a stored signed manifest' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER releases_ready_manifest_guard BEFORE UPDATE ON releases
  FOR EACH ROW EXECUTE FUNCTION require_release_manifest_on_ready();

-- Freeze attachments before the signature is created. The original guard allowed
-- links during validating, which would permit the signed artifact set to diverge.
CREATE OR REPLACE FUNCTION guard_release_artifact_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE release_status text; artifact_kind text;
BEGIN
  SELECT status INTO release_status FROM releases
  WHERE organization_id = NEW.organization_id AND id = NEW.release_id AND application_id = NEW.application_id
  FOR UPDATE;
  IF release_status IS NULL OR release_status NOT IN ('draft', 'uploaded') THEN
    RAISE EXCEPTION 'artifacts can only be attached before validation starts' USING ERRCODE = '23514';
  END IF;
  SELECT kind INTO artifact_kind FROM artifacts
  WHERE organization_id = NEW.organization_id AND id = NEW.artifact_id AND application_id = NEW.application_id;
  IF artifact_kind IS NULL THEN
    RAISE EXCEPTION 'artifact must belong to the same application and organization' USING ERRCODE = '23503';
  END IF;
  IF artifact_kind IS DISTINCT FROM NEW.kind THEN
    RAISE EXCEPTION 'release artifact kind must match the stored artifact kind' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION require_manifest_on_deployment() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM release_manifests WHERE organization_id = NEW.organization_id
    AND application_id = NEW.application_id AND release_id = NEW.release_id) THEN
    RAISE EXCEPTION 'deployment requires a stored signed manifest' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER deployments_manifest_guard BEFORE INSERT ON deployments
  FOR EACH ROW EXECUTE FUNCTION require_manifest_on_deployment();
