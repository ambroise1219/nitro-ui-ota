CREATE TABLE organizations (
  id uuid PRIMARY KEY,
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  slug text NOT NULL CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (slug)
);

CREATE TABLE projects (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  slug text NOT NULL CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, slug)
);

CREATE TABLE applications (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  project_id uuid NOT NULL,
  public_id text NOT NULL UNIQUE CHECK (public_id ~ '^app_pub_[A-Za-z0-9_-]{16,80}$'),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  slug text NOT NULL CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, project_id, slug),
  FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id)
);

CREATE TABLE app_platforms (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  application_id uuid NOT NULL,
  platform text NOT NULL CHECK (platform IN ('ios', 'android')),
  application_identifier text NOT NULL CHECK (length(application_identifier) BETWEEN 3 AND 255),
  attestation_config jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, id, application_id),
  UNIQUE (organization_id, id, application_id, platform),
  UNIQUE (organization_id, application_id, platform),
  UNIQUE (platform, application_identifier),
  FOREIGN KEY (organization_id, application_id) REFERENCES applications(organization_id, id)
);

CREATE TABLE environments (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  application_id uuid NOT NULL,
  name text NOT NULL CHECK (name ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, id, application_id),
  UNIQUE (organization_id, application_id, name),
  FOREIGN KEY (organization_id, application_id) REFERENCES applications(organization_id, id)
);

CREATE TABLE runtime_profiles (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  application_id uuid NOT NULL,
  app_platform_id uuid NOT NULL,
  fingerprint text NOT NULL CHECK (fingerprint ~ '^sha256:[a-f0-9]{64}$'),
  bundle_format text NOT NULL CHECK (length(bundle_format) BETWEEN 1 AND 80),
  framework_id text NOT NULL CHECK (framework_id ~ '^sha256:[a-f0-9]{64}$'),
  descriptor jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, id, application_id, app_platform_id),
  UNIQUE (organization_id, app_platform_id, fingerprint),
  FOREIGN KEY (organization_id, application_id) REFERENCES applications(organization_id, id),
  FOREIGN KEY (organization_id, app_platform_id, application_id)
    REFERENCES app_platforms(organization_id, id, application_id)
);

CREATE TABLE channels (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  application_id uuid NOT NULL,
  app_platform_id uuid NOT NULL,
  environment_id uuid NOT NULL,
  name text NOT NULL CHECK (name ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, id, application_id, app_platform_id),
  UNIQUE (organization_id, app_platform_id, environment_id, name),
  FOREIGN KEY (organization_id, application_id) REFERENCES applications(organization_id, id),
  FOREIGN KEY (organization_id, app_platform_id, application_id)
    REFERENCES app_platforms(organization_id, id, application_id),
  FOREIGN KEY (organization_id, environment_id, application_id)
    REFERENCES environments(organization_id, id, application_id)
);

CREATE TABLE api_tokens (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  project_id uuid,
  token_hash bytea NOT NULL CHECK (octet_length(token_hash) = 32),
  name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
  scopes text[] NOT NULL CHECK (cardinality(scopes) > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  revoked_at timestamptz,
  last_used_at timestamptz,
  UNIQUE (token_hash),
  UNIQUE (organization_id, id),
  FOREIGN KEY (organization_id, project_id) REFERENCES projects(organization_id, id)
);

CREATE TABLE releases (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  application_id uuid NOT NULL,
  app_platform_id uuid NOT NULL,
  runtime_profile_id uuid NOT NULL,
  release_id text NOT NULL CHECK (release_id ~ '^rel_[A-Za-z0-9_-]{8,80}$'),
  status text NOT NULL CHECK (status IN ('draft', 'uploaded', 'validating', 'ready', 'rejected', 'revoked')),
  source_commit text NOT NULL,
  build_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, id, application_id),
  UNIQUE (organization_id, id, application_id, app_platform_id, runtime_profile_id),
  UNIQUE (organization_id, application_id, release_id),
  FOREIGN KEY (organization_id, application_id) REFERENCES applications(organization_id, id),
  FOREIGN KEY (organization_id, app_platform_id, application_id)
    REFERENCES app_platforms(organization_id, id, application_id),
  FOREIGN KEY (organization_id, runtime_profile_id, application_id, app_platform_id)
    REFERENCES runtime_profiles(organization_id, id, application_id, app_platform_id)
);

CREATE TABLE artifacts (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  application_id uuid NOT NULL,
  artifact_id text NOT NULL CHECK (artifact_id ~ '^sha256:[a-f0-9]{64}$'),
  sha256 char(64) NOT NULL CHECK (sha256 ~ '^[a-f0-9]{64}$'),
  kind text NOT NULL CHECK (kind IN ('bundle', 'asset-pack', 'asset')),
  size bigint NOT NULL CHECK (size > 0),
  content_type text NOT NULL CHECK (length(content_type) BETWEEN 1 AND 255),
  storage_key text NOT NULL CHECK (length(storage_key) BETWEEN 1 AND 1024),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, id, application_id),
  UNIQUE (organization_id, application_id, artifact_id),
  UNIQUE (organization_id, application_id, sha256),
  UNIQUE (organization_id, application_id, storage_key),
  CHECK (artifact_id = 'sha256:' || sha256),
  CHECK (storage_key ~ '^sha256/[a-f0-9]{2}/[a-f0-9]{64}$'),
  FOREIGN KEY (organization_id, application_id) REFERENCES applications(organization_id, id)
);

CREATE TABLE release_artifacts (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  application_id uuid NOT NULL,
  release_id uuid NOT NULL,
  artifact_id uuid NOT NULL,
  kind text NOT NULL CHECK (kind IN ('bundle', 'asset-pack', 'asset')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, application_id, release_id, artifact_id),
  FOREIGN KEY (organization_id, release_id, application_id)
    REFERENCES releases(organization_id, id, application_id),
  FOREIGN KEY (organization_id, artifact_id, application_id)
    REFERENCES artifacts(organization_id, id, application_id)
);

CREATE TABLE deployments (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  application_id uuid NOT NULL,
  app_platform_id uuid NOT NULL,
  channel_id uuid NOT NULL,
  release_id uuid NOT NULL,
  runtime_profile_id uuid NOT NULL,
  deployment_id text NOT NULL CHECK (deployment_id ~ '^dep_[A-Za-z0-9_-]{8,80}$'),
  sequence bigint NOT NULL CHECK (sequence > 0),
  status text NOT NULL CHECK (status IN ('active', 'paused', 'completed', 'superseded')),
  rollout_id text NOT NULL CHECK (rollout_id ~ '^rollout_[A-Za-z0-9_-]{8,80}$'),
  rollout_percentage smallint NOT NULL CHECK (rollout_percentage BETWEEN 0 AND 100),
  rollout_paused boolean NOT NULL DEFAULT false,
  rollout_salt bytea NOT NULL CHECK (octet_length(rollout_salt) = 32),
  distribution_profile text NOT NULL CHECK (distribution_profile IN ('internal', 'app-store-public', 'google-play-public')),
  change_class text NOT NULL CHECK (change_class IN ('bug-fix', 'feature', 'ui-only', 'asset-only', 'security-patch', 'native', 'permission', 'sdk')),
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, id, application_id),
  UNIQUE (organization_id, id, application_id, release_id),
  UNIQUE (organization_id, deployment_id),
  UNIQUE (organization_id, channel_id, sequence),
  FOREIGN KEY (organization_id, application_id) REFERENCES applications(organization_id, id),
  FOREIGN KEY (organization_id, channel_id, application_id, app_platform_id)
    REFERENCES channels(organization_id, id, application_id, app_platform_id),
  FOREIGN KEY (organization_id, release_id, application_id, app_platform_id, runtime_profile_id)
    REFERENCES releases(organization_id, id, application_id, app_platform_id, runtime_profile_id),
  FOREIGN KEY (organization_id, runtime_profile_id, application_id, app_platform_id)
    REFERENCES runtime_profiles(organization_id, id, application_id, app_platform_id),
  CHECK (expires_at > issued_at)
);

CREATE UNIQUE INDEX deployments_one_current_per_channel
  ON deployments (organization_id, channel_id)
  WHERE status IN ('active', 'paused');

CREATE TABLE installations (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  application_id uuid NOT NULL,
  app_platform_id uuid NOT NULL,
  installation_id text NOT NULL CHECK (length(installation_id) BETWEEN 16 AND 128),
  platform text NOT NULL CHECK (platform IN ('ios', 'android')),
  attestation_key_id text CHECK (attestation_key_id IS NULL OR length(attestation_key_id) BETWEEN 8 AND 255),
  attestation_counter bigint NOT NULL DEFAULT 0 CHECK (attestation_counter >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, application_id, installation_id),
  FOREIGN KEY (organization_id, application_id) REFERENCES applications(organization_id, id),
  FOREIGN KEY (organization_id, app_platform_id, application_id, platform)
    REFERENCES app_platforms(organization_id, id, application_id, platform)
);

CREATE TABLE update_events (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  application_id uuid NOT NULL,
  event_id text NOT NULL CHECK (length(event_id) BETWEEN 8 AND 128),
  installation_id text NOT NULL,
  deployment_id uuid,
  release_id uuid,
  runtime_fingerprint text NOT NULL CHECK (runtime_fingerprint ~ '^sha256:[a-f0-9]{64}$'),
  event_type text NOT NULL CHECK (event_type IN (
    'update_check', 'download_started', 'download_completed', 'signature_failed',
    'hash_failed', 'compatibility_failed', 'activation_pending', 'startup_confirmed',
    'startup_failed', 'rollback', 'update_rejected'
  )),
  occurred_at timestamptz NOT NULL,
  error_code text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((deployment_id IS NULL) = (release_id IS NULL)),
  UNIQUE (organization_id, event_id),
  FOREIGN KEY (organization_id, application_id) REFERENCES applications(organization_id, id),
  FOREIGN KEY (organization_id, deployment_id, application_id, release_id)
    REFERENCES deployments(organization_id, id, application_id, release_id),
  FOREIGN KEY (organization_id, release_id, application_id)
    REFERENCES releases(organization_id, id, application_id)
);

CREATE TABLE client_attestation_keys (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  application_id uuid NOT NULL,
  app_platform_id uuid NOT NULL,
  platform text NOT NULL CHECK (platform = 'ios'),
  installation_id text NOT NULL CHECK (length(installation_id) BETWEEN 16 AND 128),
  key_id text NOT NULL CHECK (length(key_id) BETWEEN 8 AND 255),
  application_identifier text NOT NULL CHECK (length(application_identifier) BETWEEN 3 AND 255),
  team_id text NOT NULL CHECK (length(team_id) BETWEEN 10 AND 20),
  app_attest_environment text NOT NULL CHECK (app_attest_environment IN ('development', 'production')),
  public_key bytea NOT NULL CHECK (octet_length(public_key) > 0),
  public_key_sha256 text NOT NULL CHECK (public_key_sha256 ~ '^[a-f0-9]{64}$'),
  receipt bytea NOT NULL CHECK (octet_length(receipt) > 0),
  risk_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  assertion_counter bigint NOT NULL DEFAULT 0 CHECK (assertion_counter >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_verified_at timestamptz,
  revoked_at timestamptz,
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, application_id, id),
  UNIQUE (organization_id, application_id, key_id),
  UNIQUE (organization_id, application_id, installation_id),
  FOREIGN KEY (organization_id, application_id) REFERENCES applications(organization_id, id),
  FOREIGN KEY (organization_id, app_platform_id, application_id, platform)
    REFERENCES app_platforms(organization_id, id, application_id, platform)
);

-- Opaque routing index only; public keys, receipts and risk data remain behind tenant RLS.
CREATE TABLE client_attestation_key_index (
  application_public_id text NOT NULL,
  platform text NOT NULL CHECK (platform = 'ios'),
  installation_id text NOT NULL,
  key_id text NOT NULL,
  organization_id uuid NOT NULL,
  application_id uuid NOT NULL,
  attestation_key_record_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (application_public_id, platform, installation_id, key_id),
  FOREIGN KEY (organization_id, application_id, attestation_key_record_id)
    REFERENCES client_attestation_keys(organization_id, application_id, id)
);

ALTER TABLE installations
  ADD CONSTRAINT installations_attestation_key_fk
  FOREIGN KEY (organization_id, application_id, attestation_key_id)
  REFERENCES client_attestation_keys(organization_id, application_id, key_id);

-- This global table contains only one-time nonce hashes and expiry state. It carries no tenant data.
CREATE TABLE client_attestation_challenges (
  id uuid PRIMARY KEY,
  nonce_hash bytea NOT NULL CHECK (octet_length(nonce_hash) = 32),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (expires_at > created_at)
);

CREATE TABLE client_rate_limit_buckets (
  bucket_key text PRIMARY KEY CHECK (bucket_key ~ '^[a-f0-9]{64}$'),
  window_started_at timestamptz NOT NULL,
  request_count integer NOT NULL CHECK (request_count > 0),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_events (
  id uuid PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations(id),
  actor_type text NOT NULL CHECK (actor_type IN ('api_token', 'bootstrap', 'system')),
  actor_token_id uuid,
  action text NOT NULL,
  resource_type text NOT NULL,
  resource_id text NOT NULL,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, actor_token_id) REFERENCES api_tokens(organization_id, id)
);

-- This index contains only public routing identifiers and opaque internal IDs.
-- It is intentionally readable by unauthenticated client update-check requests.
CREATE TABLE public_app_index (
  public_id text PRIMARY KEY CHECK (public_id ~ '^app_pub_[A-Za-z0-9_-]{16,80}$'),
  organization_id uuid NOT NULL,
  application_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, application_id),
  UNIQUE (public_id, organization_id, application_id),
  FOREIGN KEY (organization_id, application_id) REFERENCES applications(organization_id, id)
);

ALTER TABLE client_attestation_key_index
  ADD CONSTRAINT client_attestation_key_index_public_app_fk
  FOREIGN KEY (application_public_id, organization_id, application_id)
  REFERENCES public_app_index(public_id, organization_id, application_id);

CREATE INDEX projects_tenant_created_idx ON projects (organization_id, created_at DESC, id DESC);
CREATE INDEX applications_tenant_project_idx ON applications (organization_id, project_id, created_at DESC, id DESC);
CREATE INDEX runtime_profiles_lookup_idx ON runtime_profiles (organization_id, app_platform_id, fingerprint, bundle_format);
CREATE INDEX channels_lookup_idx ON channels (organization_id, application_id, name);
CREATE INDEX api_tokens_tenant_project_idx ON api_tokens (organization_id, project_id);
CREATE INDEX deployments_channel_status_idx ON deployments (organization_id, channel_id, status, sequence DESC);
CREATE INDEX update_events_tenant_created_idx ON update_events (organization_id, created_at DESC);
CREATE INDEX audit_events_tenant_created_idx ON audit_events (organization_id, created_at DESC);
CREATE INDEX client_attestation_challenges_expiry_idx ON client_attestation_challenges (expires_at);
CREATE INDEX client_attestation_keys_tenant_created_idx ON client_attestation_keys (organization_id, application_id, created_at DESC);
CREATE INDEX client_rate_limit_buckets_updated_idx ON client_rate_limit_buckets (updated_at);
CREATE INDEX client_attestation_key_index_lookup_idx ON client_attestation_key_index (application_public_id, platform, installation_id, key_id);
CREATE UNIQUE INDEX installations_attestation_key_unique
  ON installations (organization_id, application_id, attestation_key_id)
  WHERE attestation_key_id IS NOT NULL;

ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;
CREATE POLICY organization_tenant_isolation ON organizations
  USING (id = NULLIF(current_setting('app.organization_id', true), '')::uuid)
  WITH CHECK (id = NULLIF(current_setting('app.organization_id', true), '')::uuid);

DO $$
DECLARE
  table_name text;
BEGIN
  FOREACH table_name IN ARRAY ARRAY[
    'projects', 'applications', 'app_platforms', 'environments', 'runtime_profiles',
    'channels', 'api_tokens', 'releases', 'artifacts', 'release_artifacts',
    'deployments', 'installations', 'update_events', 'audit_events', 'client_attestation_keys'
  ] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', table_name);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', table_name);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I USING (organization_id = NULLIF(current_setting(''app.organization_id'', true), '''')::uuid) WITH CHECK (organization_id = NULLIF(current_setting(''app.organization_id'', true), '''')::uuid)',
      table_name
    );
  END LOOP;
END $$;

CREATE FUNCTION reject_audit_event_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_events are append-only' USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER audit_events_append_only
  BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION reject_audit_event_mutation();

CREATE FUNCTION reject_immutable_row_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is immutable', TG_TABLE_NAME USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER app_platforms_immutable BEFORE UPDATE OR DELETE ON app_platforms
  FOR EACH ROW EXECUTE FUNCTION reject_immutable_row_mutation();
CREATE TRIGGER environments_immutable BEFORE UPDATE OR DELETE ON environments
  FOR EACH ROW EXECUTE FUNCTION reject_immutable_row_mutation();
CREATE TRIGGER channels_immutable BEFORE UPDATE OR DELETE ON channels
  FOR EACH ROW EXECUTE FUNCTION reject_immutable_row_mutation();
CREATE TRIGGER runtime_profiles_immutable BEFORE UPDATE OR DELETE ON runtime_profiles
  FOR EACH ROW EXECUTE FUNCTION reject_immutable_row_mutation();
CREATE TRIGGER artifacts_immutable BEFORE UPDATE OR DELETE ON artifacts
  FOR EACH ROW EXECUTE FUNCTION reject_immutable_row_mutation();
CREATE TRIGGER release_artifacts_immutable BEFORE UPDATE OR DELETE ON release_artifacts
  FOR EACH ROW EXECUTE FUNCTION reject_immutable_row_mutation();
CREATE TRIGGER public_app_index_immutable BEFORE UPDATE OR DELETE ON public_app_index
  FOR EACH ROW EXECUTE FUNCTION reject_immutable_row_mutation();
CREATE TRIGGER update_events_immutable BEFORE UPDATE OR DELETE ON update_events
  FOR EACH ROW EXECUTE FUNCTION reject_immutable_row_mutation();
CREATE TRIGGER client_attestation_key_index_immutable BEFORE UPDATE OR DELETE ON client_attestation_key_index
  FOR EACH ROW EXECUTE FUNCTION reject_immutable_row_mutation();

CREATE FUNCTION guard_client_attestation_key_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'attestation key records cannot be deleted' USING ERRCODE = '55000';
  END IF;
  IF (NEW.id, NEW.organization_id, NEW.application_id, NEW.app_platform_id, NEW.platform,
      NEW.installation_id, NEW.key_id, NEW.application_identifier, NEW.team_id,
      NEW.app_attest_environment, NEW.public_key, NEW.public_key_sha256, NEW.receipt,
      NEW.risk_metadata, NEW.created_at)
     IS DISTINCT FROM
     (OLD.id, OLD.organization_id, OLD.application_id, OLD.app_platform_id, OLD.platform,
      OLD.installation_id, OLD.key_id, OLD.application_identifier, OLD.team_id,
      OLD.app_attest_environment, OLD.public_key, OLD.public_key_sha256, OLD.receipt,
      OLD.risk_metadata, OLD.created_at)
     OR NEW.assertion_counter < OLD.assertion_counter
     OR (OLD.last_verified_at IS NOT NULL AND (NEW.last_verified_at IS NULL OR NEW.last_verified_at < OLD.last_verified_at))
     OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at) THEN
    RAISE EXCEPTION 'attestation key material is immutable; only monotonic verification metadata may change' USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER client_attestation_keys_update_guard BEFORE UPDATE OR DELETE ON client_attestation_keys
  FOR EACH ROW EXECUTE FUNCTION guard_client_attestation_key_update();

CREATE FUNCTION guard_api_token_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'api tokens cannot be deleted; revoke them through a status transition' USING ERRCODE = '55000';
  END IF;
  IF (NEW.id, NEW.organization_id, NEW.project_id, NEW.token_hash, NEW.name, NEW.scopes,
      NEW.created_at, NEW.expires_at, NEW.revoked_at)
     IS DISTINCT FROM
     (OLD.id, OLD.organization_id, OLD.project_id, OLD.token_hash, OLD.name, OLD.scopes,
      OLD.created_at, OLD.expires_at, OLD.revoked_at)
     OR (NEW.last_used_at IS NOT NULL AND OLD.last_used_at IS NOT NULL AND NEW.last_used_at < OLD.last_used_at) THEN
    RAISE EXCEPTION 'api_tokens are immutable except for monotonic last_used_at updates' USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER api_tokens_update_guard BEFORE UPDATE OR DELETE ON api_tokens
  FOR EACH ROW EXECUTE FUNCTION guard_api_token_update();

CREATE FUNCTION guard_installation_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'installations cannot be deleted' USING ERRCODE = '55000';
  END IF;
  IF (NEW.id, NEW.organization_id, NEW.application_id, NEW.app_platform_id, NEW.installation_id,
      NEW.platform, NEW.created_at)
     IS DISTINCT FROM
     (OLD.id, OLD.organization_id, OLD.application_id, OLD.app_platform_id, OLD.installation_id,
      OLD.platform, OLD.created_at)
     OR (OLD.attestation_key_id IS NOT NULL AND NEW.attestation_key_id IS DISTINCT FROM OLD.attestation_key_id)
     OR NEW.last_seen_at < OLD.last_seen_at
     OR NEW.attestation_counter < OLD.attestation_counter THEN
    RAISE EXCEPTION 'installations permit only monotonic last_seen_at and attestation_counter updates' USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER installations_update_guard BEFORE UPDATE OR DELETE ON installations
  FOR EACH ROW EXECUTE FUNCTION guard_installation_update();

CREATE FUNCTION guard_release_status_transition() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'releases cannot be deleted' USING ERRCODE = '55000';
  END IF;
  IF (NEW.id, NEW.organization_id, NEW.application_id, NEW.app_platform_id, NEW.runtime_profile_id,
      NEW.release_id, NEW.source_commit, NEW.build_id, NEW.created_at)
     IS DISTINCT FROM
     (OLD.id, OLD.organization_id, OLD.application_id, OLD.app_platform_id, OLD.runtime_profile_id,
      OLD.release_id, OLD.source_commit, OLD.build_id, OLD.created_at) THEN
    RAISE EXCEPTION 'release fields are immutable except status' USING ERRCODE = '55000';
  END IF;
  IF NEW.status = 'ready' AND NOT EXISTS (
    SELECT 1
    FROM release_artifacts AS link
    JOIN artifacts AS artifact
      ON artifact.organization_id = link.organization_id
     AND artifact.application_id = link.application_id
     AND artifact.id = link.artifact_id
    WHERE link.organization_id = NEW.organization_id
      AND link.application_id = NEW.application_id
      AND link.release_id = NEW.id
      AND link.kind = 'bundle'
      AND artifact.kind = 'bundle'
  ) THEN
    RAISE EXCEPTION 'a release cannot become ready without a verified bundle artifact' USING ERRCODE = '23514';
  END IF;
  IF NOT (
    (OLD.status = 'draft' AND NEW.status IN ('uploaded', 'rejected', 'revoked')) OR
    (OLD.status = 'uploaded' AND NEW.status IN ('validating', 'rejected', 'revoked')) OR
    (OLD.status = 'validating' AND NEW.status IN ('ready', 'rejected', 'revoked')) OR
    (OLD.status = 'ready' AND NEW.status = 'revoked')
  ) THEN
    RAISE EXCEPTION 'invalid release status transition: % -> %', OLD.status, NEW.status USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER releases_status_guard BEFORE UPDATE OR DELETE ON releases
  FOR EACH ROW EXECUTE FUNCTION guard_release_status_transition();

CREATE FUNCTION guard_release_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.status <> 'draft' THEN
    RAISE EXCEPTION 'new releases must start in draft status' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER releases_insert_guard BEFORE INSERT ON releases
  FOR EACH ROW EXECUTE FUNCTION guard_release_insert();

CREATE FUNCTION guard_release_artifact_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  release_status text;
  artifact_kind text;
BEGIN
  SELECT status INTO release_status
  FROM releases
  WHERE organization_id = NEW.organization_id AND id = NEW.release_id AND application_id = NEW.application_id
  FOR UPDATE;
  IF release_status IS NULL OR release_status NOT IN ('draft', 'uploaded', 'validating') THEN
    RAISE EXCEPTION 'artifacts can only be attached before a release is ready' USING ERRCODE = '23514';
  END IF;
  SELECT kind INTO artifact_kind
  FROM artifacts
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
CREATE TRIGGER release_artifacts_insert_guard BEFORE INSERT ON release_artifacts
  FOR EACH ROW EXECUTE FUNCTION guard_release_artifact_insert();

CREATE FUNCTION guard_deployment_status_transition() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'deployments cannot be deleted' USING ERRCODE = '55000';
  END IF;
  IF (NEW.id, NEW.organization_id, NEW.application_id, NEW.app_platform_id, NEW.channel_id,
      NEW.release_id, NEW.runtime_profile_id, NEW.deployment_id, NEW.sequence, NEW.rollout_id,
      NEW.rollout_percentage, NEW.rollout_paused, NEW.rollout_salt, NEW.distribution_profile,
      NEW.change_class, NEW.issued_at, NEW.expires_at, NEW.created_at)
     IS DISTINCT FROM
     (OLD.id, OLD.organization_id, OLD.application_id, OLD.app_platform_id, OLD.channel_id,
      OLD.release_id, OLD.runtime_profile_id, OLD.deployment_id, OLD.sequence, OLD.rollout_id,
      OLD.rollout_percentage, OLD.rollout_paused, OLD.rollout_salt, OLD.distribution_profile,
      OLD.change_class, OLD.issued_at, OLD.expires_at, OLD.created_at) THEN
    RAISE EXCEPTION 'deployment fields are immutable except status' USING ERRCODE = '55000';
  END IF;
  IF NOT (OLD.status IN ('active', 'paused') AND NEW.status IN ('superseded', 'completed')) THEN
    RAISE EXCEPTION 'invalid deployment status transition: % -> %', OLD.status, NEW.status USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER deployments_status_guard BEFORE UPDATE OR DELETE ON deployments
  FOR EACH ROW EXECUTE FUNCTION guard_deployment_status_transition();

CREATE FUNCTION guard_deployment_sequence() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  last_sequence bigint;
BEGIN
  SELECT COALESCE(MAX(sequence), 0) INTO last_sequence
  FROM deployments
  WHERE organization_id = NEW.organization_id AND channel_id = NEW.channel_id;
  IF NEW.sequence <= last_sequence THEN
    RAISE EXCEPTION 'deployment sequence must increase for each channel' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER deployments_sequence_guard BEFORE INSERT ON deployments
  FOR EACH ROW EXECUTE FUNCTION guard_deployment_sequence();

CREATE FUNCTION guard_deployment_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  release_status text;
  has_bundle boolean;
BEGIN
  IF NEW.status <> 'active' THEN
    RAISE EXCEPTION 'new deployments must start active' USING ERRCODE = '23514';
  END IF;
  SELECT status INTO release_status
  FROM releases
  WHERE organization_id = NEW.organization_id AND id = NEW.release_id
    AND application_id = NEW.application_id AND app_platform_id = NEW.app_platform_id
    AND runtime_profile_id = NEW.runtime_profile_id
  FOR KEY SHARE;
  IF release_status IS DISTINCT FROM 'ready' THEN
    RAISE EXCEPTION 'deployments require a ready release for the same runtime' USING ERRCODE = '23514';
  END IF;
  SELECT EXISTS (
    SELECT 1
    FROM release_artifacts AS release_artifact
    JOIN artifacts AS artifact
      ON artifact.organization_id = release_artifact.organization_id
     AND artifact.id = release_artifact.artifact_id
     AND artifact.application_id = release_artifact.application_id
    WHERE release_artifact.organization_id = NEW.organization_id
      AND release_artifact.application_id = NEW.application_id
      AND release_artifact.release_id = NEW.release_id
      AND release_artifact.kind = 'bundle'
      AND artifact.kind = 'bundle'
  ) INTO has_bundle;
  IF NOT has_bundle THEN
    RAISE EXCEPTION 'deployments require a release containing a bundle artifact' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER deployments_insert_guard BEFORE INSERT ON deployments
  FOR EACH ROW EXECUTE FUNCTION guard_deployment_insert();

CREATE FUNCTION guard_attestation_challenge_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.expires_at <= now() OR OLD.consumed_at < now() - interval '5 minutes' THEN
      RETURN OLD;
    END IF;
    RAISE EXCEPTION 'only expired or aged consumed attestation challenges can be deleted' USING ERRCODE = '55000';
  END IF;
  IF OLD.consumed_at IS NOT NULL OR NEW.consumed_at IS NULL OR NEW.consumed_at > now() OR
     (NEW.id, NEW.nonce_hash, NEW.expires_at, NEW.created_at)
     IS DISTINCT FROM
     (OLD.id, OLD.nonce_hash, OLD.expires_at, OLD.created_at) THEN
    RAISE EXCEPTION 'attestation challenges can only be consumed once' USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER client_attestation_challenges_update_guard
  BEFORE UPDATE OR DELETE ON client_attestation_challenges
  FOR EACH ROW EXECUTE FUNCTION guard_attestation_challenge_update();

DO $$
BEGIN
  IF current_user <> 'ota_migrator' THEN
    RAISE EXCEPTION 'Run migrations as ota_migrator using MIGRATOR_DATABASE_URL';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ota_migrator' AND (rolsuper OR rolbypassrls)) THEN
    RAISE EXCEPTION 'The ota_migrator database role must be non-superuser and NOBYPASSRLS';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ota_admin') THEN
    RAISE EXCEPTION 'Create the non-superuser, NOBYPASSRLS database role ota_admin before running migrations';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ota_admin' AND (rolsuper OR rolbypassrls)) THEN
    RAISE EXCEPTION 'The ota_admin database role must be non-superuser and NOBYPASSRLS';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ota_client') THEN
    RAISE EXCEPTION 'Create the non-superuser, NOBYPASSRLS database role ota_client before running migrations';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ota_client' AND (rolsuper OR rolbypassrls)) THEN
    RAISE EXCEPTION 'The ota_client database role must be non-superuser and NOBYPASSRLS';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ota_attestation') THEN
    RAISE EXCEPTION 'Create the restricted ota_attestation role before running migrations';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ota_attestation' AND (rolsuper OR rolbypassrls)) THEN
    RAISE EXCEPTION 'The ota_attestation database role must be non-superuser and NOBYPASSRLS';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ota_token_admin') THEN
    RAISE EXCEPTION 'Create the restricted ota_token_admin role before running migrations';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ota_token_admin' AND (rolsuper OR rolbypassrls)) THEN
    RAISE EXCEPTION 'The ota_token_admin database role must be non-superuser and NOBYPASSRLS';
  END IF;
END $$;

GRANT USAGE ON SCHEMA ota TO ota_admin, ota_client;
GRANT USAGE ON SCHEMA ota TO ota_token_admin;
GRANT USAGE ON SCHEMA ota TO ota_attestation;
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA ota FROM ota_admin, ota_client, ota_attestation;
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA ota FROM ota_token_admin;
-- Legacy shared runtime role is deliberately left without privileges after the admin/client split.
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ota_app') THEN
    REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA ota FROM ota_app;
    REVOKE ALL PRIVILEGES ON SCHEMA ota FROM ota_app;
  END IF;
END $$;
GRANT SELECT ON organizations, api_tokens TO ota_admin;
GRANT UPDATE (last_used_at) ON api_tokens TO ota_admin;
GRANT SELECT, INSERT ON
  projects, applications, app_platforms, environments, runtime_profiles, channels,
  releases, artifacts, release_artifacts, deployments, installations, update_events,
  audit_events, public_app_index
TO ota_admin;
GRANT UPDATE (status) ON releases, deployments TO ota_admin;

GRANT SELECT ON
  applications, app_platforms, environments, runtime_profiles, channels,
  releases, artifacts, release_artifacts, deployments, installations, update_events,
  public_app_index
TO ota_client;
GRANT INSERT ON installations, update_events TO ota_client;
GRANT UPDATE (last_seen_at, attestation_counter, attestation_key_id) ON installations TO ota_client;

GRANT SELECT ON app_platforms, public_app_index, client_attestation_keys,
  client_attestation_key_index, client_attestation_challenges TO ota_attestation;
GRANT INSERT ON client_attestation_keys, client_attestation_key_index, audit_events TO ota_attestation;
GRANT INSERT (id, nonce_hash, expires_at) ON client_attestation_challenges TO ota_attestation;
GRANT UPDATE (assertion_counter, last_verified_at) ON client_attestation_keys TO ota_attestation;
GRANT UPDATE (consumed_at) ON client_attestation_challenges TO ota_attestation;
GRANT DELETE ON client_attestation_challenges TO ota_attestation;
GRANT SELECT, INSERT, UPDATE, DELETE ON client_rate_limit_buckets TO ota_attestation;

GRANT SELECT ON organizations, projects TO ota_token_admin;
GRANT INSERT ON api_tokens, audit_events TO ota_token_admin;

ALTER DEFAULT PRIVILEGES FOR ROLE ota_migrator IN SCHEMA ota
  REVOKE ALL ON TABLES FROM ota_admin, ota_client, ota_attestation, ota_token_admin;
ALTER DEFAULT PRIVILEGES FOR ROLE ota_migrator IN SCHEMA ota
  GRANT SELECT ON TABLES TO ota_admin;
ALTER DEFAULT PRIVILEGES FOR ROLE ota_migrator IN SCHEMA ota
  GRANT SELECT ON TABLES TO ota_client;
ALTER DEFAULT PRIVILEGES FOR ROLE ota_migrator IN SCHEMA ota
  GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO ota_admin, ota_client;
ALTER DEFAULT PRIVILEGES FOR ROLE ota_migrator IN SCHEMA ota
  GRANT EXECUTE ON FUNCTIONS TO ota_admin, ota_client;
ALTER DEFAULT PRIVILEGES FOR ROLE ota_migrator IN SCHEMA ota
  GRANT USAGE ON TYPES TO ota_admin, ota_client;
