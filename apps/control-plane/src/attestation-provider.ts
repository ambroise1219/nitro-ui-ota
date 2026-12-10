import { createPublicKey } from "node:crypto";
import { AppleAppAttestVerifier, GooglePlayIntegrityVerifier, GooglePlayIntegrityApiDecoder,
  FetchGooglePlayIntegrityTransport, type GoogleOAuthClient, type GooglePlayIntegrityTransport } from "@ota/attestation";
import { GoogleAuth } from "google-auth-library";
import type { Pool } from "pg";
import type { Platform } from "@ota/protocol";
import { withTenantTransaction } from "./db.js";
import { createAppleAssertionClientData, hashAttestationNonce, toPlayIntegrityRequestHash,
  type ClientAttestationVerifier, type ClientAttestationRegistrationVerifier,
  type ClientAttestationVerificationInput, type ClientAttestationRegistrationVerificationInput,
  type VerifiedClientAttestation, type VerifiedClientAttestationRegistration } from "./attestation.js";

export type NativeAttestationIdentity =
  | { platform: "ios"; applicationIdentifier: string; teamId: string; appAttestEnvironment: "production" | "development" }
  | { platform: "android"; applicationIdentifier: string; signingCertificateSha256: string };

/** Resolve trusted application identity from server-owned configuration, not a client token. */
export interface NativeAttestationIdentityResolver {
  resolve(applicationPublicId: string, platform: Platform): Promise<NativeAttestationIdentity | null>;
}

export class PostgresAttestationIdentityResolver implements NativeAttestationIdentityResolver {
  constructor(private readonly pool: Pool) {}

  async resolve(applicationPublicId: string, platform: Platform): Promise<NativeAttestationIdentity | null> {
    const { rows } = await this.pool.query<{ organization_id: string; application_id: string }>(
      "SELECT organization_id, application_id FROM public_app_index WHERE public_id = $1", [applicationPublicId],
    );
    const app = rows[0];
    if (!app) return null;
    return withTenantTransaction(this.pool, app.organization_id, async (client) => {
      const result = await client.query<{ application_identifier: string; attestation_config: Record<string, unknown> }>(
        `SELECT application_identifier, attestation_config FROM app_platforms
         WHERE organization_id = $1 AND application_id = $2 AND platform = $3`,
        [app.organization_id, app.application_id, platform],
      );
      const row = result.rows[0];
      if (!row) return null;
      const config = row.attestation_config;
      if (platform === "ios" && typeof config?.teamId === "string" &&
        (config.appAttestEnvironment === "production" || config.appAttestEnvironment === "development")) {
        return { platform, applicationIdentifier: row.application_identifier, teamId: config.teamId,
          appAttestEnvironment: config.appAttestEnvironment };
      }
      if (platform === "android" && typeof config?.signingCertificateSha256 === "string") {
        return { platform, applicationIdentifier: row.application_identifier, signingCertificateSha256: config.signingCertificateSha256 };
      }
      return null;
    });
  }
}

function invalid(): never { throw new Error("Native attestation verification failed"); }

function assertAppleIdentity(identity: NativeAttestationIdentity | null): asserts identity is Extract<NativeAttestationIdentity, { platform: "ios" }> {
  if (!identity || identity.platform !== "ios" || !/^[A-Z0-9]{10,20}$/.test(identity.teamId) ||
      !/^[A-Za-z0-9][A-Za-z0-9.-]{1,253}[A-Za-z0-9]$/.test(identity.applicationIdentifier) ||
      (identity.appAttestEnvironment !== "production" && identity.appAttestEnvironment !== "development")) invalid();
}

function assertGoogleIdentity(identity: NativeAttestationIdentity | null): asserts identity is Extract<NativeAttestationIdentity, { platform: "android" }> {
  if (!identity || identity.platform !== "android" || identity.signingCertificateSha256.length !== 64 ||
      !/^[a-f0-9]{64}$/.test(identity.signingCertificateSha256)) invalid();
}

export interface NativeAttestationProviderOptions {
  identities: NativeAttestationIdentityResolver;
  googleVerifier?: GooglePlayIntegrityVerifier;
  clock?: () => Date;
}

/** No client-supplied identity or request digest is used as a trust anchor. */
export class NativeAttestationProvider implements ClientAttestationVerifier, ClientAttestationRegistrationVerifier {
  constructor(private readonly options: NativeAttestationProviderOptions) {}

  private apple(identity: Extract<NativeAttestationIdentity, { platform: "ios" }>): AppleAppAttestVerifier {
    return new AppleAppAttestVerifier({ environment: identity.appAttestEnvironment, clock: this.options.clock });
  }

  async verifyRegistration(input: ClientAttestationRegistrationVerificationInput): Promise<VerifiedClientAttestationRegistration> {
    if (input.provider !== "apple-app-attest" || input.platform !== "ios" || input.version !== 1) invalid();
    const challenge = hashAttestationNonce(input.nonce);
    const identity = await this.options.identities.resolve(input.applicationPublicId, "ios");
    assertAppleIdentity(identity);
    const enrolled = this.apple(identity).enroll({ keyId: input.keyId, attestationObject: input.attestationObject,
      challenge, expectedAppId: `${identity.teamId}.${identity.applicationIdentifier}` });
    if (!enrolled.receipt?.length) invalid();
    const publicKey = createPublicKey(enrolled.publicKeySpki).export({ type: "spki", format: "der" });
    return { keyId: enrolled.keyId, applicationIdentifier: identity.applicationIdentifier, platform: "ios",
      installationId: input.installationId, teamId: identity.teamId, appAttestEnvironment: enrolled.environment,
      publicKey, receipt: enrolled.receipt, initialCounter: enrolled.counter,
      riskMetadata: { receiptVerified: false, ...(enrolled.validationCategory === undefined ? {} : { validationCategory: enrolled.validationCategory }),
        ...(enrolled.bundleVersion === undefined ? {} : { bundleVersion: enrolled.bundleVersion }) } };
  }

  async verify(input: ClientAttestationVerificationInput): Promise<VerifiedClientAttestation> {
    if (input.version !== 1 || (input.platform === "ios" ? input.provider !== "apple-app-attest" :
      input.platform !== "android" || input.provider !== "google-play-integrity")) invalid();
    hashAttestationNonce(input.nonce);
    const identity = await this.options.identities.resolve(input.applicationPublicId, input.platform);
    if (input.platform === "ios") {
      assertAppleIdentity(identity);
      if (!input.keyId || !input.publicKey?.byteLength || input.previousCounter === undefined ||
        input.expectedApplicationIdentifier !== identity.applicationIdentifier || input.expectedTeamId !== identity.teamId ||
        input.expectedAppAttestEnvironment !== identity.appAttestEnvironment) invalid();
      const publicKey = createPublicKey({ key: Buffer.from(input.publicKey), type: "spki", format: "der" });
      if (!publicKey.export({ type: "spki", format: "der" }).equals(Buffer.from(input.publicKey))) invalid();
      const proof = this.apple(identity).verifyAssertion({ keyId: input.keyId, assertion: input.token,
        clientData: createAppleAssertionClientData(input.nonce, input.requestHash), challenge: input.nonce,
        publicKeySpki: publicKey.export({ type: "spki", format: "pem" }).toString(),
        expectedAppId: `${identity.teamId}.${identity.applicationIdentifier}`, expectedCounter: input.previousCounter });
      return { platform: "ios", installationId: input.installationId, requestHash: input.requestHash,
        applicationIdentifier: identity.applicationIdentifier, teamId: identity.teamId, appAttestEnvironment: identity.appAttestEnvironment,
        keyId: input.keyId, attestationKeyId: input.keyId, assertionCounter: proof.counter };
    }

    assertGoogleIdentity(identity);
    if (!this.options.googleVerifier || input.keyId !== undefined || input.publicKey !== undefined || input.previousCounter !== undefined) invalid();
    const expectedRequestHash = toPlayIntegrityRequestHash(input.requestHash);
    const verified = await this.options.googleVerifier.verify({ token: input.token,
      expectedPackageName: identity.applicationIdentifier, expectedRequestHash,
      expectedCertificateSha256: toPlayIntegrityRequestHash(identity.signingCertificateSha256), now: this.options.clock?.() });
    return { platform: "android", installationId: input.installationId, requestHash: input.requestHash,
      applicationIdentifier: verified.packageName, signingCertificateSha256: identity.signingCertificateSha256 };
  }
}

const PLAY_INTEGRITY_SCOPE = "https://www.googleapis.com/auth/playintegrity";

/** Production OAuth via Google's maintained auth library. Credentials are operator-owned ADC. */
export function createGoogleOAuthClient(env: NodeJS.ProcessEnv): GoogleOAuthClient {
  const auth = new GoogleAuth({ scopes: [PLAY_INTEGRITY_SCOPE],
    ...(env.GOOGLE_APPLICATION_CREDENTIALS ? { keyFilename: env.GOOGLE_APPLICATION_CREDENTIALS } : {}) });
  return { async getAccessToken() {
    const token = await auth.getAccessToken();
    if (!token) throw new Error("Google Play Integrity OAuth token unavailable");
    return token;
  } };
}

/** Missing Android configuration rejects Android requests; Apple remains independently enabled. */
export function createNativeAttestationDependencies(options: {
  pool: Pool;
  env: NodeJS.ProcessEnv;
  googleOAuthClient?: GoogleOAuthClient;
  googleTransport?: GooglePlayIntegrityTransport;
}): { clientAttestationVerifier: ClientAttestationVerifier; clientAttestationRegistrationVerifier: ClientAttestationRegistrationVerifier } {
  const enabled = options.env.OTA_GOOGLE_PLAY_INTEGRITY_ENABLED;
  if (enabled !== undefined && enabled !== "true" && enabled !== "false") throw new Error("OTA_GOOGLE_PLAY_INTEGRITY_ENABLED must be true or false");
  const googleVerifier = enabled === "true" ? new GooglePlayIntegrityVerifier({ decoder: new GooglePlayIntegrityApiDecoder({
    oauthClient: options.googleOAuthClient ?? createGoogleOAuthClient(options.env),
    // The provider uses fetch only as a callable. Bun's global type additionally exposes preconnect.
    transport: options.googleTransport ?? new FetchGooglePlayIntegrityTransport(((input, init) =>
      fetch(input, { ...init, signal: AbortSignal.timeout(10_000) })) as typeof fetch),
  }) }) : undefined;
  const provider = new NativeAttestationProvider({ identities: new PostgresAttestationIdentityResolver(options.pool), googleVerifier });
  return { clientAttestationVerifier: provider, clientAttestationRegistrationVerifier: provider };
}
