import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Pool } from "pg";
import { ArtifactSchema, ChannelSchema, DeploymentSchema, ReleaseManifestSchema, ReleaseSchema, SignedReleaseManifestSchema, type Artifact, type ChangeClass, type DistributionProfile, type Platform } from "@ota/protocol";
import type { ArtifactStore } from "@ota/storage";
import { adminScopePreHandler, parseAdminBearer, type AdminContext } from "./auth.js";
import type { DistributionPolicyEvaluator } from "./policy.js";
import type { ReleaseSigner } from "./signing.js";

const maxArtifactSize = 64 * 1024 * 1024;
const maxReleaseSize = 256 * 1024 * 1024;
const maxArtifacts = 256;
const deploymentLifetime = 24 * 60 * 60 * 1000;
const prefix = "/api/v1/admin/applications/:applicationId";
const uuid = { type: "string", format: "uuid" } as const;
const releaseId = { type: "string", pattern: "^rel_[A-Za-z0-9_-]{8,80}$" } as const;
const sha = { type: "string", pattern: "^[a-f0-9]{64}$" } as const;
const fingerprint = { type: "string", pattern: "^sha256:[a-f0-9]{64}$" } as const;
const slug = { type: "string", pattern: "^[a-z0-9]+(-[a-z0-9]+)*$", maxLength: 64 } as const;
const platform = { type: "string", enum: ["ios", "android"] } as const;
const percentage = { type: "integer", minimum: 0, maximum: 100 } as const;
const profile = { type: "string", enum: ["internal", "app-store-public", "google-play-public"] } as const;
const changeClass = { type: "string", enum: ["bug-fix", "feature", "ui-only", "asset-only", "security-patch", "native", "permission", "sdk"] } as const;
const text128 = { type: "string", minLength: 1, maxLength: 128 } as const;
const object = (properties: Record<string, unknown>) => ({ type: "object", additionalProperties: false, required: Object.keys(properties), properties });
const params = (extra: Record<string, unknown> = {}) => object({ applicationId: uuid, ...extra });
const routeSchema = (summary: string, extra: Record<string, unknown> = {}, body?: Record<string, unknown>) => ({ tags: ["admin"], summary, security: [{ bearerAuth: [] }], params: params(extra), ...(body ? { body: object(body) } : {}) });

interface Dependencies { pool: Pool; signer?: ReleaseSigner; artifactStore?: ArtifactStore; distributionPolicyEvaluator?: DistributionPolicyEvaluator }
interface ApplicationRow { id: string; public_id: string }
interface ReleaseRow { id: string; release_id: string; application_id: string; app_platform_id: string; runtime_profile_id: string; platform: Platform; application_identifier: string; fingerprint: string; bundle_format: string; framework_id: string; status: string; source_commit: string; build_id: string; created_at: Date; manifest: unknown }
interface ChannelRow { id: string; application_id: string; app_platform_id: string; platform: Platform; environment: string; name: string; created_at: Date }
interface DeploymentRow { id: string; deployment_id: string; application_id: string; channel_id: string; release_internal_id: string; release_id: string; runtime_profile_id: string; sequence: string; status: string; rollout_id: string; rollout_percentage: number; rollout_paused: boolean; rollout_salt: Buffer; distribution_profile: DistributionProfile; change_class: ChangeClass; created_at: Date }
interface ArtifactRow { id: string; artifact_id: string; kind: Artifact["kind"]; sha256: string; size: string; content_type: string; storage_key: string }
class ApiError extends Error { constructor(readonly statusCode: number, readonly code: string, message: string) { super(message); } }
const fail = (status: number, code: string, message: string): never => { throw new ApiError(status, code, message); };
const required = <T>(value: T | undefined, code: string): T => value ?? fail(404, code, "Resource is unknown.");
const opaqueId = (prefix: string) => `${prefix}_${randomBytes(18).toString("base64url")}`;
const toRelease = (row: ReleaseRow) => ReleaseSchema.parse({ id: row.id, releaseId: row.release_id, applicationId: row.application_id, platform: row.platform, runtimeFingerprint: row.fingerprint, bundleFormat: row.bundle_format, status: row.status, createdAt: row.created_at.toISOString() });
const toChannel = (row: ChannelRow) => ChannelSchema.parse({ id: row.id, applicationId: row.application_id, platform: row.platform, environment: row.environment, name: row.name, createdAt: row.created_at.toISOString() });
const toDeployment = (row: DeploymentRow) => DeploymentSchema.parse({ id: row.id, deploymentId: row.deployment_id, applicationId: row.application_id, channelId: row.channel_id, releaseId: row.release_id, sequence: Number(row.sequence), status: row.status, rolloutPercentage: row.rollout_percentage, rolloutPaused: row.rollout_paused, createdAt: row.created_at.toISOString() });
const toArtifact = (row: ArtifactRow) => ArtifactSchema.parse({ artifactId: row.artifact_id, kind: row.kind, sha256: row.sha256, size: Number(row.size), contentType: row.content_type, path: row.storage_key });

async function audit(context: AdminContext, action: string, resourceType: string, id: string, metadata: Record<string, unknown> = {}) {
  await context.client.query(`INSERT INTO audit_events (id, organization_id, actor_type, actor_token_id, action, resource_type, resource_id, metadata) VALUES ($1,$2,'api_token',$3,$4,$5,$6,$7::jsonb)`, [randomUUID(), context.organizationId, context.tokenId, action, resourceType, id, JSON.stringify(metadata)]);
}
async function scopedApp(context: AdminContext, id: string): Promise<ApplicationRow> {
  return required((await context.client.query<ApplicationRow>(`SELECT id, public_id FROM applications WHERE organization_id=$1 AND id=$2 AND status='active' AND ($3::uuid IS NULL OR project_id=$3)`, [context.organizationId,id,context.projectId])).rows[0], "APPLICATION_UNKNOWN");
}
const releaseSelect = `SELECT r.*, p.platform, p.application_identifier, rt.fingerprint, rt.bundle_format, rt.framework_id, m.manifest FROM releases r JOIN app_platforms p ON p.organization_id=r.organization_id AND p.id=r.app_platform_id JOIN runtime_profiles rt ON rt.organization_id=r.organization_id AND rt.id=r.runtime_profile_id LEFT JOIN release_manifests m ON m.organization_id=r.organization_id AND m.release_id=r.id`;
async function loadRelease(context: AdminContext, app: ApplicationRow, id: string, lock = false): Promise<ReleaseRow> {
  return required((await context.client.query<ReleaseRow>(`${releaseSelect} WHERE r.organization_id=$1 AND r.application_id=$2 AND r.release_id=$3 ${lock ? "FOR UPDATE OF r" : ""}`, [context.organizationId, app.id, id])).rows[0], "RELEASE_UNKNOWN");
}
const channelSelect = `SELECT c.*, p.platform, e.name AS environment FROM channels c JOIN app_platforms p ON p.organization_id=c.organization_id AND p.id=c.app_platform_id JOIN environments e ON e.organization_id=c.organization_id AND e.id=c.environment_id`;
async function loadChannel(context: AdminContext, app: ApplicationRow, id: string, lock = false): Promise<ChannelRow> {
  return required((await context.client.query<ChannelRow>(`${channelSelect} WHERE c.organization_id=$1 AND c.application_id=$2 AND c.id=$3 ${lock ? "FOR UPDATE OF c" : ""}`, [context.organizationId, app.id, id])).rows[0], "CHANNEL_UNKNOWN");
}
const deploymentSelect = `SELECT d.*, d.release_id AS release_internal_id, r.release_id AS release_id, d.sequence::text FROM deployments d JOIN releases r ON r.organization_id=d.organization_id AND r.id=d.release_id`;
async function currentDeployment(context: AdminContext, channel: ChannelRow): Promise<DeploymentRow> {
  return required((await context.client.query<DeploymentRow>(`${deploymentSelect} WHERE d.organization_id=$1 AND d.channel_id=$2 AND d.status IN ('active','paused') ORDER BY d.sequence DESC LIMIT 1`, [context.organizationId,channel.id])).rows[0], "DEPLOYMENT_UNKNOWN");
}
async function loadArtifacts(context: AdminContext, release: ReleaseRow): Promise<Artifact[]> {
  const result = await context.client.query<ArtifactRow>(`SELECT a.* FROM release_artifacts ra JOIN artifacts a ON a.organization_id=ra.organization_id AND a.application_id=ra.application_id AND a.id=ra.artifact_id WHERE ra.organization_id=$1 AND ra.application_id=$2 AND ra.release_id=$3 ORDER BY a.artifact_id`, [context.organizationId, release.application_id, release.id]);
  return result.rows.map(toArtifact);
}
async function verifyStored(store: ArtifactStore, artifact: Artifact) {
  const meta = await store.head(artifact.sha256);
  if (!meta || meta.sha256 !== artifact.sha256 || meta.size !== artifact.size || meta.key !== artifact.path) throw new Error("Artifact metadata mismatch");
  const stream = await store.get(artifact.sha256);
  const digest = createHash("sha256");
  let size = 0;
  try {
    for await (const chunk of stream) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += bytes.length;
      if (size > artifact.size || size > maxArtifactSize) throw new Error("Artifact exceeds expected size");
      digest.update(bytes);
    }
  } finally { stream.destroy(); }
  if (size !== artifact.size || digest.digest("hex") !== artifact.sha256) throw new Error("Artifact bytes mismatch");
}
function requireStore(deps: Dependencies): ArtifactStore { return deps.artifactStore ?? fail(503,"ARTIFACT_STORAGE_UNAVAILABLE","Artifact storage is not configured."); }
async function assertPolicy(deps: Dependencies, app: ApplicationRow, channel: ChannelRow, release: ReleaseRow, distributionProfile: DistributionProfile, classification: ChangeClass) {
  if (["native","permission","sdk"].includes(classification) || (distributionProfile === "app-store-public" && channel.platform !== "ios") || (distributionProfile === "google-play-public" && channel.platform !== "android")) fail(422,"POLICY_REJECTED","The change or distribution profile is not permitted for this platform.");
  if (distributionProfile === "internal") return;
  const evaluator = deps.distributionPolicyEvaluator ?? fail(503,"DISTRIBUTION_POLICY_UNAVAILABLE","Public store policy evaluation is not configured.");
  const manifest = SignedReleaseManifestSchema.parse(release.manifest);
  let decision;
  try { decision = await evaluator.evaluate({ applicationPublicId: app.public_id, applicationIdentifier: release.application_identifier, platform: channel.platform, environment: channel.environment, distributionProfile, changeClass: classification, runtimeFingerprint: release.fingerprint, bundleFormat: release.bundle_format, artifacts: manifest.artifacts.map(({artifactId,sha256,kind,size})=>({artifactId,sha256,kind,size})) }); } catch { return fail(503,"DISTRIBUTION_POLICY_UNAVAILABLE","Public store policy evaluation failed."); }
  if (!decision.approved) fail(422,"POLICY_REJECTED","Public store policy rejected this deployment.");
  if (!decision.approvalId || !decision.policyVersion) fail(503,"DISTRIBUTION_POLICY_UNAVAILABLE","Public store approval is missing its version or ID.");
}
async function newDeployment(context: AdminContext, app: ApplicationRow, channel: ChannelRow, release: ReleaseRow, settings: { percentage: number; paused: boolean; distributionProfile: DistributionProfile; changeClass: ChangeClass; rolloutId?: string; salt?: Buffer }) {
  if (release.status !== "ready" || !SignedReleaseManifestSchema.safeParse(release.manifest).success) fail(409,"RELEASE_NOT_READY","Release is not signed and ready.");
  if (release.app_platform_id !== channel.app_platform_id) fail(409,"PLATFORM_MISMATCH","Release belongs to another platform.");
  const sequenceRow = (await context.client.query<{sequence:string}>(`SELECT (COALESCE(MAX(sequence),0)+1)::text AS sequence FROM deployments WHERE organization_id=$1 AND channel_id=$2`,[context.organizationId,channel.id])).rows[0]!;
  const sequence = Number(sequenceRow.sequence);
  if (!Number.isSafeInteger(sequence)) fail(409,"SEQUENCE_EXHAUSTED","Channel deployment sequence is exhausted.");
  await context.client.query(`UPDATE deployments SET status='superseded' WHERE organization_id=$1 AND channel_id=$2 AND status IN ('active','paused')`,[context.organizationId,channel.id]);
  const id = randomUUID();
  const issued = new Date();
  await context.client.query(`INSERT INTO deployments (id,organization_id,application_id,app_platform_id,channel_id,release_id,runtime_profile_id,deployment_id,sequence,status,rollout_id,rollout_percentage,rollout_paused,rollout_salt,distribution_profile,change_class,issued_at,expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'active',$10,$11,$12,$13,$14,$15,$16,$17)`,[id,context.organizationId,app.id,channel.app_platform_id,channel.id,release.id,release.runtime_profile_id,opaqueId("dep"),sequence,settings.rolloutId ?? opaqueId("rollout"),settings.percentage,settings.paused,settings.salt ?? randomBytes(32),settings.distributionProfile,settings.changeClass,issued,new Date(issued.getTime()+deploymentLifetime)]);
  return toDeployment((await context.client.query<DeploymentRow>(`${deploymentSelect} WHERE d.organization_id=$1 AND d.id=$2`,[context.organizationId,id])).rows[0]!);
}

type RouteHandler = (request: FastifyRequest, reply: FastifyReply, context: AdminContext, app: ApplicationRow, path: {applicationId:string; releaseId:string; channelId:string; sha256:string}) => Promise<unknown>;
function handler(fn: RouteHandler) { return async (request: FastifyRequest, reply: FastifyReply) => {
  const context = request.adminContext!;
  const path = request.params as {applicationId:string; releaseId:string; channelId:string; sha256:string};
  try { return await fn(request,reply,context,await scopedApp(context,path.applicationId),path); }
  catch (error) {
    if (error instanceof ApiError) return reply.code(error.statusCode).send({error:{code:error.code,message:error.message}});
    if (typeof error === "object" && error !== null && "code" in error && error.code === "23505") return reply.code(409).send({error:{code:"CONFLICT",message:"Resource already exists."}});
    throw error;
  }
}; }

export function registerReleaseLifecycle(app: FastifyInstance, deps: Dependencies) {
  const read = adminScopePreHandler(deps.pool,["ota.read"]);
  const releaseWrite = adminScopePreHandler(deps.pool,["ota.releases.publish"]);
  const deploymentWrite = adminScopePreHandler(deps.pool,["ota.deployments.manage"]);
  const rollbackWrite = adminScopePreHandler(deps.pool,["ota.deployments.rollback"]);
  app.addContentTypeParser("application/octet-stream", {parseAs:"buffer",bodyLimit:maxArtifactSize}, (_req,body,done)=>done(null,body));
  app.post(`${prefix}/releases`,{preHandler:releaseWrite,schema:routeSchema("Create a release draft",{}, {platform,runtimeFingerprint:fingerprint,sourceCommit:text128,buildId:text128})},handler(async(request,reply,context,application)=>{
    const body = request.body as {platform:Platform;runtimeFingerprint:string;sourceCommit:string;buildId:string};
    const runtime = required((await context.client.query<{id:string;app_platform_id:string}>(`SELECT rt.id,rt.app_platform_id FROM runtime_profiles rt JOIN app_platforms p ON p.organization_id=rt.organization_id AND p.id=rt.app_platform_id WHERE rt.organization_id=$1 AND rt.application_id=$2 AND p.platform=$3 AND rt.fingerprint=$4`,[context.organizationId,application.id,body.platform,body.runtimeFingerprint])).rows[0],"RUNTIME_UNKNOWN");
    const id=randomUUID(), publicId=opaqueId("rel");
    await context.client.query(`INSERT INTO releases (id,organization_id,application_id,app_platform_id,runtime_profile_id,release_id,status,source_commit,build_id) VALUES ($1,$2,$3,$4,$5,$6,'draft',$7,$8)`,[id,context.organizationId,application.id,runtime.app_platform_id,runtime.id,publicId,body.sourceCommit,body.buildId]);
    await audit(context,"release.created","release",id);
    return reply.code(201).send(toRelease(await loadRelease(context,application,publicId)));
  }));
  app.get(`${prefix}/releases`,{preHandler:read,schema:routeSchema("List releases")},handler(async(_request,_reply,context,application)=>({items:(await context.client.query<ReleaseRow>(`${releaseSelect} WHERE r.organization_id=$1 AND r.application_id=$2 ORDER BY r.created_at DESC,r.id DESC LIMIT 100`,[context.organizationId,application.id])).rows.map(toRelease)})));
  app.put(`${prefix}/releases/:releaseId/artifacts/:sha256`,{onRequest:async(request,reply)=>{ if (!parseAdminBearer(request.headers.authorization)) return reply.code(401).send({error:{code:"UNAUTHENTICATED",message:"A valid admin bearer token is required."}}); },preHandler:releaseWrite,bodyLimit:maxArtifactSize,schema:routeSchema("Upload content-addressed artifact",{releaseId,sha256:sha})},handler(async(request,reply,context,application,path)=>{
    const store=requireStore(deps), release=await loadRelease(context,application,path.releaseId,true);
    if (!["draft","uploaded"].includes(release.status)) fail(409,"RELEASE_IMMUTABLE","Artifacts cannot change after validation begins.");
    const kind=request.headers["x-ota-artifact-kind"], sizeHeader=request.headers["x-ota-artifact-size"], contentType=request.headers["x-ota-artifact-content-type"];
    if (typeof sizeHeader!=="string" || !/^\d+$/.test(sizeHeader) || !Buffer.isBuffer(request.body)) return fail(400,"ARTIFACT_INVALID","Raw artifact body and size header are required.");
    const artifact=ArtifactSchema.safeParse({artifactId:`sha256:${path.sha256}`,kind,sha256:path.sha256,size:Number(sizeHeader),contentType,path:`sha256/${path.sha256.slice(0,2)}/${path.sha256}`});
    if (!artifact.success || artifact.data.size>maxArtifactSize || request.body.length!==artifact.data.size || createHash("sha256").update(request.body).digest("hex")!==path.sha256) return fail(422,"ARTIFACT_INVALID","Artifact hash, size, or metadata is invalid.");
    const a=artifact.data, existing=await loadArtifacts(context,release);
    const prior=existing.find(item=>item.artifactId===a.artifactId);
    if (prior && JSON.stringify(prior)!==JSON.stringify(a)) fail(409,"ARTIFACT_CONFLICT","Artifact metadata cannot change.");
    if (!prior && (existing.length>=maxArtifacts || existing.reduce((n,item)=>n+item.size,0)+a.size>maxReleaseSize || (a.kind==="bundle" && existing.some(item=>item.kind==="bundle")))) fail(422,"ARTIFACT_LIMIT","Release artifact limit or single bundle rule exceeded.");
    try { await store.put({body:request.body,sha256:a.sha256,size:a.size,contentType:a.contentType}); await verifyStored(store,a); } catch { return fail(503,"ARTIFACT_STORAGE_ERROR","Artifact storage could not be verified."); }
    if (prior) return reply.code(200).send(prior);
    await context.client.query(`INSERT INTO artifacts (id,organization_id,application_id,artifact_id,sha256,kind,size,content_type,storage_key) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (organization_id,application_id,artifact_id) DO NOTHING`,[randomUUID(),context.organizationId,application.id,a.artifactId,a.sha256,a.kind,a.size,a.contentType,a.path]);
    const stored=required((await context.client.query<ArtifactRow>(`SELECT * FROM artifacts WHERE organization_id=$1 AND application_id=$2 AND artifact_id=$3`,[context.organizationId,application.id,a.artifactId])).rows[0],"ARTIFACT_UNKNOWN");
    if (JSON.stringify(toArtifact(stored))!==JSON.stringify(a)) fail(409,"ARTIFACT_CONFLICT","Artifact metadata cannot change.");
    await context.client.query(`INSERT INTO release_artifacts (id,organization_id,application_id,release_id,artifact_id,kind) VALUES ($1,$2,$3,$4,$5,$6)`,[randomUUID(),context.organizationId,application.id,release.id,stored.id,a.kind]);
    if (release.status==="draft") await context.client.query(`UPDATE releases SET status='uploaded' WHERE organization_id=$1 AND id=$2`,[context.organizationId,release.id]);
    await audit(context,"artifact.uploaded","release",release.id,{artifactId:a.artifactId});
    return reply.code(201).send(a);
  }));
  app.post(`${prefix}/releases/:releaseId/validate`,{preHandler:releaseWrite,schema:routeSchema("Verify and sign an immutable release",{releaseId},{})},handler(async(_request,reply,context,application,path)=>{
    const release=await loadRelease(context,application,path.releaseId,true);
    if (release.status==="ready") { const prior=SignedReleaseManifestSchema.safeParse(release.manifest); if(prior.success)return prior.data; }
    if (release.status!=="uploaded") return fail(409,"RELEASE_NOT_UPLOADED","Release has not been uploaded or is immutable.");
    const store=requireStore(deps), signer=deps.signer??fail(503,"SIGNER_UNAVAILABLE","Release signer is not configured.");
    const artifacts=await loadArtifacts(context,release);
    if (artifacts.filter(a=>a.kind==="bundle").length!==1 || artifacts.length>maxArtifacts || artifacts.reduce((n,a)=>n+a.size,0)>maxReleaseSize) fail(422,"ARTIFACT_INVALID","Release must contain exactly one bundle within the size limit.");
    try { for(const a of artifacts) await verifyStored(store,a); } catch { return fail(503,"ARTIFACT_STORAGE_ERROR","Release artifacts could not be verified."); }
    const keyId=await signer.getActiveKeyId();
    const payload=ReleaseManifestSchema.parse({schemaVersion:1,releaseId:release.release_id,application:{publicId:application.public_id,platform:release.platform},runtime:{fingerprint:release.fingerprint,bundleFormat:release.bundle_format,frameworkId:release.framework_id},artifacts,createdAt:release.created_at.toISOString(),source:{commit:release.source_commit,buildId:release.build_id},keyId});
    const signed=SignedReleaseManifestSchema.parse({...payload,signature:await signer.sign(payload,keyId)});
    if(signed.signature.keyId!==keyId)fail(503,"SIGNER_UNAVAILABLE","Signer returned a different key ID.");
    await context.client.query(`UPDATE releases SET status='validating' WHERE organization_id=$1 AND id=$2`,[context.organizationId,release.id]);
    await context.client.query(`INSERT INTO release_manifests (organization_id,application_id,release_id,manifest) VALUES ($1,$2,$3,$4::jsonb)`,[context.organizationId,application.id,release.id,JSON.stringify(signed)]);
    await context.client.query(`UPDATE releases SET status='ready' WHERE organization_id=$1 AND id=$2`,[context.organizationId,release.id]);
    await audit(context,"release.validated","release",release.id,{keyId});
    return reply.code(200).send(signed);
  }));
  app.get(`${prefix}/channels`,{preHandler:read,schema:routeSchema("List application channels")},handler(async(_request,_reply,context,application)=>({items:(await context.client.query<ChannelRow>(`${channelSelect} WHERE c.organization_id=$1 AND c.application_id=$2 ORDER BY p.platform,e.name,c.name LIMIT 100`,[context.organizationId,application.id])).rows.map(toChannel)})));
  app.post(`${prefix}/channels`,{preHandler:deploymentWrite,schema:routeSchema("Create a channel",{}, {platform,environment:slug,name:slug})},handler(async(request,reply,context,application)=>{
    const body=request.body as {platform:Platform;environment:string;name:string};
    const target=required((await context.client.query<{platform_id:string;environment_id:string}>(`SELECT p.id AS platform_id,e.id AS environment_id FROM app_platforms p JOIN environments e ON e.organization_id=p.organization_id AND e.application_id=p.application_id WHERE p.organization_id=$1 AND p.application_id=$2 AND p.platform=$3 AND e.name=$4`,[context.organizationId,application.id,body.platform,body.environment])).rows[0],"PLATFORM_OR_ENVIRONMENT_UNKNOWN");
    const id=randomUUID();
    await context.client.query(`INSERT INTO channels (id,organization_id,application_id,app_platform_id,environment_id,name) VALUES ($1,$2,$3,$4,$5,$6)`,[id,context.organizationId,application.id,target.platform_id,target.environment_id,body.name]);
    await audit(context,"channel.created","channel",id);
    return reply.code(201).send(toChannel(await loadChannel(context,application,id)));
  }));
  app.post(`${prefix}/channels/:channelId/publish`,{preHandler:releaseWrite,schema:routeSchema("Publish a signed release to a channel",{channelId:uuid},{releaseId,rolloutPercentage:percentage,distributionProfile:profile,changeClass})},handler(async(request,reply,context,application,path)=>{
    const body=request.body as {releaseId:string;rolloutPercentage:number;distributionProfile:DistributionProfile;changeClass:ChangeClass};
    const channel=await loadChannel(context,application,path.channelId,true), release=await loadRelease(context,application,body.releaseId,true);
    if(release.status!=="ready"||!release.manifest) fail(409,"RELEASE_NOT_READY","Release is not signed and ready.");
    await assertPolicy(deps,application,channel,release,body.distributionProfile,body.changeClass);
    const deployment=await newDeployment(context,application,channel,release,{percentage:body.rolloutPercentage,paused:false,distributionProfile:body.distributionProfile,changeClass:body.changeClass});
    await audit(context,"deployment.published","deployment",deployment.id,{channelId:channel.id,releaseId:release.release_id});
    return reply.code(201).send(deployment);
  }));
  app.patch(`${prefix}/channels/:channelId/rollout`,{preHandler:deploymentWrite,schema:routeSchema("Update rollout by issuing a new deployment sequence",{channelId:uuid},{rolloutPercentage:percentage,rolloutPaused:{type:"boolean"}})},handler(async(request,reply,context,application,path)=>{
    const body=request.body as {rolloutPercentage:number;rolloutPaused:boolean};
    const channel=await loadChannel(context,application,path.channelId,true), previous=await currentDeployment(context,channel), release=await loadRelease(context,application,previous.release_id,true);
    await assertPolicy(deps,application,channel,release,previous.distribution_profile,previous.change_class);
    const deployment=await newDeployment(context,application,channel,release,{percentage:body.rolloutPercentage,paused:body.rolloutPaused,distributionProfile:previous.distribution_profile,changeClass:previous.change_class,rolloutId:previous.rollout_id,salt:previous.rollout_salt});
    await audit(context,"deployment.rollout_updated","deployment",deployment.id,{previousDeploymentId:previous.deployment_id});
    return reply.code(201).send(deployment);
  }));
  app.post(`${prefix}/channels/:channelId/rollback`,{preHandler:rollbackWrite,schema:routeSchema("Roll back to a previously confirmed healthy release",{channelId:uuid},{releaseId})},handler(async(request,reply,context,application,path)=>{
    const body=request.body as {releaseId:string};
    const channel=await loadChannel(context,application,path.channelId,true), previous=await currentDeployment(context,channel), release=await loadRelease(context,application,body.releaseId,true);
    if(previous.release_id===release.release_id || previous.runtime_profile_id!==release.runtime_profile_id) fail(409,"ROLLBACK_INCOMPATIBLE","Rollback requires a different release for the same runtime.");
    const healthy=(await context.client.query<DeploymentRow>(`${deploymentSelect} WHERE d.organization_id=$1 AND d.channel_id=$2 AND d.release_id=$3 AND d.sequence<$4::bigint AND EXISTS (SELECT 1 FROM update_events e WHERE e.organization_id=d.organization_id AND e.application_id=d.application_id AND e.deployment_id=d.id AND e.release_id=d.release_id AND e.event_type='startup_confirmed' AND e.runtime_fingerprint=$5 AND NOT EXISTS (SELECT 1 FROM update_events failure WHERE failure.organization_id=e.organization_id AND failure.application_id=e.application_id AND failure.deployment_id=e.deployment_id AND failure.installation_id=e.installation_id AND failure.event_type IN ('startup_failed','rollback') AND failure.occurred_at>=e.occurred_at)) ORDER BY d.sequence DESC LIMIT 1`,[context.organizationId,channel.id,release.id,previous.sequence,release.fingerprint])).rows[0];
    if(!healthy) return fail(409,"ROLLBACK_TARGET_UNHEALTHY","No earlier confirmed deployment exists for this release and channel.");
    await assertPolicy(deps,application,channel,release,healthy.distribution_profile,healthy.change_class);
    const deployment=await newDeployment(context,application,channel,release,{percentage:100,paused:false,distributionProfile:healthy.distribution_profile,changeClass:healthy.change_class});
    await audit(context,"deployment.rolled_back","deployment",deployment.id,{previousDeploymentId:previous.deployment_id,healthyDeploymentId:healthy.deployment_id});
    return reply.code(201).send(deployment);
  }));
  app.get(`${prefix}/channels/:channelId/deployments`,{preHandler:read,schema:routeSchema("List channel deployment history",{channelId:uuid})},handler(async(_request,_reply,context,application,path)=>{const channel=await loadChannel(context,application,path.channelId);return {items:(await context.client.query<DeploymentRow>(`${deploymentSelect} WHERE d.organization_id=$1 AND d.channel_id=$2 ORDER BY d.sequence DESC LIMIT 100`,[context.organizationId,channel.id])).rows.map(toDeployment)};}));
  app.get(`${prefix}/channels/:channelId/metrics`,{preHandler:read,schema:routeSchema("Count recorded update events for a channel",{channelId:uuid})},handler(async(_request,_reply,context,application,path)=>{
    const channel=await loadChannel(context,application,path.channelId);
    const rows=(await context.client.query<{event_type:string;count:string}>(`SELECT e.event_type,COUNT(DISTINCT e.installation_id)::text AS count FROM update_events e JOIN deployments d ON d.organization_id=e.organization_id AND d.id=e.deployment_id WHERE e.organization_id=$1 AND e.application_id=$2 AND d.channel_id=$3 GROUP BY e.event_type ORDER BY e.event_type`,[context.organizationId,application.id,channel.id])).rows;
    return {counts:Object.fromEntries(rows.map(row=>[row.event_type,Number(row.count)]))};
  }));
}
