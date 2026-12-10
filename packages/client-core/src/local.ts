import { randomUUID } from 'node:crypto'
import { closeSync, constants, existsSync, fsyncSync, lstatSync, openSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import {
  ClientEventSchema, SignedDeploymentEnvelopeSchema, SignedReleaseManifestSchema,
  UpdateCheckResponseSchema, UpdateCheckRequestSchema,
  type Artifact, type ClientEvent, type ClientEventType, type ClientErrorCode,
  type DownloadArtifact, type SignedDeploymentEnvelope, type SignedReleaseManifest,
} from '@ota/protocol'
import { canonicalizeJson, importPublicKey, verifyPayload, type PublicKeySet } from '@ota/security'
import { createBootState } from './boot-state.js'
import type { BootBundle, BootSelection, RollbackReason, StagedRelease } from './types.js'
import { ArtifactIntegrityError, LocalArtifacts, privateDirectory, syncDirectory, type DownloadBody } from './local-artifacts.js'

export interface LocalRuntimeIdentity {
  applicationPublicId: string
  platform: 'ios' | 'android'
  environment: string
  channel: string
  runtimeFingerprint: string
  bundleFormat: string
  frameworkId: string
  installationId: string
}

export interface LocalOtaClientOptions {
  directory: string
  identity: LocalRuntimeIdentity
  embedded: BootBundle & { source: 'embedded' }
  /** Trusted keys supplied by the native installation or a verified keyset. */
  publicKeys: PublicKeySet
  /** Transport must enforce its own host allowlist and redirect policy. */
  download: (url: DownloadArtifact, artifact: Artifact) => Promise<DownloadBody>
  now?: () => Date
  maxTotalBytes?: number
  allowLoopbackHttp?: boolean
}

export interface LocalBootSelection extends BootSelection {
  attemptId?: string
  deploymentId?: string
  artifacts?: ReadonlyArray<{ artifact: Artifact; path: string }>
}

type ReleaseReference = {
  release: SignedReleaseManifest
  deployment: SignedDeploymentEnvelope
}
type Pending = { ref: ReleaseReference; phase: 'staged' | 'scheduled' | 'started'; attemptId?: string }
type State = { sequence: number; active?: ReleaseReference; previous?: ReleaseReference; pending?: Pending }
type Update = Extract<ReturnType<typeof UpdateCheckResponseSchema.parse>, { status: 'update' }>

export class OtaClientError extends Error {
  constructor(readonly code: ClientErrorCode, message: string) {
    super(message)
    this.name = 'OtaClientError'
  }
}
const reject = (code: ClientErrorCode, message: string): never => { throw new OtaClientError(code, message) }

function signedPayload<T extends { signature: unknown }>(signed: T) {
  const { signature, ...payload } = signed
  return { signature, payload }
}

function parseReference(input: unknown): ReleaseReference {
  if (!input || typeof input !== 'object') throw new Error('Invalid stored release')
  const ref = input as ReleaseReference
  return { release: SignedReleaseManifestSchema.parse(ref.release), deployment: SignedDeploymentEnvelopeSchema.parse(ref.deployment) }
}

function scopeOf(identity: LocalRuntimeIdentity): string {
  const { runtimeFingerprint, bundleFormat, frameworkId, ...scope } = identity
  return canonicalizeJson(scope).toString('utf8')
}

function initializeMarker(directory: string): void {
  const path = join(directory, '.initialized')
  let fd: number
  try {
    fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
    const stat = lstatSync(path)
    if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) throw new Error('Unsafe OTA initialization marker')
    return
  }
  try { fsyncSync(fd) } finally { closeSync(fd) }
  syncDirectory(directory)
}

function parseState(json: string): State {
  const value = JSON.parse(json) as State
  if (!value || !Number.isSafeInteger(value.sequence) || value.sequence < 0) throw new Error('Invalid stored sequence')
  const active = value.active === undefined ? undefined : parseReference(value.active)
  const previous = value.previous === undefined ? undefined : parseReference(value.previous)
  let pending: Pending | undefined
  if (value.pending !== undefined) {
    const p = value.pending
    if (!p || !['staged', 'scheduled', 'started'].includes(p.phase) ||
        (p.phase === 'started' ? typeof p.attemptId !== 'string' || !/^[a-f0-9-]{36}$/.test(p.attemptId) : p.attemptId !== undefined)) {
      throw new Error('Invalid stored pending activation')
    }
    pending = { ref: parseReference(p.ref), phase: p.phase, ...(p.attemptId ? { attemptId: p.attemptId } : {}) }
  }
  if ([active, previous, pending?.ref].some(ref => ref && ref.deployment.sequence > value.sequence)) {
    throw new Error('Stored sequence precedes release')
  }
  return { sequence: value.sequence, active, previous, pending }
}

function validateUrl(value: DownloadArtifact, allowLoopbackHttp: boolean): void {
  const url = new URL(value.url)
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if (url.username || url.password || url.hash ||
      (url.protocol !== 'https:' && !(allowLoopbackHttp && loopback && url.protocol === 'http:'))) {
    reject('POLICY_REJECTED', 'Untrusted artifact URL')
  }
}

/**
 * Local reference implementation, deliberately separated from the mobile
 * RuntimeAdapter entrypoint. SQLite serializes every state/outbox transition
 * across processes. Artifact bytes are durable before a state can refer to them.
 */
export class LocalOtaClient {
  private readonly db: DatabaseSync
  private readonly store: LocalArtifacts
  private readonly identity: Readonly<LocalRuntimeIdentity>
  private readonly identityJson: string
  private readonly embedded: BootBundle & { source: 'embedded' }
  private readonly keys: PublicKeySet
  private readonly download: LocalOtaClientOptions['download']
  private readonly clock: () => Date
  private readonly maxTotalBytes: number
  private readonly allowLoopbackHttp: boolean

  static open(options: LocalOtaClientOptions): LocalOtaClient { return new LocalOtaClient(options) }

  private constructor(options: LocalOtaClientOptions) {
    const { frameworkId, ...request } = options.identity
    const identity = UpdateCheckRequestSchema.parse(request)
    if (!/^sha256:[a-f0-9]{64}$/.test(frameworkId)) throw new Error('Invalid framework ID')
    this.identity = Object.freeze({
      applicationPublicId: identity.applicationPublicId, platform: identity.platform,
      environment: identity.environment, channel: identity.channel,
      runtimeFingerprint: identity.runtimeFingerprint, bundleFormat: identity.bundleFormat,
      installationId: identity.installationId, frameworkId,
    })
    this.identityJson = canonicalizeJson(this.identity).toString('utf8')
    this.embedded = createBootState(this.identity.runtimeFingerprint, options.embedded).embedded
    this.keys = new Map([...options.publicKeys].map(([id, key]) => [id, importPublicKey(key)]))
    this.download = options.download
    this.clock = options.now ?? (() => new Date())
    this.maxTotalBytes = options.maxTotalBytes ?? 256 * 1024 * 1024
    if (!Number.isSafeInteger(this.maxTotalBytes) || this.maxTotalBytes <= 0) throw new Error('Invalid artifact size limit')
    this.allowLoopbackHttp = options.allowLoopbackHttp === true
    const directory = privateDirectory(resolve(options.directory))
    syncDirectory(dirname(directory))
    this.store = new LocalArtifacts(directory)
    const path = join(directory, 'client.sqlite')
    const existing = existsSync(path)
    if (!existing && existsSync(join(directory, '.initialized'))) {
      throw new Error('OTA database is missing; refusing to reset replay protection')
    }
    for (const name of ['client.sqlite', 'client.sqlite-journal', 'client.sqlite-wal', 'client.sqlite-shm']) {
      const candidate = join(directory, name)
      try {
        const stat = lstatSync(candidate)
        if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) throw new Error('Unsafe client database path')
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
      }
    }
    this.db = new DatabaseSync(path)
    try {
      this.db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=DELETE; PRAGMA synchronous=EXTRA; PRAGMA fullfsync=ON;')
      this.transaction(() => {
        this.db.exec(`
          CREATE TABLE IF NOT EXISTS client_state (id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL, state TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS release_manifests (release_id TEXT PRIMARY KEY, payload TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS events (ordinal INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE, payload TEXT NOT NULL);
        `)
        const row = this.db.prepare('SELECT identity,state FROM client_state WHERE id=1').get()
        if (!row) {
          if (existing) throw new Error('Existing OTA database has no state; refusing to reset replay protection')
          this.db.prepare('INSERT INTO client_state VALUES (1, ?, ?)').run(this.identityJson, JSON.stringify({ sequence: 0 }))
        } else if (row.identity !== this.identityJson) {
          if (typeof row.identity !== 'string' || typeof row.state !== 'string') throw new Error('Invalid OTA state')
          const prior = JSON.parse(row.identity) as LocalRuntimeIdentity
          if (scopeOf(prior) !== scopeOf(this.identity) || prior.runtimeFingerprint === this.identity.runtimeFingerprint) {
            throw new Error('OTA directory belongs to another installation or runtime')
          }
          // A native runtime upgrade invalidates its bundle pointers, but not
          // the deployment sequence for this installation/channel.
          const state = parseState(row.state)
          this.db.prepare('UPDATE client_state SET identity=?,state=? WHERE id=1')
            .run(this.identityJson, JSON.stringify({ sequence: state.sequence }))
        }
      })
      syncDirectory(directory)
      initializeMarker(directory)
    } catch (error) {
      this.db.close()
      throw error
    }
  }

  close(): void { this.db.close() }

  private transaction<T>(action: () => T): T {
    this.db.exec('BEGIN IMMEDIATE')
    try {
      const result = action()
      this.db.exec('COMMIT')
      return result
    } catch (error) {
      try { this.db.exec('ROLLBACK') } catch { /* preserve original error */ }
      throw error
    }
  }

  private state(): State {
    const row = this.db.prepare('SELECT identity,state FROM client_state WHERE id=1').get()
    if (!row || typeof row.state !== 'string') throw new Error('Missing OTA state')
    if (row.identity !== this.identityJson) throw new Error('OTA runtime changed; reopen the client')
    return parseState(row.state)
  }

  private persist(state: State): void {
    if (this.db.prepare('UPDATE client_state SET state=? WHERE id=1').run(JSON.stringify(state)).changes !== 1) {
      throw new Error('Missing OTA state')
    }
  }

  private event(type: ClientEventType, ref?: ReleaseReference, errorCode?: ClientErrorCode): void {
    this.state()
    const event = ClientEventSchema.parse({
      eventId: randomUUID(), installationId: this.identity.installationId,
      runtimeFingerprint: this.identity.runtimeFingerprint, occurredAt: this.clock().toISOString(), type,
      ...(ref ? { releaseId: ref.release.releaseId, deploymentId: ref.deployment.deploymentId } : {}),
      ...(errorCode ? { errorCode } : {}),
    })
    this.db.prepare('INSERT INTO events(event_id,payload) VALUES (?,?)').run(event.eventId, JSON.stringify(event))
    // Keep a bounded durable outbox; unacknowledged events older than this cap expire.
    this.db.exec('DELETE FROM events WHERE ordinal <= (SELECT max(ordinal)-10000 FROM events)')
  }

  readEvents(limit = 100): ClientEvent[] {
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new Error('Event limit must be 1-100')
    this.state()
    return this.db.prepare('SELECT payload FROM events ORDER BY ordinal LIMIT ?').all(limit)
      .map(row => ClientEventSchema.parse(JSON.parse(String(row.payload))))
  }

  acknowledgeEvents(ids: readonly string[]): void {
    if (ids.length > 100) throw new Error('Event acknowledgement limit is 100')
    this.transaction(() => {
      this.state()
      const statement = this.db.prepare('DELETE FROM events WHERE event_id=?')
      for (const id of ids) statement.run(id)
    })
  }

  get highestAcceptedSequence(): number { return this.state().sequence }

  private verifyReference(ref: ReleaseReference, checkTime: boolean): void {
    const { release, deployment } = ref
    const signedRelease = signedPayload(release)
    const signedDeployment = signedPayload(deployment)
    if (!verifyPayload(signedRelease.payload, signedRelease.signature, this.keys) ||
        !verifyPayload(signedDeployment.payload, signedDeployment.signature, this.keys)) {
      reject('SIGNATURE_INVALID', 'OTA signature verification failed')
    }
    const identity = this.identity
    if (release.application.publicId !== identity.applicationPublicId ||
        deployment.applicationPublicId !== identity.applicationPublicId ||
        release.application.platform !== identity.platform || deployment.platform !== identity.platform ||
        deployment.environment !== identity.environment || deployment.channel !== identity.channel ||
        deployment.releaseId !== release.releaseId ||
        release.runtime.fingerprint !== identity.runtimeFingerprint ||
        deployment.runtimeFingerprint !== identity.runtimeFingerprint ||
        release.runtime.frameworkId !== identity.frameworkId ||
        release.runtime.bundleFormat !== identity.bundleFormat) {
      reject('RUNTIME_MISMATCH', 'OTA application, channel or runtime does not match')
    }
    if (deployment.rollout.paused || deployment.rollout.percentage === 0 ||
        ['native', 'permission', 'sdk'].includes(deployment.policy.changeClass) ||
        (deployment.policy.distributionProfile !== 'internal' &&
          (!deployment.policy.approvalId || !deployment.policy.policyVersion)) ||
        (deployment.policy.distributionProfile === 'app-store-public' && identity.platform !== 'ios') ||
        (deployment.policy.distributionProfile === 'google-play-public' && identity.platform !== 'android')) {
      reject('POLICY_REJECTED', 'OTA deployment policy rejected')
    }
    if (checkTime) {
      const now = this.clock().getTime()
      if (!Number.isFinite(now) || Date.parse(deployment.issuedAt) > now || Date.parse(deployment.expiresAt) <= now) {
        reject('POLICY_REJECTED', 'OTA deployment is not currently valid')
      }
    }
    const bundles = release.artifacts.filter(artifact => artifact.kind === 'bundle')
    const total = release.artifacts.reduce((size, artifact) => size + artifact.size, 0)
    if (bundles.length !== 1 || !Number.isSafeInteger(total) || total > this.maxTotalBytes) {
      reject('POLICY_REJECTED', 'OTA release requires one bundle and bounded artifact bytes')
    }
  }

  private checkStage(state: State, ref: ReleaseReference): void {
    if (ref.deployment.sequence <= state.sequence) reject('DEPLOYMENT_REPLAY', 'OTA deployment sequence was already accepted')
    if (state.pending) reject('POLICY_REJECTED', 'An activation is already pending')
    const previous = this.db.prepare('SELECT payload FROM release_manifests WHERE release_id=?').get(ref.release.releaseId)
    if (previous && previous.payload !== this.manifestIdentity(ref)) {
      reject('POLICY_REJECTED', 'Release ID already identifies different signed content')
    }
  }

  private manifestIdentity(ref: ReleaseReference): string {
    return canonicalizeJson(signedPayload(ref.release).payload).toString('utf8')
  }

  private checkDownloadTime(update: Update): void {
    const now = this.clock().getTime()
    if (!Number.isFinite(now) || update.artifacts.some(artifact => Date.parse(artifact.expiresAt) <= now)) {
      reject('POLICY_REJECTED', 'OTA download authorization expired')
    }
  }

  async verifyAndStageRelease(input: unknown): Promise<StagedRelease | null> {
    let ref: ReleaseReference | undefined
    let trustedScope = false
    try {
      const response = UpdateCheckResponseSchema.parse(input)
      if (response.status === 'no-update') {
        this.transaction(() => this.event('update_check'))
        return null
      }
      ref = { release: response.release, deployment: response.deployment }
      // Do not enqueue foreign application IDs or untrusted response IDs.
      this.verifyReference(ref, true)
      trustedScope = true
      this.checkDownloadTime(response)
      for (const url of response.artifacts) validateUrl(url, this.allowLoopbackHttp)
      this.transaction(() => {
        this.checkStage(this.state(), ref!)
        this.event('update_check', ref)
        this.event('download_started', ref)
      })
      for (const artifact of ref.release.artifacts) {
        this.checkDownloadTime(response)
        const url = response.artifacts.find(entry => entry.artifactId === artifact.artifactId)!
        await this.store.put(artifact, () => this.download({ ...url }, { ...artifact }))
      }
      this.verifyReference(ref, true)
      this.transaction(() => {
        const state = this.state()
        this.checkStage(state, ref!)
        if (!this.validFiles(ref!)) reject('ARTIFACT_HASH_MISMATCH', 'OTA artifact verification failed before staging')
        this.db.prepare('INSERT OR IGNORE INTO release_manifests VALUES (?,?)')
          .run(ref!.release.releaseId, this.manifestIdentity(ref!))
        state.sequence = ref!.deployment.sequence
        state.pending = { ref: ref!, phase: 'staged' }
        this.persist(state)
        this.event('download_completed', ref)
      })
      return this.bundle(ref)
    } catch (error) {
      const failure = error instanceof OtaClientError ? error
        : error instanceof ArtifactIntegrityError ? new OtaClientError('ARTIFACT_HASH_MISMATCH', error.message)
        : new OtaClientError('SERVICE_UNAVAILABLE', 'OTA update could not be staged')
      // Unverified IDs are never attributed to a lifecycle event.
      try {
        this.transaction(() => {
          if (!trustedScope || !ref) this.event('update_check', undefined, failure.code)
          else this.event(failure.code === 'ARTIFACT_HASH_MISMATCH' ? 'hash_failed' : 'update_rejected', ref, failure.code)
        })
      } catch { /* original rejection remains authoritative */ }
      throw failure
    }
  }

  activateOnNextLaunch(releaseId: string): void {
    const failure = this.transaction(() => {
      const state = this.state()
      if (state.pending?.phase !== 'staged' || state.pending.ref.release.releaseId !== releaseId) {
        throw new Error('Release is not staged')
      }
      try {
        this.verifyReference(state.pending.ref, true)
        if (!this.validFiles(state.pending.ref)) reject('ARTIFACT_HASH_MISMATCH', 'Staged artifact is invalid')
      } catch (error) {
        const ref = state.pending.ref
        state.pending = undefined
        this.persist(state)
        const failure = error instanceof OtaClientError ? error : new OtaClientError('POLICY_REJECTED', 'Staged release is invalid')
        this.event(failure.code === 'ARTIFACT_HASH_MISMATCH' ? 'hash_failed' : 'update_rejected', ref, failure.code)
        return failure
      }
      state.pending.phase = 'scheduled'
      this.persist(state)
      this.event('activation_pending', state.pending.ref)
    })
    if (failure) throw failure
  }

  private validFiles(ref: ReleaseReference): boolean {
    return ref.release.artifacts.every(artifact => this.store.verify(artifact))
  }

  private usable(ref: ReleaseReference | undefined, checkTime = false): ref is ReleaseReference {
    if (!ref) return false
    try {
      this.verifyReference(ref, checkTime)
      return this.validFiles(ref)
    } catch { return false }
  }

  private bundle(ref: ReleaseReference): StagedRelease {
    const artifact = ref.release.artifacts.find(artifact => artifact.kind === 'bundle')!
    return Object.freeze({
      source: 'ota', releaseId: ref.release.releaseId, bundlePath: this.store.path(artifact.sha256),
      runtimeFingerprint: this.identity.runtimeFingerprint, sha256: `sha256:${artifact.sha256}`, size: artifact.size,
    })
  }

  private selection(ref: ReleaseReference | undefined, source: LocalBootSelection['source'], attemptId?: string): LocalBootSelection {
    if (!ref) return { bundle: this.embedded, source: 'embedded' }
    return {
      bundle: this.bundle(ref), source, deploymentId: ref.deployment.deploymentId,
      ...(attemptId ? { attemptId } : {}),
      artifacts: ref.release.artifacts.map(artifact => ({ artifact: { ...artifact }, path: this.store.path(artifact.sha256) })),
    }
  }

  private recoverActive(state: State): LocalBootSelection {
    if (this.usable(state.active)) return this.selection(state.active, 'active')
    const failed = state.active
    if (failed) {
      this.event('startup_failed', failed, 'ARTIFACT_HASH_MISMATCH')
      this.event('rollback', failed)
    }
    if (this.usable(state.previous)) {
      state.active = state.previous
      state.previous = undefined
      return { ...this.selection(state.active, 'previous'), ...(failed ? { rolledBack: true, rollbackReason: 'verification-failed' as const } : {}) }
    }
    state.active = undefined
    state.previous = undefined
    return { ...this.selection(undefined, 'embedded'), ...(failed ? { rolledBack: true, rollbackReason: 'verification-failed' as const } : {}) }
  }

  /** Call exactly once per native process start, before executing any OTA code. */
  beginBoot(): LocalBootSelection {
    try {
      return this.transaction(() => {
        const state = this.state()
        if (state.pending?.phase === 'started') {
          const failed = state.pending.ref
          state.pending = undefined
          this.event('startup_failed', failed)
          this.event('rollback', failed)
          const selection = this.recoverActive(state)
          this.persist(state)
          return { ...selection, rolledBack: true, rollbackReason: 'unconfirmed-startup' }
        }
        if (state.pending?.phase === 'scheduled') {
          if (this.usable(state.pending.ref, true)) {
            const attemptId = randomUUID()
            state.pending = { ...state.pending, phase: 'started', attemptId }
            this.persist(state)
            return this.selection(state.pending.ref, 'pending', attemptId)
          }
          this.event('startup_failed', state.pending.ref)
          this.event('rollback', state.pending.ref)
          state.pending = undefined
          const selection = this.recoverActive(state)
          this.persist(state)
          return { ...selection, rolledBack: true, rollbackReason: 'verification-failed' }
        }
        if (state.pending?.phase === 'staged' && !this.usable(state.pending.ref, true)) {
          this.event('update_rejected', state.pending.ref, 'POLICY_REJECTED')
          state.pending = undefined
        }
        const selection = this.recoverActive(state)
        this.persist(state)
        return selection
      })
    } catch {
      // Unreadable state or failed durability is never permission to execute OTA.
      return this.selection(undefined, 'embedded')
    }
  }

  resolveBootBundle(): LocalBootSelection { return this.beginBoot() }

  confirmStartup(attemptId: string, loadedBundlePath?: string): void {
    this.transaction(() => {
      const state = this.state()
      if (state.pending?.phase !== 'started' || state.pending.attemptId !== attemptId) {
        throw new Error('No matching boot attempt')
      }
      const ref = state.pending.ref
      this.verifyReference(ref, false)
      if (!this.validFiles(ref)) reject('ARTIFACT_HASH_MISMATCH', 'Candidate is no longer verified')
      if (loadedBundlePath !== undefined && loadedBundlePath !== this.bundle(ref).bundlePath) {
        throw new Error('Confirmed bundle path does not match the boot attempt')
      }
      state.previous = this.usable(state.active) ? state.active : this.usable(state.previous) ? state.previous : undefined
      state.active = ref
      state.pending = undefined
      this.persist(state)
      this.event('startup_confirmed', ref)
    })
  }

  markReady(attemptId: string, loadedBundlePath?: string): void { this.confirmStartup(attemptId, loadedBundlePath) }

  rollbackToPrevious(reason: RollbackReason, attemptId?: string): LocalBootSelection {
    try {
      return this.transaction(() => {
        const state = this.state()
        if (attemptId !== undefined && (state.pending?.phase !== 'started' || state.pending.attemptId !== attemptId)) {
          throw new Error('No matching boot attempt')
        }
        if (state.pending?.phase === 'started' && reason !== 'manual' && attemptId === undefined) {
          throw new Error('Failure rollback requires the current attempt ID')
        }
        const failed = state.pending?.ref ?? state.active
        if (failed) {
          if (reason !== 'manual') this.event('startup_failed', failed)
          this.event('rollback', failed)
        }
        if (!state.pending) {
          state.active = state.previous
          state.previous = undefined
        }
        state.pending = undefined
        const selection = this.recoverActive(state)
        this.persist(state)
        return { ...selection, rolledBack: true, rollbackReason: reason }
      })
    } catch (error) {
      // A stale attempt must not be reported as a successful rollback.
      throw error
    }
  }
}
