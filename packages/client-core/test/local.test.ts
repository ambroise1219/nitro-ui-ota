import { afterEach, describe, expect, test } from 'bun:test'
import { generateKeyPairSync, createHash } from 'node:crypto'
import { chmodSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { spawnSync } from 'node:child_process'
import { signPayload } from '@ota/security'
import type { Artifact, DeploymentEnvelope, ReleaseManifest, UpdateCheckResponse } from '@ota/protocol'
import { LocalOtaClient, type LocalOtaClientOptions, type LocalRuntimeIdentity } from '../src/local'

const identity: LocalRuntimeIdentity = {
  applicationPublicId: 'app_pub_abcdefghijklmnop', platform: 'ios',
  environment: 'staging', channel: 'default', runtimeFingerprint: 'sha256:' + '1'.repeat(64),
  frameworkId: 'sha256:' + '2'.repeat(64), bundleFormat: 'hermes-hbc-v1',
  installationId: 'installation-test-001',
}
const clock = new Date('2026-01-01T12:00:00Z')
const keys = generateKeyPairSync('ed25519')
const publicPem = keys.publicKey.export({ type: 'spki', format: 'pem' }).toString()
const dirs: string[] = []
const clients: LocalOtaClient[] = []

function digest(bytes: Uint8Array) { return createHash('sha256').update(bytes).digest('hex') }
function artifact(bytes: Uint8Array, kind: Artifact['kind']): Artifact {
  const sha256 = digest(bytes)
  return { kind, artifactId: 'sha256:' + sha256, sha256, size: bytes.length,
    contentType: 'application/octet-stream', path: 'sha256/' + sha256.slice(0, 2) + '/' + sha256 }
}
type Update = Extract<UpdateCheckResponse, { status: 'update' }>
function update(sequence: number, name = 'release_' + sequence, bytes = Buffer.from('bundle-' + name)): { response: Update; bytes: Map<string, Buffer> } {
  const asset = Buffer.from('asset-' + name)
  const artifacts = [artifact(bytes, 'bundle'), artifact(asset, 'asset')]
  const release: ReleaseManifest = {
    schemaVersion: 1, releaseId: 'rel_' + name, application: { publicId: identity.applicationPublicId, platform: identity.platform },
    runtime: { fingerprint: identity.runtimeFingerprint, frameworkId: identity.frameworkId, bundleFormat: identity.bundleFormat },
    artifacts, createdAt: '2026-01-01T11:00:00Z', source: { commit: 'commit', buildId: 'build' }, keyId: 'test-key',
  }
  const deployment: DeploymentEnvelope = {
    schemaVersion: 1, deploymentId: 'dep_deploy_' + sequence, applicationPublicId: identity.applicationPublicId,
    platform: identity.platform, environment: identity.environment, channel: identity.channel, sequence,
    releaseId: release.releaseId, runtimeFingerprint: identity.runtimeFingerprint,
    rollout: { id: 'rollout_rollout1', percentage: 100, paused: false },
    policy: { distributionProfile: 'internal', changeClass: 'bug-fix' },
    issuedAt: '2026-01-01T11:00:00Z', expiresAt: '2026-01-01T13:00:00Z', keyId: 'test-key',
  }
  return {
    response: {
      status: 'update', release: { ...release, signature: signPayload(release, release.keyId, keys.privateKey) },
      deployment: { ...deployment, signature: signPayload(deployment, deployment.keyId, keys.privateKey) },
      artifacts: artifacts.map(a => ({ artifactId: a.artifactId, url: 'https://example.test/' + a.sha256, expiresAt: '2026-01-01T12:10:00Z' })),
    },
    bytes: new Map([[artifacts[0]!.artifactId, bytes], [artifacts[1]!.artifactId, asset]]),
  }
}
function resignDeployment(response: Update, changes: Partial<DeploymentEnvelope>): Update {
  const { signature: _, ...payload } = response.deployment
  const deployment = { ...payload, ...changes }
  return { ...response, deployment: { ...deployment, signature: signPayload(deployment, deployment.keyId, keys.privateKey) } }
}
function makeDirectory() {
  const directory = mkdtempSync(join(tmpdir(), 'ota-local-client-'))
  dirs.push(directory)
  return directory
}
function options(directory: string, bytes = new Map<string, Buffer>()): LocalOtaClientOptions {
  return {
    directory, identity, publicKeys: new Map([['test-key', publicPem]]),
    embedded: { source: 'embedded', releaseId: 'embedded', bundlePath: join(directory, 'embedded.hbc'),
      runtimeFingerprint: identity.runtimeFingerprint, sha256: 'sha256:' + '3'.repeat(64), size: 1 },
    now: () => clock,
    download: async (url) => {
      const body = bytes.get(url.artifactId)
      if (!body) throw new Error('unexpected download')
      return body
    },
  }
}
function open(opts: LocalOtaClientOptions) {
  const client = LocalOtaClient.open(opts)
  clients.push(client)
  return client
}
function close(client: LocalOtaClient) {
  client.close()
  clients.splice(clients.indexOf(client), 1)
}
async function stage(client: LocalOtaClient, response: Update) {
  const staged = await client.verifyAndStageRelease(response)
  expect(staged?.releaseId).toBe(response.release.releaseId)
  client.activateOnNextLaunch(response.release.releaseId)
}
async function activate(client: LocalOtaClient, response: Update) {
  await stage(client, response)
  const selection = client.beginBoot()
  expect(selection.source).toBe('pending')
  client.confirmStartup(selection.attemptId!)
}
function crashChild(opts: LocalOtaClientOptions, mode: 'boot' | 'download', response?: Update) {
  const data = JSON.stringify({ directory: opts.directory, identity: opts.identity, embedded: opts.embedded, publicPem, now: clock.toISOString(), mode, response })
  const result = spawnSync(process.execPath, [join(import.meta.dir, 'fixtures', 'local-crash-worker.ts')], {
    env: { ...process.env, OTA_TEST_INPUT: data }, encoding: 'utf8', timeout: 20000,
  })
  expect(result.error).toBeUndefined()
  expect(result.signal).toBe('SIGKILL')
}

afterEach(() => {
  for (const client of clients.splice(0)) client.close()
  for (const directory of dirs.splice(0)) rmSync(directory, { recursive: true, force: true })
})

describe('transactional local OTA client', () => {
  test('verifies both signatures and all artifacts; stages, activates, confirms and persists events', async () => {
    const { response, bytes } = update(1)
    const opts = options(makeDirectory(), bytes)
    let client = open(opts)
    expect(client.beginBoot().source).toBe('embedded')
    expect(await client.verifyAndStageRelease({ status: 'no-update' })).toBeNull()
    const staged = await client.verifyAndStageRelease(response)
    expect(staged).not.toBeNull()
    expect(readFileSync(staged!.bundlePath)).toEqual(bytes.get(response.release.artifacts[0]!.artifactId)!)
    expect(client.highestAcceptedSequence).toBe(1)
    expect(client.beginBoot().source).toBe('embedded')
    client.activateOnNextLaunch(response.release.releaseId)
    close(client)
    client = open(opts)
    const boot = client.beginBoot()
    expect(boot.source).toBe('pending')
    expect(boot.artifacts?.length).toBe(2)
    expect(() => client.confirmStartup('wrong-attempt')).toThrow()
    expect(() => client.confirmStartup(boot.attemptId!, opts.embedded.bundlePath)).toThrow()
    client.confirmStartup(boot.attemptId!, boot.bundle.bundlePath)
    expect(() => client.confirmStartup(boot.attemptId!)).toThrow()
    close(client)
    client = open(opts)
    expect(client.beginBoot().bundle.releaseId).toBe(response.release.releaseId)
    const events = client.readEvents()
    expect(events.map(e => e.type)).toContain('startup_confirmed')
    expect(events.map(e => e.type)).toContain('download_completed')
    expect(events.map(e => e.type)).toContain('activation_pending')
    client.acknowledgeEvents(events.map(e => e.eventId))
    expect(client.readEvents()).toEqual([])
    await expect(client.verifyAndStageRelease(response)).rejects.toMatchObject({ code: 'DEPLOYMENT_REPLAY' })
  })

  test('rejects signatures, runtime/channel, expired deployments, unsafe URLs and unsigned mutations before download', async () => {
    const { response } = update(1)
    let downloads = 0
    const client = open({ ...options(makeDirectory()), download: async () => { downloads++; return Buffer.from('wrong') } })
    const badRelease = { ...response, release: { ...response.release, source: { ...response.release.source, commit: 'tampered' } } }
    await expect(client.verifyAndStageRelease(badRelease)).rejects.toMatchObject({ code: 'SIGNATURE_INVALID' })
    const badDeployment = { ...response, deployment: { ...response.deployment, sequence: 99 } }
    await expect(client.verifyAndStageRelease(badDeployment)).rejects.toMatchObject({ code: 'SIGNATURE_INVALID' })
    await expect(client.verifyAndStageRelease(resignDeployment(response, { channel: 'other' }))).rejects.toMatchObject({ code: 'RUNTIME_MISMATCH' })
    const expired = resignDeployment(response, { expiresAt: '2026-01-01T11:59:00Z' })
    expired.artifacts = expired.artifacts.map(a => ({ ...a, expiresAt: '2026-01-01T11:58:00Z' }))
    await expect(client.verifyAndStageRelease(expired)).rejects.toMatchObject({ code: 'POLICY_REJECTED' })
    await expect(client.verifyAndStageRelease({ ...response, artifacts: response.artifacts.map(a => ({ ...a, url: 'file:///tmp/test' })) })).rejects.toMatchObject({ code: 'POLICY_REJECTED' })
    await expect(client.verifyAndStageRelease({ ...response, surprise: true })).rejects.toThrow()
    expect(downloads).toBe(0)
    expect(client.highestAcceptedSequence).toBe(0)
    expect(client.beginBoot().source).toBe('embedded')
  })

  test('a bad or interrupted artifact never becomes active; valid retry can use same sequence', async () => {
    const { response, bytes } = update(1)
    const opts = options(makeDirectory(), bytes)
    let client = open({ ...opts, download: async () => Buffer.from('wrong') })
    await expect(client.verifyAndStageRelease(response)).rejects.toMatchObject({ code: 'ARTIFACT_HASH_MISMATCH' })
    expect(client.highestAcceptedSequence).toBe(0)
    expect(client.beginBoot().source).toBe('embedded')
    close(client)
    client = open(opts)
    await activate(client, response)
    expect(client.beginBoot().bundle.releaseId).toBe(response.release.releaseId)
  })

  test('real killed process during download leaves no staged pointer or replay watermark', async () => {
    const { response, bytes } = update(1)
    const opts = options(makeDirectory(), bytes)
    let client = open(opts)
    close(client)
    crashChild(opts, 'download', response)
    expect(readdirSync(join(opts.directory, 'artifacts')).some(name => name.startsWith('.download-'))).toBe(true)
    client = open(opts)
    expect(client.highestAcceptedSequence).toBe(0)
    expect(client.beginBoot().source).toBe('embedded')
    expect(readdirSync(join(opts.directory, 'artifacts')).some(name => name.startsWith('.download-'))).toBe(false)
    await activate(client, response)
    expect(client.beginBoot().bundle.releaseId).toBe(response.release.releaseId)
  })

  test('real killed process after durable beginBoot rolls back to last healthy active release without replay', async () => {
    const first = update(1)
    const second = update(2)
    const opts = options(makeDirectory(), new Map([...first.bytes, ...second.bytes]))
    let client = open(opts)
    await activate(client, first.response)
    await stage(client, second.response)
    close(client)
    crashChild(opts, 'boot')
    client = open(opts)
    const boot = client.beginBoot()
    expect(boot.bundle.releaseId).toBe(first.response.release.releaseId)
    expect(boot.rollbackReason).toBe('unconfirmed-startup')
    expect(client.highestAcceptedSequence).toBe(2)
    await expect(client.verifyAndStageRelease(second.response)).rejects.toMatchObject({ code: 'DEPLOYMENT_REPLAY' })
    expect(client.readEvents().map(e => e.type)).toContain('rollback')
  })

  test('checks all stored bytes again before boot and falls back from corrupt active or pending files', async () => {
    const first = update(1)
    const second = update(2)
    const opts = options(makeDirectory(), new Map([...first.bytes, ...second.bytes]))
    const client = open(opts)
    await activate(client, first.response)
    await stage(client, second.response)
    const asset = second.response.release.artifacts[1]!
    const path = join(opts.directory, 'artifacts', asset.sha256)
    chmodSync(path, 0o600)
    writeFileSync(path, Buffer.alloc(asset.size))
    chmodSync(path, 0o400)
    expect(client.beginBoot().bundle.releaseId).toBe(first.response.release.releaseId)
    const firstBundle = join(opts.directory, 'artifacts', first.response.release.artifacts[0]!.sha256)
    rmSync(firstBundle)
    symlinkSync(path, firstBundle)
    expect(client.beginBoot().source).toBe('embedded')
    expect(client.highestAcceptedSequence).toBe(2)
  })

  test('manual rollback and newer signed rollback never lower the sequence', async () => {
    const first = update(1)
    const second = update(2)
    const opts = options(makeDirectory(), new Map([...first.bytes, ...second.bytes]))
    const client = open(opts)
    await activate(client, first.response)
    await activate(client, second.response)
    expect(client.rollbackToPrevious('manual').bundle.releaseId).toBe(first.response.release.releaseId)
    expect(client.highestAcceptedSequence).toBe(2)
    const newer = resignDeployment(first.response, { sequence: 3, deploymentId: 'dep_rollback_3' })
    await activate(client, newer)
    expect(client.highestAcceptedSequence).toBe(3)
  })

  test('native runtime change clears incompatible bundles without resetting replay protection', async () => {
    const first = update(1)
    const opts = options(makeDirectory(), first.bytes)
    const oldClient = open(opts)
    await activate(oldClient, first.response)
    const runtimeFingerprint = 'sha256:' + '4'.repeat(64)
    const upgraded = open({
      ...opts,
      identity: { ...opts.identity, runtimeFingerprint },
      embedded: { ...opts.embedded, runtimeFingerprint },
    })
    expect(upgraded.beginBoot().source).toBe('embedded')
    expect(upgraded.highestAcceptedSequence).toBe(1)
    expect(oldClient.beginBoot().source).toBe('embedded')
    expect(() => oldClient.highestAcceptedSequence).toThrow('runtime changed')
    await expect(upgraded.verifyAndStageRelease(first.response)).rejects.toMatchObject({ code: 'RUNTIME_MISMATCH' })
  })

  test('missing initialized database fails closed instead of resetting replay protection', async () => {
    const first = update(1)
    const opts = options(makeDirectory(), first.bytes)
    const client = open(opts)
    await activate(client, first.response)
    close(client)
    rmSync(join(opts.directory, 'client.sqlite'))
    expect(() => LocalOtaClient.open(opts)).toThrow('refusing to reset replay protection')
  })

  test('expired staged release is discarded without lowering the accepted sequence', async () => {
    const first = update(1)
    const second = update(2)
    const opts = options(makeDirectory(), new Map([...first.bytes, ...second.bytes]))
    let now = clock
    const client = open({ ...opts, now: () => now })
    await client.verifyAndStageRelease(first.response)
    now = new Date('2026-01-01T13:00:01Z')
    expect(() => client.activateOnNextLaunch(first.response.release.releaseId)).toThrow()
    expect(client.beginBoot().source).toBe('embedded')
    expect(client.highestAcceptedSequence).toBe(1)
    now = clock
    await activate(client, second.response)
    expect(client.highestAcceptedSequence).toBe(2)
  })

  test('concurrent clients cannot commit the same sequence or overwrite pending state', async () => {
    const first = update(1)
    const second = update(2)
    const opts = options(makeDirectory(), new Map([...first.bytes, ...second.bytes]))
    const a = open(opts)
    const b = open(opts)
    const results = await Promise.allSettled([a.verifyAndStageRelease(first.response), b.verifyAndStageRelease(second.response)])
    expect(results.filter(r => r.status === 'fulfilled')).toHaveLength(1)
    expect(results.filter(r => r.status === 'rejected')).toHaveLength(1)
    expect([1, 2]).toContain(a.highestAcceptedSequence)
    expect(a.highestAcceptedSequence).toBe(b.highestAcceptedSequence)
  })

  test('binds directory to installation/runtime and rejects a different release manifest for an existing ID', async () => {
    const first = update(1)
    const changed = update(2, 'release_1', Buffer.from('different bundle'))
    const opts = options(makeDirectory(), new Map([...first.bytes, ...changed.bytes]))
    const client = open(opts)
    await activate(client, first.response)
    await expect(client.verifyAndStageRelease(changed.response)).rejects.toMatchObject({ code: 'POLICY_REJECTED' })
    expect(() => LocalOtaClient.open({ ...opts, identity: { ...identity, installationId: 'installation-test-002' } })).toThrow('another installation')
  })
})
