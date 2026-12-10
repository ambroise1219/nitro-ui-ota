import { describe, expect, test } from 'bun:test'
import {
  activateOnNextLaunch,
  createBootState,
  markReady,
  resolveBootBundle,
  rollbackToPrevious,
  stageRelease,
} from '../src'
import type { BootBundle, StagedRelease } from '../src'

const runtimeFingerprint = `sha256:${'1'.repeat(64)}`

function embeddedBundle(): BootBundle & { source: 'embedded' } {
  return {
    releaseId: 'embedded',
    bundlePath: '/app/main.hbc',
    runtimeFingerprint,
    sha256: `sha256:${'2'.repeat(64)}`,
    size: 128,
    source: 'embedded',
  }
}

function release(releaseId: string): StagedRelease {
  return {
    releaseId,
    bundlePath: `/ota/${releaseId}.hbc`,
    runtimeFingerprint,
    sha256: `sha256:${'3'.repeat(64)}`,
    size: 256,
    source: 'ota',
  }
}

describe('safe boot lifecycle', () => {
  test('boots the embedded bundle when no OTA release is active', () => {
    const state = createBootState(runtimeFingerprint, embeddedBundle())
    const result = resolveBootBundle(state)

    expect(result.selection.source).toBe('embedded')
    expect(result.selection.bundle.releaseId).toBe('embedded')
    expect(result.state).toEqual(state)
  })

  test('stages, activates on next launch, then marks a healthy release ready', () => {
    const initial = createBootState(runtimeFingerprint, embeddedBundle())
    const staged = stageRelease(initial, release('release-1'))
    const scheduled = activateOnNextLaunch(staged, 'release-1')
    const boot = resolveBootBundle(scheduled)
    const ready = markReady(boot.state, 'release-1')

    expect(boot.selection.source).toBe('pending')
    expect(boot.selection.bundle.releaseId).toBe('release-1')
    expect(boot.state.pending?.phase).toBe('started')
    expect(ready.active?.releaseId).toBe('release-1')
    expect(ready.previous?.releaseId).toBe('embedded')
    expect(ready.pending).toBeUndefined()
  })

  test('returns to the last known-good bundle after an unconfirmed startup', () => {
    const initial = createBootState(runtimeFingerprint, embeddedBundle())
    const scheduled = activateOnNextLaunch(stageRelease(initial, release('release-crash')), 'release-crash')
    const firstStart = resolveBootBundle(scheduled)
    const nextStart = resolveBootBundle(firstStart.state)

    expect(firstStart.selection.bundle.releaseId).toBe('release-crash')
    expect(nextStart.selection.bundle.releaseId).toBe('embedded')
    expect(nextStart.selection.rolledBack).toBe(true)
    expect(nextStart.selection.rollbackReason).toBe('unconfirmed-startup')
    expect(nextStart.state.pending).toBeUndefined()
  })

  test('manual rollback after a successful update selects the previous release', () => {
    const initial = createBootState(runtimeFingerprint, embeddedBundle())
    const scheduled = activateOnNextLaunch(stageRelease(initial, release('release-1')), 'release-1')
    const ready = markReady(resolveBootBundle(scheduled).state, 'release-1')
    const rollback = rollbackToPrevious(ready, 'manual')

    expect(rollback.selection.bundle.releaseId).toBe('embedded')
    expect(rollback.selection.rollbackReason).toBe('manual')
    expect(rollback.state.active).toBeUndefined()
  })

  test('manual rollback restores the previous OTA release after a second update', () => {
    const initial = createBootState(runtimeFingerprint, embeddedBundle())
    const firstScheduled = activateOnNextLaunch(stageRelease(initial, release('release-1')), 'release-1')
    const firstReady = markReady(resolveBootBundle(firstScheduled).state, 'release-1')
    const secondScheduled = activateOnNextLaunch(stageRelease(firstReady, release('release-2')), 'release-2')
    const secondReady = markReady(resolveBootBundle(secondScheduled).state, 'release-2')
    const rollback = rollbackToPrevious(secondReady, 'manual')

    expect(rollback.selection.bundle.releaseId).toBe('release-1')
    expect(rollback.selection.source).toBe('previous')
    expect(rollback.state.active?.releaseId).toBe('release-1')
  })

  test('snapshots and freezes embedded and staged release objects', () => {
    const original = embeddedBundle()
    const initial = createBootState(runtimeFingerprint, original)
    original.bundlePath = '/unexpected'
    const candidate = release('release-1')
    const originalPath = candidate.bundlePath
    const staged = stageRelease(initial, candidate)
    candidate.bundlePath = '../../unverified.hbc'
    candidate.sha256 = 'sha256:' + '9'.repeat(64)
    expect(initial.embedded.bundlePath).toBe('/app/main.hbc')
    expect(staged.pending?.bundle.bundlePath).toBe(originalPath)
    expect(staged.pending?.bundle.sha256).toBe('sha256:' + '3'.repeat(64))
    expect(Object.isFrozen(staged)).toBe(true)
    expect(Object.isFrozen(staged.pending)).toBe(true)
    expect(Object.isFrozen(staged.pending?.bundle)).toBe(true)
  })

  test('a failed pending candidate retains the current known-good release and its history', () => {
    let state = createBootState(runtimeFingerprint, embeddedBundle())
    for (const id of ['release-1', 'release-2']) {
      state = markReady(resolveBootBundle(activateOnNextLaunch(stageRelease(state, release(id)), id)).state, id)
    }
    const pending = activateOnNextLaunch(stageRelease(state, release('release-3')), 'release-3')
    const result = rollbackToPrevious(resolveBootBundle(pending).state, 'native-load-failed')
    expect(result.selection.bundle.releaseId).toBe('release-2')
    expect(result.selection.source).toBe('active')
    expect(result.state.previous?.releaseId).toBe('release-1')
    expect(result.state.pending).toBeUndefined()
  })

  test('rejects releases built for another native runtime', () => {
    const initial = createBootState(runtimeFingerprint, embeddedBundle())
    expect(() => stageRelease(initial, {
      ...release('wrong-runtime'),
      runtimeFingerprint: `sha256:${'9'.repeat(64)}`,
    })).toThrow('does not match the installed native runtime')
  })
})
