import type {
  BootBundle,
  BootBundleBase,
  BootSelection,
  BootState,
  BootTransition,
  RollbackReason,
  StagedRelease,
} from './types'

function validateBundle(bundle: BootBundle): void {
  if (bundle.source !== 'embedded' && bundle.source !== 'ota') throw new Error('A boot bundle has an unsupported source.')
  if (!bundle.releaseId.trim()) throw new Error('A boot bundle must have a release ID.')
  if (!bundle.bundlePath.trim()) throw new Error('A boot bundle must have a local path.')
  if (!/^sha256:[0-9a-f]{64}$/.test(bundle.runtimeFingerprint)) {
    throw new Error('A boot bundle must carry a valid runtime fingerprint.')
  }
  if (!/^sha256:[0-9a-f]{64}$/.test(bundle.sha256)) throw new Error('A boot bundle must carry a valid SHA-256 digest.')
  if (!Number.isSafeInteger(bundle.size) || bundle.size <= 0) throw new Error('A boot bundle must have a positive byte size.')
}

function selectionFor(bundle: BootBundle, source: BootSelection['source']): BootSelection {
  return { bundle, source }
}

export function createBootState(runtimeFingerprint: string, embedded: BootBundleBase & { source: 'embedded' }): BootState {
  validateBundle(embedded)
  if (embedded.source !== 'embedded') throw new Error('The initial bundle must be embedded in the native application.')
  if (embedded.runtimeFingerprint !== runtimeFingerprint) {
    throw new Error('Embedded bundle fingerprint does not match the native runtime fingerprint.')
  }
  return { runtimeFingerprint, embedded }
}

export function stageRelease(state: BootState, release: StagedRelease): BootState {
  validateBundle(release)
  if (release.source !== 'ota') throw new Error('Only verified OTA releases can be staged.')
  if (release.runtimeFingerprint !== state.runtimeFingerprint) {
    throw new Error('Release runtime fingerprint does not match the installed native runtime.')
  }
  if (state.pending) throw new Error('A release is already pending activation.')
  if (state.active?.releaseId === release.releaseId) throw new Error('Release is already active.')
  return { ...state, pending: { bundle: release, phase: 'staged' } }
}

export function activateOnNextLaunch(state: BootState, releaseId: string): BootState {
  if (!state.pending || state.pending.bundle.releaseId !== releaseId) {
    throw new Error(`Release ${releaseId} is not staged for activation.`)
  }
  if (state.pending.phase !== 'staged') throw new Error(`Release ${releaseId} is already ${state.pending.phase}.`)
  return { ...state, pending: { ...state.pending, phase: 'scheduled' } }
}

/**
 * Select the bundle for this process start. A scheduled candidate is attempted
 * once; if the previous process died before markReady, the next start returns
 * to the last known-good release (or the embedded bundle).
 */
export function resolveBootBundle(state: BootState): BootTransition {
  if (state.pending?.phase === 'started') {
    const fallback = state.active ?? state.embedded
    const source = state.active ? 'active' : 'embedded'
    return {
      state: { ...state, pending: undefined },
      selection: {
        bundle: fallback,
        source,
        rolledBack: true,
        rollbackReason: 'unconfirmed-startup',
      },
    }
  }

  if (state.pending?.phase === 'scheduled') {
    return {
      state: { ...state, pending: { ...state.pending, phase: 'started' } },
      selection: selectionFor(state.pending.bundle, 'pending'),
    }
  }

  if (state.active) return { state, selection: selectionFor(state.active, 'active') }
  return { state, selection: selectionFor(state.embedded, 'embedded') }
}

/** Mark the candidate healthy after the native host confirms startup. */
export function markReady(state: BootState, releaseId: string): BootState {
  if (!state.pending || state.pending.bundle.releaseId !== releaseId || state.pending.phase !== 'started') {
    throw new Error(`Release ${releaseId} is not the bundle currently being tested.`)
  }
  return {
    ...state,
    active: state.pending.bundle,
    previous: state.active ?? state.embedded,
    pending: undefined,
  }
}

export function rollbackToPrevious(state: BootState, reason: RollbackReason): BootTransition {
  const fallback = state.previous ?? state.active ?? state.embedded
  const active = fallback.source === 'ota' ? fallback : undefined
  const source = fallback.source === 'embedded'
    ? 'embedded'
    : fallback === state.active ? 'active' : 'previous'
  return {
    state: {
      ...state,
      active,
      previous: undefined,
      pending: undefined,
    },
    selection: {
      bundle: fallback,
      source,
      rolledBack: true,
      rollbackReason: reason,
    },
  }
}
