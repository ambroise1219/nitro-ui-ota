export type RuntimePlatform = 'ios' | 'android'

export type BootBundleSource = 'embedded' | 'ota'

export interface RuntimeIdentity {
  applicationId: string
  bundleIdentifier: string
  platform: RuntimePlatform
  runtimeFingerprint: string
  bundleFormat: string
}

export interface RuntimeCapabilities {
  bundleFormats: string[]
  descriptorSchemaVersions: number[]
  supportsStagedActivation: boolean
  supportsRollback: boolean
}

/** Protocol payloads stay owned by the shared protocol package. */
export interface SignedReleaseInput {
  manifest: unknown
  deployment: unknown
  artifact: unknown
}

export interface BootBundleBase {
  releaseId: string
  bundlePath: string
  runtimeFingerprint: string
  sha256: string
  size: number
}

export type BootBundle =
  | (BootBundleBase & { source: 'embedded' })
  | (BootBundleBase & { source: 'ota' })

export type StagedRelease = BootBundleBase & { source: 'ota' }

export type PendingActivationPhase = 'staged' | 'scheduled' | 'started'

export interface PendingActivation {
  bundle: StagedRelease
  phase: PendingActivationPhase
}

export interface BootState {
  runtimeFingerprint: string
  embedded: BootBundleBase & { source: 'embedded' }
  active?: StagedRelease
  previous?: BootBundle
  pending?: PendingActivation
}

export type BootSelectionSource = 'embedded' | 'active' | 'pending' | 'previous'

export interface BootSelection {
  bundle: BootBundle
  source: BootSelectionSource
  rolledBack?: boolean
  rollbackReason?: RollbackReason
}

export interface BootTransition {
  state: BootState
  selection: BootSelection
}

export type RollbackReason =
  | 'unconfirmed-startup'
  | 'verification-failed'
  | 'startup-failed'
  | 'native-load-failed'
  | 'manual'

/**
 * Native implementation boundary. resolveBootBundle must run before Hermes
 * evaluates JavaScript; verification, persistence and file activation belong
 * to the platform host implementation.
 */
export interface RuntimeAdapter {
  describeRuntime(): RuntimeIdentity | Promise<RuntimeIdentity>
  capabilities(): RuntimeCapabilities
  resolveBootBundle(): BootSelection
  verifyAndStageRelease(input: SignedReleaseInput): Promise<StagedRelease>
  activateOnNextLaunch(releaseId: string): Promise<void>
  markReady(releaseId: string): Promise<void>
  rollbackToPrevious(reason: RollbackReason): Promise<void>
}
