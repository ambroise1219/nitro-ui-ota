import type { ChangeClass, DistributionProfile, Platform } from "@ota/protocol";

export interface DistributionPolicyInput {
  applicationPublicId: string;
  applicationIdentifier: string;
  platform: Platform;
  environment: string;
  distributionProfile: DistributionProfile;
  changeClass: ChangeClass;
  runtimeFingerprint: string;
  bundleFormat: string;
  artifacts: Array<{ artifactId: string; sha256: string; kind: string; size: number }>;
}

export interface DistributionPolicyDecision {
  approved: boolean;
  approvalId?: string;
  policyVersion?: string;
}

export interface DistributionPolicyEvaluator {
  /** Validates store-specific rules and returns a durable, versioned approval for public profiles. */
  evaluate(input: DistributionPolicyInput): Promise<DistributionPolicyDecision>;
}
