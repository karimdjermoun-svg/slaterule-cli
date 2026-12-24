export type InstrumentKey =
  | "dmarcpulse"
  | "eaapulse"
  | "scriptvouch"
  | "verisbom"
  | "signetroom"
  | "breachrate";

export interface ComplianceCheckOptions {
  /** Minimum composite SlateRule score (0-950). Defaults to 700. */
  minScore?: number;
  /** Instruments that must match one of allowedStatuses. */
  requiredInstruments?: InstrumentKey[];
  /** Passing instrument statuses (case-insensitive). Defaults to ["verified", "enforced"]. */
  allowedStatuses?: string[];
  /** HTTP timeout in milliseconds. Defaults to 15000. */
  timeoutMs?: number;
  /** Optional referral tag for remediation links. */
  ref?: string;
}

export interface ComplianceFailure {
  type: "score" | "instrument";
  instrument: string;
  name?: string;
  category?: string;
  expected: string;
  actual: string | number;
  value?: string;
  remediation?: string;
  message: string;
  toolUrl: string;
}

export interface ComplianceCheckResult {
  pass: boolean;
  domain: string;
  score: number;
  maxScore: number;
  grade: string;
  certId: string;
  failures: ComplianceFailure[];
  report: Record<string, unknown>;
  reportUrl: string;
  badgeUrl: string;
  badgeMarkdown: string;
  message: string;
}

export class ComplianceAssertionError extends Error {
  domain: string;
  score: number;
  maxScore: number;
  grade: string;
  certId: string;
  failures: ComplianceFailure[];
  report: Record<string, unknown>;
  reportUrl: string;
}

export function checkCompliance(
  domain: string,
  options?: ComplianceCheckOptions
): Promise<ComplianceCheckResult>;

export function assertCompliance(
  domain: string,
  options?: ComplianceCheckOptions
): Promise<ComplianceCheckResult>;

export const slateruleMatchers: {
  toPassSlateRule(
    receivedDomain: string,
    options?: ComplianceCheckOptions
  ): Promise<{ pass: boolean; message: () => string }>;
};
