export const INSTRUMENT_META: Record<
  string,
  { name: string; category: string; url: string; remediation: string[] }
>;
export function normalizeDomain(raw: string): string;
export function runSuiteCheck(
  rawDomain: string,
  options?: { timeoutMs?: number }
): Promise<Record<string, unknown>>;
export function buildBadgeSnippets(domain: string): {
  badgeUrl: string;
  reportUrl: string;
  markdown: string;
  html: string;
  rst: string;
  asciidoc: string;
};
export function extractTickets(
  report: Record<string, unknown>,
  options?: { includeVerified?: boolean }
): Array<Record<string, unknown>>;
