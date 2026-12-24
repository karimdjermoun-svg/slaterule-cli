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
export function formatTickets(
  report: Record<string, unknown>,
  tickets: Array<Record<string, unknown>>,
  format?: "markdown" | "github" | "linear" | "jira" | "csv"
): string;
export function buildWebhookPayload(
  report: Record<string, unknown>,
  target?: "slack" | "discord" | "teams"
): Record<string, unknown>;
export function sendWebhook(
  webhookUrl: string,
  payload: Record<string, unknown>,
  options?: { timeoutMs?: number }
): Promise<{ ok: true; status: number }>;
export function buildBookmarkletSnippets(): {
  openBookmarklet: string;
  devtoolsOneLiner: string;
};
export type FixPromptAgent = "cursor" | "claude" | "lovable" | "bolt" | "windsurf" | "generic";
export function generateFixPrompt(
  report: Record<string, unknown>,
  options?: { agent?: FixPromptAgent; minScore?: number; includeBadge?: boolean }
): string;
export function generateExecutiveBrief(
  report: Record<string, unknown>,
  options?: { client?: string; preparedBy?: string }
): string;
