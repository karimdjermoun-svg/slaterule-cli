import { runSuiteCheck, normalizeDomain, buildBadgeSnippets, INSTRUMENT_META } from "./index.js";

const DEFAULT_PASS_STATUSES = ["verified", "enforced"];

export class ComplianceAssertionError extends Error {
  constructor(message, details) {
    super(message);
    this.name = "ComplianceAssertionError";
    this.domain = details.domain;
    this.score = details.score;
    this.maxScore = details.maxScore;
    this.grade = details.grade;
    this.certId = details.certId;
    this.failures = details.failures;
    this.report = details.report;
    this.reportUrl = details.reportUrl;
  }
}

/**
 * Evaluate a domain against SlateRule's 6 live compliance instruments without throwing.
 * Works in Playwright, Vitest, Jest, and node:test post-deploy smoke suites.
 */
export async function checkCompliance(rawDomain, options = {}) {
  const {
    minScore = 700,
    requiredInstruments = [],
    allowedStatuses = DEFAULT_PASS_STATUSES,
    timeoutMs = 15000,
    ref = "slaterule-test"
  } = options;

  const domain = normalizeDomain(rawDomain);
  const report = await runSuiteCheck(domain, { timeoutMs });
  const score = Number(report?.composite ?? report?.compositeScore ?? report?.score ?? 0);
  const maxScore = Number(report?.maxScore ?? 950);
  const grade = String(report?.grade ?? "N/A");
  const certId = String(report?.certId ?? "");
  const instruments = report?.instruments || {};
  const allowedSet = new Set(allowedStatuses.map((s) => String(s).toLowerCase()));
  const badge = buildBadgeSnippets(domain);
  const reportUrl = `https://slaterule.com/?domain=${encodeURIComponent(domain)}&ref=${encodeURIComponent(ref)}`;

  const failures = [];

  if (score < minScore) {
    failures.push({
      type: "score",
      instrument: "composite",
      expected: `>= ${minScore}`,
      actual: score,
      message: `Composite score ${score}/${maxScore} (Grade ${grade}) is below required minimum ${minScore}`,
      toolUrl: reportUrl
    });
  }

  for (const rawKey of requiredInstruments) {
    const key = String(rawKey).toLowerCase();
    const entry = instruments[key];
    const status = String(entry?.status ?? "Missing");
    if (!allowedSet.has(status.toLowerCase())) {
      const meta = INSTRUMENT_META[key] || {
        name: key,
        category: key,
        url: "https://slaterule.com",
        remediation: ["Review this instrument on SlateRule."]
      };
      const toolUrl = `${meta.url}/?domain=${encodeURIComponent(domain)}&ref=${encodeURIComponent(ref)}`;
      failures.push({
        type: "instrument",
        instrument: key,
        name: meta.name,
        category: meta.category,
        expected: allowedStatuses.join(" | "),
        actual: status,
        value: entry?.value || "",
        remediation: meta.remediation[0] || "",
        message: `${meta.name} (${meta.category}) status is "${status}" (expected ${allowedStatuses.join(" or ")})`,
        toolUrl
      });
    }
  }

  const pass = failures.length === 0;
  const lines = pass
    ? [`SlateRule PASS for ${domain}: ${score}/${maxScore} (Grade ${grade})`, `Badge: ${badge.markdown}`]
    : [
        `SlateRule compliance check FAILED for ${domain} (Score: ${score}/${maxScore}, Grade: ${grade}):`,
        ...failures.map((f, idx) => `  ${idx + 1}. ${f.message}${f.remediation ? ` -> Fix: ${f.remediation}` : ""} (${f.toolUrl})`),
        `Full 6-instrument audit & live Badge Studio: ${reportUrl}`
      ];

  return {
    pass,
    domain,
    score,
    maxScore,
    grade,
    certId,
    failures,
    report,
    reportUrl,
    badgeUrl: badge.badgeUrl,
    badgeMarkdown: badge.markdown,
    message: lines.join("\n")
  };
}

/**
 * Assert that a domain meets your SlateRule compliance threshold.
 * Throws ComplianceAssertionError with actionable instrument links on failure.
 */
export async function assertCompliance(rawDomain, options = {}) {
  const result = await checkCompliance(rawDomain, options);
  if (!result.pass) {
    throw new ComplianceAssertionError(result.message, result);
  }
  return result;
}

/**
 * Custom matcher pack for Vitest, Jest, and Playwright (`expect.extend(slateruleMatchers)`).
 * Usage: `await expect("example.com").toPassSlateRule({ minScore: 750 })`
 */
export const slateruleMatchers = {
  async toPassSlateRule(receivedDomain, options = {}) {
    const result = await checkCompliance(receivedDomain, options);
    return {
      pass: result.pass,
      message: () =>
        result.pass
          ? `Expected ${result.domain} NOT to pass SlateRule compliance, but it scored ${result.score}/${result.maxScore} (Grade ${result.grade}).`
          : result.message
    };
  }
};
