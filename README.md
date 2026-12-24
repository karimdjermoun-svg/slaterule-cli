# slaterule

Zero-dependency Node.js CLI & library for running keyless 6-instrument compliance diagnostics, generating live **Badge Studio** embeds, exporting **GitHub Issues / Linear / Jira / CSV** remediation tickets, and posting weekly **Slack / Discord / Microsoft Teams** compliance digests via [SlateRule](https://slaterule.com).

[![SlateRule Compliance](https://slaterule.com/badge/slaterule.com.svg)](https://slaterule.com/?domain=slaterule.com&ref=badge-npm)

## Quick Start

```bash
# Run a live 6-instrument scan
npx slaterule example.com

# Export remediation tickets for GitHub Issues, Linear, Jira, or CSV
npx slaterule example.com --tickets github --out compliance-issues.md
npx slaterule example.com --tickets linear --out linear-import.csv

# Print live Badge Studio embeds (Markdown, HTML, RST, AsciiDoc)
npx slaterule example.com --badge

# Format or post a weekly Slack / Discord / Teams compliance digest
npx slaterule example.com --webhook slack
npx slaterule example.com --webhook discord --webhook-url "$DISCORD_WEBHOOK_URL"
npx slaterule example.com --webhook teams --webhook-url "$TEAMS_WEBHOOK_URL"

# Print 1-click browser bookmarklet + DevTools console.table() audit snippet
npx slaterule --bookmarklet

# Enforce a minimum score gate in CI/CD (exits 1 if below threshold)
npx slaterule example.com --min-score 800
```

## API Collections (OpenAPI 3.1 + Postman)

- `collections/openapi.yaml` — OpenAPI 3.1 spec for SlateRule's keyless suite API & live SVG badge endpoint
- `collections/slaterule.postman_collection.json` — Postman v2.1 collection covering all 7 live keyless endpoints (`slaterule.com`, `getdmarcpulse.com`, `eaapulse.com`, `scriptvouch.com`, `signetroom.com`, `verisbom.com`, `breachrate.com`)
- `.github/workflows/weekly-digest-example.yml` — Copy-paste Monday 09:00 UTC scheduled Slack compliance digest

## Included Instruments

| Instrument | Scope | Live Tool |
|---|---|---|
| **DMARCPulse** | DMARC, SPF (10-lookup check), DKIM, BIMI | [getdmarcpulse.com](https://getdmarcpulse.com) |
| **EAAPulse** | EU Accessibility Act / WCAG 2.2 AA / EN 301 549 | [eaapulse.com](https://eaapulse.com) |
| **ScriptVouch** | PCI DSS 4.0.1 (6.4.3 / 11.6.1) CSP & SRI | [scriptvouch.com](https://scriptvouch.com) |
| **SignetRoom** | TLS, HSTS, DNSSEC, CAA, `security.txt` | [signetroom.com](https://signetroom.com) |
| **VeriSBOM** | EU CRA SBOM (CycloneDX / SPDX) & CISA KEV | [verisbom.com](https://verisbom.com) |
| **BreachRate** | External attack surface & breach-risk score | [breachrate.com](https://breachrate.com) |

## License

MIT

## Post-Deploy Smoke Tests (Playwright / Vitest / Jest / `node:test`)

Install `slaterule` as a dev dependency and assert live DMARC, EAA/WCAG, ScriptVouch PCI/CSP, SBOM, Trust Center, and BreachRate compliance in your E2E or CI test suite:

```bash
npm i -D slaterule
```

### Playwright / `node:test` (`assertCompliance`)

```js
import { test } from "@playwright/test";
import { assertCompliance } from "slaterule/test";

test("production domain passes SlateRule compliance", async () => {
  await assertCompliance("example.com", {
    minScore: 750,
    requiredInstruments: ["dmarcpulse", "scriptvouch"]
  });
});
```

### Vitest / Jest Custom Matcher (`toPassSlateRule`)

```js
import { expect, test } from "vitest";
import { slateruleMatchers } from "slaterule/test";

expect.extend(slateruleMatchers);

test("domain meets compliance threshold", async () => {
  await expect("example.com").toPassSlateRule({ minScore: 750 });
});
```

## AI Coding Agent 1-Click Fix Prompts (Cursor / Claude Code / Lovable / Bolt / Windsurf)

Generate a structured remediation prompt from any live domain scan to paste straight into your AI coding assistant:

```bash
npx slaterule example.com --fix-prompt cursor
npx slaterule example.com --fix-prompt claude --out fix-prompt.md
npx slaterule example.com --fix-prompt lovable
```

Or programmatically:

```js
import { runSuiteCheck, generateFixPrompt } from "slaterule";

const report = await runSuiteCheck("example.com");
const prompt = generateFixPrompt(report, { agent: "cursor", minScore: 800 });
```

## 1-Page Client Executive Compliance Brief (Print-to-PDF HTML)

Generate a self-contained, print-ready 1-page compliance audit for agency proposals, QBRs, or enterprise RFPs:

```bash
npx slaterule example.com --exec-brief --client "Acme Corp" --out acme-audit.html
```

Open `acme-audit.html` in any browser and click **Print -> Save as PDF** (pre-styled with `@media print` A4 layout, live 6-instrument diagnostic cards, priority remediation plan, and a live `<slaterule-badge>` embed).
