# slaterule

[![SlateRule Compliance](https://slaterule.com/badge/slaterule.com.svg)](https://slaterule.com/?domain=slaterule.com&ref=npm-readme)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Keyless 6-instrument compliance CLI, **Badge Studio** embed generator, and **GitHub Issues / Linear / Jira** remediation ticket exporter powered by [SlateRule](https://slaterule.com).

Zero dependencies. No API key required. Works on Node 18+.

## Quick Start

```bash
npx slaterule example.com
```

### Export Ready-to-Import Remediation Tickets

Turn open compliance advisories directly into team tickets with exact fix checklists and a live verification badge:

```bash
# GitHub Issues Markdown
npx slaterule example.com --tickets github --out compliance-issues.md

# Linear CSV import
npx slaterule example.com --tickets linear --out linear-import.csv

# Jira CSV import
npx slaterule example.com --tickets jira --out jira-import.csv
```

### Generate Live Badge Studio Embeds

```bash
npx slaterule example.com --badge
```

Embeds a live SVG compliance badge (`https://slaterule.com/badge/<domain>.svg`) in Markdown, HTML, reStructuredText, or AsciiDoc.

### Enforce a CI/CD Score Gate

```bash
npx slaterule example.com --min-score 800
```

Exits with code `1` if the composite score falls below `800/950`.

## 6 Live Compliance Instruments

| Instrument | Scope | Live Scanner |
|---|---|---|
| **DMARCPulse** | DMARC / SPF / DKIM email enforcement | [getdmarcpulse.com](https://getdmarcpulse.com) |
| **EAAPulse** | EU Accessibility Act (WCAG 2.2 AA / EN 301 549) | [eaapulse.com](https://eaapulse.com) |
| **ScriptVouch** | Client-side CSP / SRI / PCI DSS 4.0 script guard | [scriptvouch.com](https://scriptvouch.com) |
| **VeriSBOM** | EU CRA CycloneDX / SPDX SBOM readiness | [verisbom.com](https://verisbom.com) |
| **SignetRoom** | Public Trust Center & NDA evidence portal | [signetroom.com](https://signetroom.com) |
| **BreachRate** | External attack surface & breach-risk score | [breachrate.com](https://breachrate.com) |

## Programmatic API

```js
import { runSuiteCheck, extractTickets, formatTickets, buildBadgeSnippets } from "slaterule";

const report = await runSuiteCheck("example.com");
const tickets = extractTickets(report);
console.log(formatTickets(report, tickets, "markdown"));
console.log(buildBadgeSnippets("example.com").markdown);
```

## License

MIT — [SlateRule](https://slaterule.com)
