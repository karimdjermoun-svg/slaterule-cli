#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import {
  runSuiteCheck,
  buildBadgeSnippets,
  extractTickets,
  formatTickets,
  buildWebhookPayload,
  sendWebhook,
  buildBookmarkletSnippets,
  generateFixPrompt,
  generateExecutiveBrief
} from "../src/index.js";

const args = process.argv.slice(2);

function printHelp() {
  console.log(`slaterule v1.4.0 — Keyless 6-instrument compliance scanner, 1-page --exec-brief PDF/HTML generator, AI --fix-prompt, Badge Studio & ticket exporter

Usage:
  npx slaterule <domain> [options]
  npx slaterule --bookmarklet

Options:
  --exec-brief          Generate a print-to-PDF 1-page client Executive Compliance Brief (HTML)
  --client <name>       Optional client/company name header for --exec-brief
  --fix-prompt [agent]  Generate a copy-paste AI coding agent fix prompt: cursor | claude | lovable | bolt | windsurf | generic
  --tickets <fmt>       Export remediation tickets: markdown | github | linear | jira | csv
  --all-tickets         Include already-verified instruments when exporting tickets
  --out <file>          Write fix prompt, tickets, webhook payload, or JSON output to a file
  --badge               Print copy-paste Badge Studio embeds (Markdown, HTML, RST, AsciiDoc)
  --webhook <target>    Format weekly compliance digest payload: slack | discord | teams
  --webhook-url <url>   POST the formatted --webhook payload to an https:// webhook URL
  --bookmarklet         Print 1-click browser bookmarklet & DevTools console.table() audit snippet
  --min-score <n>       Exit with code 1 if composite score is below <n> (for CI/CD gates)
  --json                Print raw JSON from https://slaterule.com/api/suite-check
  -h, --help            Show this help message

Examples:
  npx slaterule example.com
  npx slaterule example.com --exec-brief --client "Acme Corp" --out acme-audit.html
  npx slaterule example.com --fix-prompt cursor
  npx slaterule example.com --fix-prompt lovable --out fix-prompt.md
  npx slaterule example.com --tickets github --out compliance-issues.md
  npx slaterule example.com --badge
  npx slaterule example.com --webhook slack
  npx slaterule example.com --min-score 800
  npx slaterule --bookmarklet

Powered by SlateRule (https://slaterule.com)
`);
}

if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
  printHelp();
  process.exit(0);
}

if (args.includes("--bookmarklet")) {
  const b = buildBookmarkletSnippets();
  console.log("SlateRule 1-Click Browser Bookmarklet (drag/save as bookmark URL):\n");
  console.log(b.openBookmarklet + "\n");
  console.log("Chrome/Edge/Firefox DevTools Console 1-Liner (live console.table() audit):\n");
  console.log(b.devtoolsOneLiner + "\n");
  process.exit(0);
}

let domain = "";
let ticketsFmt = "";
let allTickets = false;
let outFile = "";
let showBadge = false;
let webhookTarget = "";
let webhookUrl = "";
let fixPromptAgent = "";
let execBrief = false;
let clientName = "";
let minScore = null;
let jsonOut = false;

const VALID_AGENTS = new Set(["cursor", "claude", "lovable", "bolt", "windsurf", "generic"]);

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--exec-brief") {
    execBrief = true;
  } else if (a === "--client") {
    clientName = args[++i] || "";
  } else if (a === "--fix-prompt") {
    const next = args[i + 1];
    if (next && !next.startsWith("-") && VALID_AGENTS.has(next.toLowerCase())) {
      fixPromptAgent = next.toLowerCase();
      i++;
    } else {
      fixPromptAgent = "generic";
    }
  } else if (a.startsWith("--fix-prompt=")) {
    fixPromptAgent = a.slice("--fix-prompt=".length).toLowerCase() || "generic";
  } else if (a === "--tickets") {
    ticketsFmt = args[++i] || "markdown";
  } else if (a === "--all-tickets") {
    allTickets = true;
  } else if (a === "--out") {
    outFile = args[++i] || "";
  } else if (a === "--badge") {
    showBadge = true;
  } else if (a === "--webhook") {
    webhookTarget = args[++i] || "slack";
  } else if (a === "--webhook-url") {
    webhookUrl = args[++i] || "";
  } else if (a === "--min-score") {
    minScore = Number(args[++i]);
    if (!Number.isFinite(minScore)) {
      console.error("Error: --min-score requires a numeric value.");
      process.exit(2);
    }
  } else if (a === "--json") {
    jsonOut = true;
  } else if (!a.startsWith("-") && !domain) {
    domain = a;
  }
}

if (!domain) {
  console.error("Error: please specify a domain (e.g. npx slaterule example.com).");
  process.exit(2);
}

try {
  const report = await runSuiteCheck(domain);

  if (jsonOut) {
    const out = JSON.stringify(report, null, 2) + "\n";
    if (outFile) writeFileSync(outFile, out, "utf8");
    else process.stdout.write(out);
  } else if (execBrief) {
    const html = generateExecutiveBrief(report, { client: clientName });
    if (outFile) {
      writeFileSync(outFile, html, "utf8");
      console.log(`Wrote 1-page Executive Compliance Brief for ${report.domain} to ${outFile}`);
    } else {
      process.stdout.write(html);
    }
  } else if (fixPromptAgent) {
    const prompt = generateFixPrompt(report, {
      agent: fixPromptAgent,
      minScore: minScore ?? 800
    });
    if (outFile) {
      writeFileSync(outFile, prompt, "utf8");
      console.log(`Wrote ${fixPromptAgent} AI fix prompt for ${report.domain} to ${outFile}`);
    } else {
      process.stdout.write(prompt);
    }
  } else if (webhookTarget) {
    const payload = buildWebhookPayload(report, webhookTarget);
    if (webhookUrl) {
      const res = await sendWebhook(webhookUrl, payload);
      console.log(`Posted SlateRule ${webhookTarget} digest for ${report.domain} (HTTP ${res.status}).`);
    } else {
      const out = JSON.stringify(payload, null, 2) + "\n";
      if (outFile) {
        writeFileSync(outFile, out, "utf8");
        console.log(`Wrote ${webhookTarget} webhook digest payload for ${report.domain} to ${outFile}`);
      } else {
        process.stdout.write(out);
      }
    }
  } else if (showBadge) {
    const b = buildBadgeSnippets(report.domain);
    console.log(`SlateRule Badge Studio — ${report.domain} (${report.composite}/950 · ${report.grade})\n`);
    console.log("Markdown (README.md / SECURITY.md):");
    console.log(b.markdown + "\n");
    console.log("HTML (Website footer / Trust page):");
    console.log(b.html + "\n");
    console.log("reStructuredText:");
    console.log(b.rst + "\n");
    console.log("AsciiDoc:");
    console.log(b.asciidoc + "\n");
    console.log(`Customize badge style: https://slaterule.com/badge-studio?domain=${encodeURIComponent(report.domain)}&ref=npm-cli`);
  } else if (ticketsFmt) {
    const tickets = extractTickets(report, { includeVerified: allTickets });
    const formatted = formatTickets(report, tickets, ticketsFmt);
    if (outFile) {
      writeFileSync(outFile, formatted, "utf8");
      console.log(`Wrote ${tickets.length} remediation ticket(s) (${ticketsFmt}) for ${report.domain} to ${outFile}`);
    } else {
      process.stdout.write(formatted);
    }
  } else {
    const b = buildBadgeSnippets(report.domain);
    console.log(`\nSlateRule Compliance Report — ${report.domain}`);
    console.log(`Score: ${report.composite}/950 (${report.grade}) | Cert: ${report.certId} | Verified: ${report.verifiedAt}\n`);
    for (const [k, v] of Object.entries(report.instruments || {})) {
      console.log(`  - ${k.padEnd(12)} [${String(v.status).padEnd(9)}] ${v.value} — ${v.sub}`);
    }
    const openTickets = extractTickets(report);
    console.log(`\nOpen Remediation Items: ${openTickets.length} (run --tickets github | linear | jira | csv or --fix-prompt cursor)`);
    console.log(`Weekly Ops Digest: npx slaterule ${report.domain} --webhook slack|discord|teams`);
    console.log(`Live README Badge: ${b.markdown}`);
    console.log(`Full Audit & Drift Alerts: https://slaterule.com/?domain=${encodeURIComponent(report.domain)}&ref=npm-cli\n`);
  }

  if (minScore !== null && Number(report.composite) < minScore) {
    console.error(`Gate failed: ${report.domain} scored ${report.composite}/950, below --min-score ${minScore}.`);
    process.exit(1);
  }
} catch (err) {
  console.error(`slaterule error: ${err?.message || err}`);
  process.exit(1);
}
