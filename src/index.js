const API_BASE = "https://slaterule.com";

export const INSTRUMENT_META = {
  dmarcpulse: {
    name: "DMARCPulse",
    category: "Email Authentication (DMARC / SPF / DKIM)",
    url: "https://getdmarcpulse.com",
    remediation: [
      "Publish a valid SPF record ending in -all or ~all without exceeding 10 DNS lookups.",
      "Enable 2048-bit DKIM signing across all outbound mail senders.",
      "Enforce DMARC with p=quarantine or p=reject and configure RUA reporting."
    ]
  },
  eaapulse: {
    name: "EAAPulse",
    category: "EU Accessibility Act (WCAG 2.2 AA / EN 301 549)",
    url: "https://eaapulse.com",
    remediation: [
      "Audit critical user journeys against WCAG 2.2 Level AA (contrast, focus visibility, form labels, landmarks).",
      "Publish an accessible EU EAA compliance statement with a feedback channel.",
      "Add automated accessibility checks to CI before releases."
    ]
  },
  scriptvouch: {
    name: "ScriptVouch",
    category: "Client-Side Script Integrity (PCI DSS 4.0 / CSP / SRI)",
    url: "https://scriptvouch.com",
    remediation: [
      "Add Subresource Integrity (integrity=\"sha384-...\" crossorigin=\"anonymous\") to all third-party scripts.",
      "Deploy a strict Content-Security-Policy (CSP) restricting script-src to audited origins.",
      "Maintain a live script inventory for payment and checkout pages (PCI DSS 4.0 6.4.3 / 11.6.1)."
    ]
  },
  verisbom: {
    name: "VeriSBOM",
    category: "Software Supply Chain & EU CRA SBOM (CycloneDX / SPDX)",
    url: "https://verisbom.com",
    remediation: [
      "Generate CycloneDX 1.5+ or SPDX 2.3 SBOM artifacts on every release build.",
      "Scan dependencies continuously for known CVEs and license conflicts.",
      "Archive signed release SBOMs for EU Cyber Resilience Act (CRA) audit readiness."
    ]
  },
  signetroom: {
    name: "SignetRoom",
    category: "Public Trust Center & Security Evidence Portal",
    url: "https://signetroom.com",
    remediation: [
      "Publish a live Trust Center summarizing security controls, subprocessors, and compliance status.",
      "Gate sensitive audit artifacts (SOC 2, pen-test summaries) behind clickwrap NDA workflows.",
      "Link your Trust Center from your footer and /.well-known/security.txt."
    ]
  },
  breachrate: {
    name: "BreachRate",
    category: "External Attack Surface & Breach-Risk Score",
    url: "https://breachrate.com",
    remediation: [
      "Harden TLS configuration, HSTS preload, and security response headers.",
      "Eliminate exposed admin panels, stale DNS records, and high-risk external findings.",
      "Enable continuous external drift monitoring to catch regressions before buyers do."
    ]
  }
};

export function normalizeDomain(raw) {
  const cleaned = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/:\d+$/, "");
  if (!cleaned || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(cleaned)) {
    throw new Error(`Invalid domain: "${raw}". Expected something like "example.com".`);
  }
  return cleaned;
}

export async function runSuiteCheck(rawDomain, { timeoutMs = 15000 } = {}) {
  const domain = normalizeDomain(rawDomain);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${API_BASE}/api/suite-check?domain=${encodeURIComponent(domain)}`, {
      headers: { Accept: "application/json", "User-Agent": "slaterule-cli/1.2.0" },
      signal: controller.signal
    });
    if (!res.ok) {
      throw new Error(`SlateRule API returned HTTP ${res.status} for ${domain}`);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

export function buildBadgeSnippets(domain) {
  const d = normalizeDomain(domain);
  const badgeUrl = `${API_BASE}/badge/${encodeURIComponent(d)}.svg`;
  const reportUrl = `${API_BASE}/?domain=${encodeURIComponent(d)}&ref=badge-npm`;
  return {
    badgeUrl,
    reportUrl,
    markdown: `[![SlateRule Compliance](${badgeUrl})](${reportUrl})`,
    html: `<a href="${reportUrl}" target="_blank" rel="noopener"><img src="${badgeUrl}" alt="SlateRule Compliance Status for ${d}" /></a>`,
    rst: `.. image:: ${badgeUrl}\n   :target: ${reportUrl}\n   :alt: SlateRule Compliance Status for ${d}`,
    asciidoc: `image:${badgeUrl}[SlateRule Compliance Status for ${d},link="${reportUrl}"]`
  };
}

export function extractTickets(report, { includeVerified = false } = {}) {
  const domain = report.domain;
  const badge = buildBadgeSnippets(domain);
  const instruments = report.instruments || {};
  const tickets = [];
  for (const [key, data] of Object.entries(instruments)) {
    const status = String(data?.status || "Unknown");
    const lower = status.toLowerCase();
    const isPassing = lower === "verified" || lower === "enforced";
    if (!includeVerified && isPassing) continue;
    const meta = INSTRUMENT_META[key] || {
      name: key,
      category: key,
      url: API_BASE,
      remediation: ["Review this control on SlateRule and remediate findings."]
    };
    const priority = lower === "failed" || lower === "critical" ? "High" : lower === "advisory" || lower === "warning" ? "Medium" : "Low";
    const toolLink = `${meta.url}/?domain=${encodeURIComponent(domain)}&ref=npm-cli`;
    tickets.push({
      id: `slaterule-${key}`,
      instrument: meta.name,
      category: meta.category,
      status,
      priority,
      value: data?.value || "",
      summary: data?.sub || "",
      title: `[${meta.name}] Remediate ${meta.category} on ${domain} (${status})`,
      labels: ["compliance", "security", key, `priority:${priority.toLowerCase()}`],
      steps: meta.remediation,
      toolLink,
      badgeMarkdown: badge.markdown,
      certId: report.certId || ""
    });
  }
  return tickets;
}

function csvEscape(v) {
  const s = String(v ?? "");
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function formatTickets(report, tickets, format = "markdown") {
  const domain = report.domain;
  const badge = buildBadgeSnippets(domain);
  const f = String(format || "markdown").toLowerCase();

  if (f === "csv" || f === "jira" || f === "linear") {
    const header = f === "linear"
      ? ["Title", "Description", "Priority", "Labels"]
      : ["Summary", "Description", "Priority", "Labels"];
    const rows = [header.map(csvEscape).join(",")];
    for (const t of tickets) {
      const desc = [
        `Domain: ${domain} | Composite: ${report.composite}/950 (${report.grade}) | Cert: ${report.certId}`,
        `Current Signal: ${t.value} — ${t.summary} (Status: ${t.status})`,
        "",
        "Remediation Checklist:",
        ...t.steps.map(s => `- [ ] ${s}`),
        "",
        `Live Deep Scan & Evidence: ${t.toolLink}`,
        `Live Verification Badge: ${t.badgeMarkdown}`
      ].join("\n");
      rows.push([t.title, desc, t.priority, t.labels.join(";")].map(csvEscape).join(","));
    }
    return rows.join("\n") + "\n";
  }

  if (f === "github") {
    if (tickets.length === 0) {
      return `# All 6 SlateRule controls verified for ${domain}\n\n${badge.markdown}\n`;
    }
    return tickets.map((t, i) => {
      const body = [
        `## ${t.instrument} — ${t.category}`,
        "",
        badge.markdown,
        "",
        `- **Domain:** \`${domain}\``,
        `- **SlateRule Composite:** ${report.composite}/950 (${report.grade}, cert \`${report.certId}\`)`,
        `- **Detected Signal:** ${t.value} — ${t.summary} (\`${t.status}\`)`,
        `- **Priority:** ${t.priority}`,
        "",
        "### Remediation Steps",
        ...t.steps.map(s => `- [ ] ${s}`),
        "",
        `### Verify & Re-Scan`,
        `Run the live diagnostic at [${t.instrument}](${t.toolLink}) or re-run \`npx slaterule ${domain}\`.`
      ].join("\n");
      return `<!-- Ticket ${i + 1} | Labels: ${t.labels.join(", ")} -->\n### Title: ${t.title}\n\n${body}\n`;
    }).join("\n---\n\n");
  }

  // default markdown
  const lines = [
    `# SlateRule Remediation Plan — ${domain}`,
    "",
    badge.markdown,
    "",
    `**Composite Score:** ${report.composite}/950 (${report.grade}) · **Cert:** \`${report.certId}\` · **Verified:** ${report.verifiedAt}`,
    ""
  ];
  if (tickets.length === 0) {
    lines.push("All 6 compliance instruments are currently verified/enforced. Embed your live trust badge above!");
  } else {
    for (const t of tickets) {
      lines.push(`## [${t.priority}] ${t.title}`);
      lines.push(`- **Signal:** ${t.value} (${t.summary})`);
      lines.push(`- **Tool:** ${t.toolLink}`);
      for (const s of t.steps) lines.push(`- [ ] ${s}`);
      lines.push("");
    }
  }
  lines.push(`---\nFull 6-instrument report & continuous drift alerts: https://slaterule.com/?domain=${encodeURIComponent(domain)}&ref=npm-cli`);
  return lines.join("\n") + "\n";
}


export function buildWebhookPayload(report, target = "slack") {
  const t = String(target || "slack").toLowerCase();
  const domain = report.domain;
  const score = `${report.composite}/950 (${report.grade})`;
  const reportUrl = `${API_BASE}/?domain=${encodeURIComponent(domain)}&ref=webhook-${t}`;
  const badgeUrl = `${API_BASE}/badge/${encodeURIComponent(domain)}.svg`;
  const rows = Object.entries(report.instruments || {}).map(([k, v]) => {
    const meta = INSTRUMENT_META[k] || { name: k };
    return { key: k, name: meta.name, status: v?.status || "Unknown", value: v?.value || "", sub: v?.sub || "" };
  });
  const openCount = extractTickets(report).length;

  if (t === "discord") {
    const color = Number(report.composite) >= 800 ? 0x16a34a : Number(report.composite) >= 650 ? 0xd97706 : 0xdc2626;
    return {
      username: "SlateRule Compliance Digest",
      embeds: [
        {
          title: `SlateRule Compliance Digest — ${domain}`,
          url: reportUrl,
          description: `**Score:** ${score} · **Cert:** \`${report.certId}\` · **Open Items:** ${openCount}\n[Full Audit & 24/7 Drift Alerts](${reportUrl}) · [Live SVG Badge](${badgeUrl})`,
          color,
          fields: rows.map(r => ({
            name: `${r.name} [${r.status}]`,
            value: `${r.value} — ${r.sub}`,
            inline: true
          })),
          footer: { text: `Verified ${report.verifiedAt} · Powered by SlateRule (slaterule.com)` }
        }
      ]
    };
  }

  if (t === "teams") {
    return {
      type: "message",
      attachments: [
        {
          contentType: "application/vnd.microsoft.card.adaptive",
          content: {
            $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
            type: "AdaptiveCard",
            version: "1.4",
            body: [
              { type: "TextBlock", size: "Medium", weight: "Bolder", text: `SlateRule Compliance Digest — ${domain}` },
              { type: "TextBlock", isSubtle: true, spacing: "None", text: `Score: ${score} · Cert: ${report.certId} · Open Items: ${openCount} · Verified ${report.verifiedAt}` },
              {
                type: "FactSet",
                facts: rows.map(r => ({ title: `${r.name} [${r.status}]`, value: `${r.value} — ${r.sub}` }))
              }
            ],
            actions: [
              { type: "Action.OpenUrl", title: "Open Full Report & Drift Alerts", url: reportUrl },
              { type: "Action.OpenUrl", title: "Live Badge Studio SVG", url: badgeUrl }
            ]
          }
        }
      ]
    };
  }

  // default: slack Block Kit
  return {
    text: `SlateRule Compliance Digest — ${domain}: ${score} (${openCount} open items)`,
    blocks: [
      {
        type: "header",
        text: { type: "plain_text", text: `SlateRule Compliance Digest — ${domain}` }
      },
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: `*Composite Score:* ${score}  |  *Cert:* \`${report.certId}\`  |  *Open Items:* ${openCount}`
        }
      },
      {
        type: "section",
        fields: rows.map(r => ({
          type: "mrkdwn",
          text: `*${r.name}* (${r.status})\n${r.value} — ${r.sub}`
        }))
      },
      {
        type: "actions",
        elements: [
          {
            type: "button",
            text: { type: "plain_text", text: "Full Report & 24/7 Drift Alerts" },
            url: reportUrl,
            style: "primary"
          },
          {
            type: "button",
            text: { type: "plain_text", text: "Embed Live Trust Badge" },
            url: `${API_BASE}/badge-studio?domain=${encodeURIComponent(domain)}&ref=webhook-slack`
          }
        ]
      },
      {
        type: "context",
        elements: [
          { type: "mrkdwn", text: `Verified ${report.verifiedAt} · Badge SVG: ${badgeUrl}` }
        ]
      }
    ]
  };
}

export async function sendWebhook(webhookUrl, payload, { timeoutMs = 15000 } = {}) {
  const parsed = new URL(String(webhookUrl || ""));
  if (parsed.protocol !== "https:") {
    throw new Error("Webhook URL must use https://");
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(parsed.toString(), {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": "slaterule-cli/1.1.0" },
      body: JSON.stringify(payload),
      signal: controller.signal
    });
    if (!res.ok) {
      throw new Error(`Webhook POST returned HTTP ${res.status}`);
    }
    return { ok: true, status: res.status };
  } finally {
    clearTimeout(timer);
  }
}

export function buildBookmarkletSnippets() {
  const openBookmarklet = "javascript:(function(){window.open('https://slaterule.com/?domain='+encodeURIComponent(location.hostname)+'&ref=bookmarklet','_blank','noopener');})();";
  const devtoolsOneLiner = "fetch('https://slaterule.com/api/suite-check?domain='+encodeURIComponent(location.hostname)).then(r=>r.json()).then(d=>{console.log('%cSlateRule '+d.domain+': '+d.composite+'/950 ('+d.grade+')','font-weight:bold;font-size:14px');console.table(d.instruments);console.log('Full Report & Drift Alerts: https://slaterule.com/?domain='+encodeURIComponent(d.domain)+'&ref=devtools');});";
  return { openBookmarklet, devtoolsOneLiner };
}

const AGENT_HEADERS = {
  cursor: "You are working inside Cursor Agent. Edit the repository files directly, run local verification, and summarize each compliance fix.",
  claude: "You are working inside Claude Code. Apply the minimal, production-safe code/config changes below and verify with the CLI command at the end.",
  lovable: "You are editing a web app in Lovable. Update the app headers, HTML/JSX templates, accessibility semantics, and trust links below without breaking existing layouts.",
  bolt: "You are editing a web app in Bolt. Apply the security, accessibility, and trust-badge updates below cleanly across the project.",
  windsurf: "You are working inside Windsurf Cascade. Implement the compliance remediations below and verify with the SlateRule CLI command.",
  generic: "You are an AI coding assistant. Implement the compliance fixes below cleanly, safely, and verifiably."
};

export function generateFixPrompt(report, { agent = "generic", minScore = 800, includeBadge = true } = {}) {
  const domain = report.domain;
  const agentKey = Object.prototype.hasOwnProperty.call(AGENT_HEADERS, String(agent).toLowerCase()) ? String(agent).toLowerCase() : "generic";
  const tickets = extractTickets(report, { includeVerified: false });
  const badge = buildBadgeSnippets(domain);
  const ref = "fix-prompt-" + agentKey;
  const reportUrl = API_BASE + "/?domain=" + encodeURIComponent(domain) + "&ref=" + ref;
  const badgeStudioUrl = API_BASE + "/badge-studio?domain=" + encodeURIComponent(domain) + "&ref=" + ref;
  const fence = "```";

  const lines = [
    "# SlateRule Compliance Fix Prompt — " + domain,
    "",
    AGENT_HEADERS[agentKey],
    "",
    "## Live Diagnostic Snapshot",
    "- **Domain:** " + domain,
    "- **Composite Score:** " + report.composite + "/950 (" + report.grade + ")",
    "- **Certificate ID:** " + (report.certId || "live"),
    "- **Target Score:** >= " + minScore + "/950",
    "- **Full Live Report:** " + reportUrl,
    ""
  ];

  if (tickets.length === 0) {
    lines.push("## Status: All 6 Compliance Instruments Verified");
    lines.push("All 6 SlateRule instruments are currently passing for " + domain + ". Lock in Grade A with a post-deploy assertion test (`npm i -D slaterule` -> `assertCompliance(\"" + domain + "\", { minScore: " + minScore + " })`) and embed the live verified trust badge below.");
    lines.push("");
  } else {
    lines.push("## Failing / Warning Instruments to Remediate (" + tickets.length + ")");
    lines.push("");
    tickets.forEach((t, idx) => {
      lines.push("### " + (idx + 1) + ". [" + t.priority + "] " + t.instrument + " — " + t.category);
      lines.push("- **Current Signal:** " + t.value + " (" + t.summary + ", status: `" + t.status + "`)");
      lines.push("- **Diagnostic Reference:** " + String(t.toolLink).replace(/([?&])ref=[^&]+/, "$1ref=" + ref));
      lines.push("- **Required Changes:**");
      for (const step of t.steps) {
        lines.push("  - [ ] " + step);
      }
      lines.push("");
    });
  }

  lines.push("## Verification Step");
  lines.push("After deploying your fixes, verify the live score reaches the target threshold:");
  lines.push(fence + "bash");
  lines.push("npx slaterule " + domain + " --min-score " + minScore);
  lines.push(fence);
  lines.push("");

  if (includeBadge) {
    lines.push("## Optional: Embed Live Verified Trust Badge (Free)");
    lines.push("Once verified, add the zero-dependency live badge to your site footer or README:");
    lines.push("");
    lines.push("**HTML / Webflow / Framer / Next.js (1-line Web Component):**");
    lines.push(fence + "html");
    lines.push('<script type="module" src="https://cdn.jsdelivr.net/npm/slaterule-badge"></script>');
    lines.push('<slaterule-badge domain="' + domain + '"></slaterule-badge>');
    lines.push(fence);
    lines.push("");
    lines.push("**README.md / SECURITY.md:**");
    lines.push(fence + "markdown");
    lines.push(badge.markdown);
    lines.push(fence);
    lines.push("");
  }

  lines.push("---\nCustomize badge styles: " + badgeStudioUrl + "\nContinuous automated drift alerts & audit PDFs: " + reportUrl);
  return lines.join("\n") + "\n";
}
