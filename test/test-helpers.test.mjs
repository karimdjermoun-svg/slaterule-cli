import test from "node:test";
import assert from "node:assert/strict";
import { checkCompliance, assertCompliance, slateruleMatchers, ComplianceAssertionError } from "../src/test.js";

test("checkCompliance passes for slaterule.com with minScore 700", async () => {
  const res = await checkCompliance("slaterule.com", { minScore: 700 });
  assert.equal(res.pass, true);
  assert.equal(res.domain, "slaterule.com");
  assert.ok(res.score >= 700, `expected >= 700, got ${res.score}`);
  assert.match(res.badgeUrl, /^https:\/\/slaterule\.com\/badge\/slaterule\.com\.svg$/);
});

test("assertCompliance throws ComplianceAssertionError when minScore is unreachable", async () => {
  await assert.rejects(
    () => assertCompliance("slaterule.com", { minScore: 999 }),
    (err) => {
      assert.ok(err instanceof ComplianceAssertionError);
      assert.equal(err.domain, "slaterule.com");
      assert.ok(err.failures.length >= 1);
      assert.match(err.message, /below required minimum 999/);
      return true;
    }
  );
});

test("slateruleMatchers.toPassSlateRule returns Jest/Vitest/Playwright matcher contract", async () => {
  const passRes = await slateruleMatchers.toPassSlateRule("slaterule.com", { minScore: 700 });
  assert.equal(passRes.pass, true);
  assert.equal(typeof passRes.message, "function");

  const failRes = await slateruleMatchers.toPassSlateRule("slaterule.com", { minScore: 999 });
  assert.equal(failRes.pass, false);
  assert.match(failRes.message(), /FAILED/);
});

test("generateFixPrompt builds structured AI agent prompt with live verification & badge", async () => {
  const { runSuiteCheck, generateFixPrompt } = await import("../src/index.js");
  const report = await runSuiteCheck("example.com");
  const prompt = generateFixPrompt(report, { agent: "cursor", minScore: 800 });
  assert.match(prompt, /# SlateRule Compliance Fix Prompt — example\.com/);
  assert.match(prompt, /Cursor Agent/);
  assert.match(prompt, /npx slaterule example\.com --min-score 800/);
  assert.match(prompt, /<slaterule-badge domain="example\.com"><\/slaterule-badge>/);
  assert.match(prompt, /ref=fix-prompt-cursor/);
});

test("generateExecutiveBrief builds print-ready 1-page HTML client report with live badge", async () => {
  const { runSuiteCheck, generateExecutiveBrief } = await import("../src/index.js");
  const report = await runSuiteCheck("slaterule.com");
  const html = generateExecutiveBrief(report, { client: "Acme & Co <Test>" });
  assert.match(html, /^<!doctype html>/i);
  assert.match(html, /Acme &amp; Co &lt;Test&gt; \(slaterule\.com\)/);
  assert.match(html, /@media print/);
  assert.match(html, /slaterule\.com\/badge\/slaterule\.com\.svg/);
  assert.match(html, /ref=exec-brief/);
  assert.doesNotMatch(html, /ref=[^"&]+&ref=/);
});
