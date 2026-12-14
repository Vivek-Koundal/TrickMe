import assert from "node:assert/strict";
import test from "node:test";

import { normalizeDomain, providerForHost } from "../chrome_extension/ai_domains.mjs";

test("matches known AI services and their subdomains", () => {
  assert.deepEqual(providerForHost("my.gemini.google.com"), {
    provider: "Gemini",
    domain: "gemini.google.com",
  });
});

test("does not match lookalike domains", () => {
  assert.equal(providerForHost("gemini.google.com.attacker.example"), null);
});

test("matches configured custom domains and their subdomains", () => {
  assert.deepEqual(providerForHost("chat.custom-ai.example", ["custom-ai.example"]), {
    provider: "Custom AI site",
    domain: "custom-ai.example",
  });
});

test("normalizes URLs to their hostname and rejects malformed domains", () => {
  assert.equal(normalizeDomain("https://chat.example.ai/path"), "chat.example.ai");
  assert.equal(normalizeDomain("example..ai"), null);
});
