#!/usr/bin/env node
// Re-derive a FreeSign audit-chain verdict yourself — don't trust the server's.
//
//   node examples/verify-audit-chain.mjs <events.json>
//   node examples/verify-audit-chain.mjs --envelope env_<32hex> [--base https://free-sign.com]
//
// Replay the raw audit events locally. A file argument accepts either the
// event list or the full API response. Neither input authenticates the
// signature over the final attestation without the matching signed PDF.

import { readFileSync } from "node:fs";
import { verifyAuditChain } from "../audit-verify.js";

const args = process.argv.slice(2);

function flag(name) {
  const i = args.indexOf(name);
  return i !== -1 && i + 1 < args.length ? args[i + 1] : null;
}

async function load() {
  const envelope = flag("--envelope");
  if (envelope) {
    const base = (flag("--base") || "https://free-sign.com").replace(/\/$/, "");
    const res = await fetch(`${base}/api/envelopes/${envelope}/audit`);
    if (!res.ok) {
      console.error(`GET ${base}/api/envelopes/${envelope}/audit -> ${res.status}`);
      process.exit(1);
    }
    return res.json();
  }
  const path = args[0];
  if (!path) {
    console.error("usage: node examples/verify-audit-chain.mjs <events.json> | --envelope env_<32hex> [--base URL]");
    process.exit(2);
  }
  return JSON.parse(readFileSync(path, "utf8"));
}

const data = await load();
const events = Array.isArray(data) ? data : data.events || [];
const verdict = await verifyAuditChain(events);

console.log(`events:        ${verdict.event_count}`);
console.log(`links_intact:  ${verdict.valid}`);
console.log("attestation:   unverified (requires trusted evidence from the matching signed PDF)");
if (!verdict.valid) {
  console.log(`broken_at seq: ${verdict.broken_at}`);
  console.log(`reason:        ${verdict.reason}`);
}
process.exit(verdict.valid ? 0 : 1);
