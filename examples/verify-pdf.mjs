#!/usr/bin/env node
// Verify a FreeSign-sealed PDF from Node — no browser, no upload, no account.
//
//   node examples/verify-pdf.mjs <signed.pdf>
//
// This is the same verification code that runs at free-sign.com/verify
// (verify.js is shipped verbatim). It needs only Node >= 18: WebCrypto, fetch,
// btoa and AbortSignal.timeout are all global there. The PDF bytes never leave
// this process; the only optional network calls are OpenTimestamps calendar /
// blockstream.info lookups used to confirm the Bitcoin anchor for display.
//
// Optional CA pin: FREESIGN_TRUSTED_CAS_URL=https://free-sign.com/.well-known/free-sign-signing-cas.json
// pins the certificate chain to the published list of FreeSign CAs (current +
// archived after a CA rotation); a signature under an archived CA is reported
// as such. Unset → no pin (chain is checked against the embedded CA only).
// The same list's `pq_attestation_keys` (when present) pins the FreeSign
// post-quantum attestation keys; verify.js also carries compiled-in pins for
// the production keys.

import { readFileSync } from "node:fs";
import { extractSignatures, verifySignature, setTrustedFreeSignCas, setTrustedPqAttestationKeys } from "../verify.js";

const path = process.argv[2];
if (!path) {
  console.error("usage: node examples/verify-pdf.mjs <signed.pdf>");
  process.exit(2);
}

if (process.env.FREESIGN_TRUSTED_CAS_URL) {
  const url = new URL(process.env.FREESIGN_TRUSTED_CAS_URL);
  if (url.protocol !== "https:" || url.username || url.password) {
    console.error("The trusted CA list must use HTTPS without credentials.");
    process.exit(2);
  }
  const res = await fetch(url, { signal: AbortSignal.timeout(10_000), redirect: "error" });
  if (!res.ok) {
    console.error(`Could not load trusted CA list: HTTP ${res.status}`);
    process.exit(2);
  }
  const { cas = [], pq_attestation_keys: pqKeys = [] } = await res.json();
  const pins = new Map(cas.map((ca) => [String(ca.sha256).toLowerCase(), ca.status === "archived" ? "archived" : "current"]));
  if (!pins.size || [...pins.keys()].some((pin) => !/^[0-9a-f]{64}$/.test(pin))) {
    console.error("The trusted CA list contains no usable fingerprints.");
    process.exit(2);
  }
  setTrustedFreeSignCas(pins);
  // Only override the compiled-in attestation pins when the list publishes some.
  const pqPins = new Map((Array.isArray(pqKeys) ? pqKeys : [])
    .map((k) => [String(k && k.sha256).toLowerCase(), k && k.status === "archived" ? "archived" : "current"])
    .filter(([fp]) => /^[0-9a-f]{64}$/.test(fp)));
  if (pqPins.size) setTrustedPqAttestationKeys(pqPins);
}

const bytes = new Uint8Array(readFileSync(path));
let sigs;
try {
  sigs = extractSignatures(bytes);
} catch (e) {
  console.error(`Could not parse PDF signatures: ${e.message}`);
  process.exit(1);
}
if (sigs.length === 0) {
  console.error("No CMS signature (/Sig dict) found in this PDF.");
  process.exit(1);
}
console.log(`Signatures found: ${sigs.length}\n`);

// verifySignature returns { checks: { cms, chain, tst, ots, evidence, pq }, summary }.
// Each check has { state, ok, detail }. The full state enum the library emits is
// "ok" | "warn" | "info" | "waiting" | "fail" (cms: ok/warn/fail; chain:
// ok/warn/info/fail; tst/ots: ok/info/fail; ots also "waiting"; evidence:
// ok/warn/info/fail; pq: ok/warn/info/fail). `ok` is true only when
// state === "ok".
//
// Fatal-for-integrity classification mirrors free-sign.com/verify: a check fails
// ONLY when its state is "fail". "warn" is a real, distinct outcome (e.g. the
// self-signed freesign_verified_seal platform-seal cert, enabled by default) —
// a valid signature carrying a trust caveat, NOT a failure.
//
// IMPORTANT: a "fail" in ANY of the six load-bearing checks (cms, chain, tst,
// ots, evidence, pq) fails the process — exactly as the hosted /verify sets its
// REVIEW verdict (`sigFail`). The timestamp material, the OpenTimestamps
// proofs and the ML-DSA signature attribute are CMS UNSIGNED attributes, so
// they are NOT covered by the outer CMS signature and an attacker can tamper
// with them while leaving cms+chain intact; treating only cms+chain as fatal
// would silently accept that tamper. The flip side is that an unsigned
// attribute alone can never turn a document red: a broken OTS anchor or an
// unbound ML-DSA key next to an INTACT classical signature is reported as
// "warn", because anyone can append such an attribute to anyone's PDF. What
// does fail is tampering the signer vouched for — a stripped ML-DSA signature
// whose signed commitment is still there, or an evidence record (a SIGNED
// attribute) that no longer re-verifies.
//
// `pq` is absent from PDFs produced before the post-quantum co-signature
// existed (and from every non-FreeSign PDF), where it reports state "info" —
// the guard below tolerates a library old enough not to emit the key at all.
// `pq` covers both the ML-DSA co-signature and the FreeSign post-quantum
// attestation (a signed attribute, so a broken one is a "fail");
// `pq.identityBinding` says which of them binds the signer's identity.
// It also reports "warn" rather than "fail" when @noble/post-quantum is not
// installed: a missing library is a capability gap here, not a verdict about
// the document.
const FATAL = (state) => state === "fail";
const FATAL_CHECKS = ["cms", "chain", "tst", "ots", "evidence", "pq"];
const mark = (c) =>
  c.state === "ok" ? "✓ ok"
  : c.state === "warn" ? "⚠ warn"
  : c.state === "waiting" ? "⏳ pending"
  : c.state === "info" ? "· info"
  : "✗ fail";

let allIntegrityOk = true; // no signature has a FATAL state in any of the 6 checks
let anyCaveat = false;     // some non-fatal warn surfaced (trust caveat)
const otsSignal = AbortSignal.timeout(15_000);
for (let i = 0; i < sigs.length; i += 1) {
  let r;
  try {
    r = await verifySignature(sigs[i], { otsSignal });
  } catch (e) {
    // A throw here (malformed CMS, oversized ByteRange, …) is itself an
    // integrity failure for this signature — record it and keep going.
    console.log(`Signature ${i + 1} — could not be verified: ${e.message}\n`);
    allIntegrityOk = false;
    continue;
  }
  const c = r.checks;
  console.log(`Signature ${i + 1} — ${r.summary.signerName} <${r.summary.signerEmail}>`);
  console.log(`  CMS signature        ${mark(c.cms)}`);
  console.log(`  Certificate chain    ${mark(c.chain)}`);
  console.log(`  RFC 3161 timestamp   ${mark(c.tst)}`);
  console.log(`  OpenTimestamps       ${mark(c.ots)}`);
  console.log(`  Embedded evidence    ${mark(c.evidence)}`);
  if (c.pq) {
    console.log(`  Post-quantum         ${mark(c.pq)}`);
    // "platform": a pinned FreeSign post-quantum attestation verified;
    // "classical": the ML-DSA co-signature verified, but only the classical
    // signature binds its key to the signer.
    const binding = c.pq.identityBinding === "platform" ? "post-quantum (FreeSign attestation)"
      : c.pq.identityBinding === "classical" ? "classical only"
      : "—";
    console.log(`  PQ identity binding  ${binding}`);
  }
  console.log(`  Signing time         ${r.summary.signingTime}`);
  console.log(`  Profile              ${r.summary.cmsProfile}`);
  console.log(`  Signed coverage      ${r.summary.signedCoverage}`);
  console.log(`  CA subject           ${r.summary.caSubject}${r.summary.caArchived ? " (archived FreeSign CA)" : ""}`);
  for (const [name, chk] of Object.entries(c)) {
    if (chk.state !== "ok" && chk.detail) console.log(`    ${name}: ${chk.detail}`);
  }
  console.log("");
  // A "fail" in ANY load-bearing check (cms, chain, tst, ots, evidence) fails
  // the verdict — matching the hosted verifier's REVIEW condition. "warn" stays
  // a non-fatal caveat.
  if (FATAL_CHECKS.some((name) => c[name] && FATAL(c[name].state))) allIntegrityOk = false;
  if (!c.chain.trustAnchored || FATAL_CHECKS.some((name) => c[name] && c[name].state === "warn")) anyCaveat = true;
}

// Note: a clean integrity verdict is independent of Adobe AATL trust-list
// membership — FreeSign runs its own CA, so Adobe Reader shows yellow by design.
if (!allIntegrityOk) {
  console.error("FAIL: at least one signature has a failed load-bearing check (CMS, certificate chain, RFC 3161 timestamp, OpenTimestamps, embedded evidence, or post-quantum co-signature).");
  process.exit(1);
}
if (anyCaveat) {
  console.log("REVIEW: no integrity check failed, but issuer trust is incomplete or at least one check requires review.");
  process.exitCode = 2;
} else {
  console.log("PASS: every signature verifies over its own signed revision and has an explicitly trusted issuer.");
}
