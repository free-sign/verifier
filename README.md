# FreeSign Verifier

![FreeSign Verifier — verify every signature yourself](assets/social-preview.png)

The open-source verifier **library** for [FreeSign](https://free-sign.com)
signed PDFs.

This repository contains the **exact verification code** that runs at
**[free-sign.com/verify](https://free-sign.com/verify)** — published so anyone
can read it, audit it, and run it locally to check a FreeSign-signed PDF
**yourself** — the PDF never leaves your machine. Document integrity, the CMS signature, the RFC 3161 timestamp, the
OpenTimestamps anchors and the post-quantum co-signature are checked without
relying on the FreeSign service; the certificate chain shows the signer identity
(name + OTP-verified email) that the FreeSign CA vouched for. The cryptographic
checks need no network; only confirming an OpenTimestamps anchor in Bitcoin
queries public OTS calendars and a block explorer (`blockstream.info`).

It is an ES-module library: no UI, no framework, no build step. It runs
unchanged in a browser and in Node ≥ 18 (both provide the WebCrypto, `fetch`,
`btoa` and `AbortSignal.timeout` globals it uses). Every classical check runs on
those built-ins alone — the single dependency, `@noble/post-quantum`, is
imported lazily and only when a PDF carries the ML-DSA post-quantum
co-signature or the SLH-DSA post-quantum attestation. The PDF you check never leaves your machine.

> **This is a generated mirror.** The library files (`verify.js`,
> `ots-timestamp.js`, `audit-verify.js`, `session.js`) are copied **byte-for-byte**
> from the FreeSign codebase that serves `/verify` — so the code you audit here is
> the code that actually checks signatures. **Do not edit them here**; fixes go
> upstream and are re-published. Only the `examples/` and this README are
> repo-specific.

---

## Quick start (Node)

```sh
git clone https://github.com/free-sign/verifier.git
cd verifier
node examples/verify-pdf.mjs path/to/signed.pdf
```

No `npm install` for the classical checks — they run on Node built-ins alone.
Only the post-quantum check needs one dependency (`@noble/post-quantum`, loaded
lazily); without it that check reports a caveat and every other check still runs.
You need Node ≥ 18.

```
Signatures found: 1

Signature 1 — Jane Doe <jane@example.com>
  CMS signature        ✓ ok
  Certificate chain    ✓ ok
  RFC 3161 timestamp   ✓ ok
  OpenTimestamps       ✓ ok
  Embedded evidence    ✓ ok
  Post-quantum         ✓ ok
  PQ identity binding  post-quantum (FreeSign attestation)
  ...
PASS: every signature verifies over its own signed revision and has an explicitly trusted issuer.
```

Re-derive the tamper-evident audit chain yourself:

```sh
# from a saved API response or a bare events array:
node examples/verify-audit-chain.mjs events.json
# or pull it live (raw + unauthenticated by design):
node examples/verify-audit-chain.mjs --envelope env_0123…  --base https://free-sign.com
```

The same files also load directly in a browser as ES modules (`import` from
`verify.js`); this repo just ships them without a page wrapped around them.

---

## Library API

```js
import { extractSignatures, verifySignature } from "./verify.js";
import { verifyAuditChain } from "./audit-verify.js";

const bytes = new Uint8Array(/* the PDF */);
const sigs = extractSignatures(bytes);          // one entry per CMS signature
for (const sig of sigs) {
  const result = await verifySignature(sig);
  // result.checks.{cms,chain,tst,ots,evidence,pq} → { state, ok, detail }
  // result.summary.{signerName,signerEmail,signingTime,cmsProfile,caSubject,…}
}

// Or the whole file plus the same verdict free-sign.com/verify shows:
import { verifyPdfBytes, summarizeVerification } from "./verify.js";
const { outcomes, summary } = await verifyPdfBytes(bytes /* , { signal, otsSignal, onSignature } */);
// summary.verdict ∈ valid | review | invalid | none, summary.reason is a code
// (all_valid, identity_caveat, modified_after_signing, signature_failed, …),
// summary.signatures[i] = { verdict, signerName, signingTime, checks,
//   coversWholeFile (nothing follows it), dssOnlyAppend (only a DSS update follows), … }.
// summarizeVerification(outcomes) recomputes it synchronously.

// Audit chain (events from GET /api/envelopes/{id}/audit):
const verdict = await verifyAuditChain(events, attestedHeadHash /* optional */);
// → { valid, event_count, broken_at, reason, head_checked, head_match, events }
```

`verify.js` also exports the lower-level primitives it is built from (`parseCms`,
`parseCertificate`, the OID/algorithm tables, the OpenTimestamps helpers
`evaluateEmbeddedOtsProof` / `findBitcoinAttestation`, and the WebAuthn assertion
verifier) for callers that want to inspect a signature piece by piece. See the
source — it is short and commented.

**Integrity vs. trust — two separate verdicts.** `cms` + `chain` answer *is the
maths valid and the document unmodified?* — a pure cryptographic fact. They do
**not** depend on whether your software already trusts the FreeSign CA. FreeSign
runs its own CA, which is **not** on the Adobe Approved Trust List, so Adobe
Reader shows a yellow banner by default — a *trust-list* statement, not an
*integrity* failure. A FreeSign signature can be cryptographically perfect and
still show "not trusted" until you add the FreeSign CA to your trust store.

---

## For AI agents

An [Agent Skill](./free-sign-agent/SKILL.md) ships in this repo
(`free-sign-agent/SKILL.md`). It teaches an AI agent how to **verify** a
FreeSign PDF locally with the library above, and how to **sign** one by driving
the hosted ceremony at free-sign.com without ever uploading the PDF. Drop it
into a Claude / agent skills directory, or just read it as a concise operator's
guide to both flows.

---

## What it verifies

For **each signature** in the PDF:

| Check | What it establishes |
|-------|---------------------|
| **CMS signature** (PKCS#7, RFC 5652) | The signed byte range hashes to exactly what the signer's key signed — content unmodified since signing. |
| **Certificate chain** | The per-signer X.509 leaf certificate chains to the FreeSign signing CA; Subject CN = typed name, SAN = OTP-verified e-mail. |
| **RFC 3161 timestamp** | An independent timestamp authority attests *when* the signature was made (PAdES-B-T signature-time-stamp). A PDF document timestamp (`eContentType` id-ct-TSTInfo) is verified as its own token: the CMS signer digest covers the encapsulated TSTInfo, and `TSTInfo.messageImprint` covers the ByteRange. The profile is `document timestamp`, or `PAdES-B-LTA document timestamp` when that ByteRange covers an earlier signature. The TSA certificate must have a critical `id-kp-timeStamping`-only extended key usage. Its chain is checked cryptographically and is not pinned to the FreeSign CA. With no AATL/EUTL store loaded, that chain is a warning (cryptographically valid, TSA not trust-anchored), not a green third-party attestation. |
| **OpenTimestamps proofs** | Independent timestamps anchored into the Bitcoin blockchain — datable even if FreeSign and the timestamp authority both vanish. A FreeSign seal carries two, both reported under this one verdict: one over the signed document (`…65834.1.1`) and one over the CMS SignedAttributes (`…65834.1.5`, surfaced as `checks.ots.signedAttrs`) — the latter is what dates the post-quantum key commitment. When an embedded proof is still calendar-only, the verifier queries public OTS calendars for the Bitcoin upgrade before reporting. |
| **Embedded evidence record** | The consent text, identity method (OTP or passkey), canonical signed payload and request fingerprint FreeSign embedded inside the signature (CMS **signed** attribute `1.3.6.1.4.1.65834.1.2`, under FreeSign's PEN — editing it invalidates the CMS signature; a record found only in the unsigned set — where seals made before 2026-06 carried it — is ignored and reported as a ⚠ caveat, never trusted). |
| **Post-quantum co-signature** | A second signature over the same signed attributes, made with ML-DSA (FIPS 204). Present only on documents sealed with the post-quantum option on; its public key is committed to *inside* the signed attributes, so the classical signature is what binds it to the signer. Verified with [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) — the one check that needs `npm install`; every other check runs on Node built-ins. |
| **Post-quantum attestation** | A FreeSign platform signature made with SLH-DSA-SHA2-128s (FIPS 205, hash-based) by FreeSign's long-term platform key, carried as the CMS **signed** attribute `1.3.6.1.4.1.65834.1.6`. It covers every other signed attribute — the document digest, the signer certificate, the signing time, the evidence record and the ML-DSA key commitment — and, being inside the signed attributes, is dated by the SignedAttributes OpenTimestamps anchor. Reported inside the post-quantum check (`checks.pq.attestation`); `checks.pq.identityBinding` is `"platform"` when a pinned attestation verified and `"classical"` when only the ML-DSA co-signature did. The key is pinned by the SHA-256 of its raw public key: production fingerprints are compiled into `verify.js` (current key: `1b31dcd6469aeca9e5797071948d8c5cabf569dced2c9d842c72facb1766b483`, OpenTimestamps-dated record at <https://free-sign.com/.well-known/free-sign-pq-attestation-key/1b31dcd6469aeca9e5797071948d8c5cabf569dced2c9d842c72facb1766b483.json>), and `FREESIGN_TRUSTED_CAS_URL` also loads the list's `pq_attestation_keys`. A valid signature by a key that is not pinned is never reported as a FreeSign attestation. Seals made before the attestation shipped carry none; their identity binding is classical only, which is informational and does not reduce their validity. |
| **Audit hash chain** | `verifyAuditChain` replays the per-document event log; every event is hash-chained to the previous one, and the optional attested head catches a re-forged but internally consistent chain. |

For the full signing & cryptography model (ephemeral leaf certs under an
HSM-backed CA, the two browser-held signatures, PAdES-B-LT/DSS long-term
validation), see **[free-sign.com/trust](https://free-sign.com/trust)**.

---

## Trust model & honest limitations

- **Not a Qualified Electronic Signature (QES).** A FreeSign signature is valid
  under the US ESIGN Act / UETA and built to the EU eIDAS **advanced** electronic
  signature (AES) evidence model. It is **not** a QES, and the operator is not a
  Qualified Trust Service Provider.
- **Not on the Adobe AATL.** Adobe Reader shows a yellow trust banner by default
  — trust-list membership, not document integrity.
- **The hosted signing service is closed-source**, best-effort, no warranty, no
  third-party SOC/ISO audit published yet. This *verifier* is open source
  precisely so the security-critical half needs no one's word.
- **The verifier checks cryptography, not law.** A valid signature is evidence;
  legal effect depends on context and jurisdiction. Not legal advice.

---

## Cross-check with other tools

A FreeSign PDF is a standard PAdES-B-T document, so independent tools agree.

**OpenSSL** can't read a PDF directly (`-inform` accepts only DER/PEM/SMIME, not
`PDF`). You must first extract the embedded CMS/PKCS#7 from the signature dict and
the signed ByteRange content, then verify the detached signature over that
content — exactly what `tools/validate-sealed-pdf.mjs` does in this codebase:

```sh
# After extracting the CMS blob to sig.der and the signed bytes to content.bin
# (see the walkthrough for the extraction step):
openssl cms -verify -in sig.der -inform DER -content content.bin -noverify   # CMS structural + content match
```

Full extract-then-verify walkthrough:
<https://free-sign.com/guides/verify-signed-pdf-with-openssl>

```sh
pyhanko sign validate --pretty-print signed.pdf            # PAdES validation
```

**OpenTimestamps:** the embedded FreeSign `.ots` proofs commit to the signature's
**ByteRange SHA-256** (the bytes the CMS signs) and to **SHA-256 of the CMS
SignedAttributes** — **not** to `SHA-256(signed.pdf)`. So a bare
`ots verify signed.pdf.ots` verifies the wrong digest and will not match. Fetch a
proof from the receipt's proof URL
(`/api/envelopes/{id}/anchors/{anchor_id}/proof.ots`; `/api/receipts/{id}` lists
both anchors with their `kind`) and verify it against the digest that anchor
claims — for the document anchor, the one the verifier reports as
`result.summary.byteRangeSha256`:

```sh
# Verify the OTS proof against the ByteRange digest (hex), not the whole file:
ots verify -d <byteRangeSha256-hex> proof.ots
```

The Node example (`verify-pdf.mjs`) already evaluates the embedded proof for you
against the correct digest; the CLI above is only for an independent cross-check.

---

## What is deliberately not in this repository

The verifier is the complete trust-critical path and needs nothing else. It does
**not** contain the FreeSign server, the signing-ceremony backend, any secret or
key material, or operational internals. Verification relies only on public
standards (PAdES, CMS, X.509, RFC 3161, OpenTimestamps) and the **published**
FreeSign CA certificate:

- PEM: <https://free-sign.com/.well-known/free-sign-signing-ca.pem>
- SHA-256: <https://free-sign.com/.well-known/free-sign-signing-ca.sha256.txt>

After a CA rotation, documents signed under an earlier (archived) FreeSign CA
stay verifiable. Every trusted CA — current and archived — is published:

- List: <https://free-sign.com/.well-known/free-sign-signing-cas.json> (also
  `free-sign-signing-cas.sha256.txt`, one fingerprint per line, current first)
- Per CA: `https://free-sign.com/.well-known/free-sign-signing-ca/<sha256>.pem` and `.crl`

`FREESIGN_TRUSTED_CAS_URL=<list URL> node examples/verify-pdf.mjs <pdf>` pins
the chain to that list and labels signatures under an archived CA; the
list's `pq_attestation_keys`, when present, also pin the post-quantum
attestation keys.
Without an applicable issuer pin, the example reports `REVIEW` and exits with
status 2. A failed integrity check exits with status 1. Earlier signatures cover
their own revisions. Only a structurally recognized FreeSign DSS append is
permitted beyond the last signed revision.

---

## Reporting a problem

- **Security issues:** <https://free-sign.com/.well-known/security.txt>
- **General contact:** support@coderai.dev

If this verifier ever reports a FreeSign-signed PDF as valid when it is not — or
invalid when it is — that is a security bug. Please report it.

---

## License

[MIT](./LICENSE) © 2026 Coder AI.

The hosted FreeSign service is a separate, proprietary product. This license
covers the verifier code in this repository.
