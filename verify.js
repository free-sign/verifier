// FreeSign PDF Verifier — runs entirely in the browser. Drop a signed PDF, get
// six evidence checks: CMS signature, certificate chain, RFC 3161 timestamp,
// OpenTimestamps Bitcoin anchor, the FreeSign evidence record, the ML-DSA
// post-quantum co-signature — plus an explanation of Adobe AATL.
//
// Privacy invariant: the PDF bytes never leave the browser. Network calls are
// limited to (1) optional GETs to allowlisted OpenTimestamps calendar hosts
// when upgrading an embedded calendar-only proof, and (2) an optional GET to
// blockstream.info to resolve a Bitcoin block height for display. The document
// hash is not sent to those services beyond the OTS commitment path already
// embedded in the PDF.
//
// Format references:
//   PDF 32000-1:2008 §12.8 (signature dictionary, ByteRange)
//   RFC 5652 (CMS SignedData), RFC 5280 (X.509), RFC 3161 (TimeStampToken),
//   github.com/opentimestamps/python-opentimestamps (.ots format).

// canonicalJson is shared with the signing side — invariant #1: the verifier
// must canonicalize the embedded evidence's canonical_payload byte-identically
// to how the browser signed it.
import { canonicalJson } from "./session.js";
import { auditEvidenceContext } from "./audit-verify.js";
import { replayBitcoinAttestations, upgradeTimestampFromTree } from "./ots-timestamp.js";
import { isFreeSignDssAppend } from "./verify-pdf-revision.js";
import { evaluateDocumentBinding } from "./verify-document-binding.js";

// -----------------------------------------------------------------------------
// OID constants — kept byte-identical with the server-side CMS module.
// -----------------------------------------------------------------------------

const OID = {
  cmsData: "1.2.840.113549.1.7.1",
  cmsSignedData: "1.2.840.113549.1.7.2",
  contentTypeAttr: "1.2.840.113549.1.9.3",
  messageDigestAttr: "1.2.840.113549.1.9.4",
  signingTimeAttr: "1.2.840.113549.1.9.5",
  signingCertificate: "1.2.840.113549.1.9.16.2.12",       // ESS v1 (SHA-1)
  signingCertificateV2: "1.2.840.113549.1.9.16.2.47",     // ESS v2 (SHA-256+)
  signatureTimeStampToken: "1.2.840.113549.1.9.16.2.14",
  // id-ct-TSTInfo — eContentType of an RFC 3161 TimeStampToken. A PDF
  // document timestamp (/Type /DocTimeStamp, /SubFilter /ETSI.RFC3161) is
  // this token directly: messageDigest covers the TSTInfo, and the document
  // hash is TSTInfo.messageImprint, not the ByteRange.
  idCtTstInfo: "1.2.840.113549.1.9.16.1.4",
  // RFC 5280 extendedKeyUsage / RFC 3161 id-kp-timeStamping. A TSA certificate
  // must carry this purpose alone, and the extension must be critical.
  extendedKeyUsage: "2.5.29.37",
  idKpTimeStamping: "1.3.6.1.5.5.7.3.8",
  // Digests.
  sha1: "1.3.14.3.2.26",
  sha256: "2.16.840.1.101.3.4.2.1",
  sha384: "2.16.840.1.101.3.4.2.2",
  sha512: "2.16.840.1.101.3.4.2.3",
  // Signature algorithms.
  ecdsaWithSha256: "1.2.840.10045.4.3.2",
  ecdsaWithSha384: "1.2.840.10045.4.3.3",
  ecdsaWithSha512: "1.2.840.10045.4.3.4",
  rsaEncryption: "1.2.840.113549.1.1.1",      // legacy; pair with SignerInfo.digestAlgorithm
  sha1WithRsa: "1.2.840.113549.1.1.5",
  sha256WithRsa: "1.2.840.113549.1.1.11",
  sha384WithRsa: "1.2.840.113549.1.1.12",
  sha512WithRsa: "1.2.840.113549.1.1.13",
  rsassaPss: "1.2.840.113549.1.1.10",         // params carry hash, MGF1 hash, saltLength
  mgf1: "1.2.840.113549.1.1.8",
  ed25519: "1.3.101.112",
  ed448: "1.3.101.113",
  // ML-DSA (FIPS 204) — RFC 9881 (X.509) / RFC 9882 (CMS). The same OID
  // identifies the signature algorithm AND the SubjectPublicKeyInfo algorithm;
  // parameters are ABSENT and there is no digest dispatch (like Ed25519).
  mlDsa44: "2.16.840.1.101.3.4.3.17",
  mlDsa65: "2.16.840.1.101.3.4.3.18",
  mlDsa87: "2.16.840.1.101.3.4.3.19",
  // SLH-DSA (FIPS 205) — NIST CSOR / RFC 9814. Used only as the algorithm tag
  // inside the FreeSign platform attestation (…65834.1.6), never as a
  // SignerInfo algorithm.
  slhDsaSha2_128s: "2.16.840.1.101.3.4.3.20",
  // SubjectPublicKeyInfo algorithm OIDs.
  ecPublicKey: "1.2.840.10045.2.1",
  // Named curves (parameter inside ecPublicKey AlgorithmIdentifier).
  p256Curve: "1.2.840.10045.3.1.7",
  p384Curve: "1.3.132.0.34",
  p521Curve: "1.3.132.0.35",
  // X.509 RDN attribute types + extensions.
  commonName: "2.5.4.3",
  country: "2.5.4.6",
  organization: "2.5.4.10",
  subjectAltName: "2.5.29.17",
  subjectKeyIdentifier: "2.5.29.14",
  // FreeSign-specific OpenTimestamps unsignedAttribute.
  freeSignOtsCommitment: "1.3.6.1.4.1.65834.1.1",
  // OpenTimestamps commitment over SHA-256(SignedAttributes) — the same .ots
  // payload shape as …1.1, anchoring the attribute set (post-quantum key
  // commitment + messageDigest + signingCertificateV2) rather than the
  // document. See src/cms.js for why it is not circular to embed it.
  freeSignSignedAttrsOtsCommitment: "1.3.6.1.4.1.65834.1.5",
  // FreeSign-specific signing-evidence record signedAttribute. OCTET STRING
  // { utf8(evidence JSON) } — the pre-seal ceremony record.
  freeSignEvidence: "1.3.6.1.4.1.65834.1.2",
  // FreeSign post-quantum co-signature pair (invariant #14):
  //   .1.3 signedAttr   SEQUENCE { algorithm OID, publicKeyHash OCTET STRING }
  //   .1.4 unsignedAttr SEQUENCE { algorithm OID, publicKey OCTET STRING,
  //                                signature OCTET STRING }
  freeSignPqCommitment: "1.3.6.1.4.1.65834.1.3",
  freeSignPqSignature: "1.3.6.1.4.1.65834.1.4",
  // FreeSign post-quantum platform attestation, a SIGNED attribute:
  //   SEQUENCE { algorithm OID, publicKey OCTET STRING, signature OCTET STRING }
  // signature = SLH-DSA (pure, empty context) by FreeSign's long-term platform
  // key over PQ_ATTESTATION_PREFIX || 0x00 || SHA-256(core), where core is the
  // DER SET OF every other signed attribute. See checks.pq.attestation.
  freeSignPqAttestation: "1.3.6.1.4.1.65834.1.6",
};

// ML-DSA parameter sets, keyed by algorithm OID. `keyBytes` / `sigBytes` are
// the FIPS 204 fixed lengths — checked before the (much more expensive)
// lattice verification, so a malformed attribute is rejected cheaply.
const ML_DSA_INFO = {
  [OID.mlDsa44]: { label: "ML-DSA-44", module: "ml_dsa44", keyBytes: 1312, sigBytes: 2420 },
  [OID.mlDsa65]: { label: "ML-DSA-65", module: "ml_dsa65", keyBytes: 1952, sigBytes: 3309 },
  [OID.mlDsa87]: { label: "ML-DSA-87", module: "ml_dsa87", keyBytes: 2592, sigBytes: 4627 },
};

// SLH-DSA parameter sets accepted in the platform attestation, keyed by OID.
// Same cheap length pre-check as ML_DSA_INFO (FIPS 205 fixed lengths).
const SLH_DSA_INFO = {
  [OID.slhDsaSha2_128s]: { label: "SLH-DSA-SHA2-128s", module: "slh_dsa_sha2_128s", keyBytes: 32, sigBytes: 7856 },
};

// Domain-separation prefix of the attestation message (followed by one 0x00
// byte and the 32-byte SHA-256 of the core attribute set).
const PQ_ATTESTATION_PREFIX = "free-sign.com/pq-attestation/v1";

// SHA-256 fingerprints (lowercase hex, of the raw FIPS 205 public key) of the
// FreeSign platform attestation keys this verifier trusts with no network
// call — compiled in like the TSA pins, so the open-source mirror can anchor
// an attestation offline. Value: "current" | "archived" (archived keys stay
// valid for attestations made before a rotation). The browser additionally
// reads `pq_attestation_keys` from the deployment's trust list
// (/.well-known/free-sign-signing-cas.json). Because this map is non-empty, an
// attestation by any other key fails unless a caller replaces the pin set
// with setTrustedPqAttestationKeys.
const PQ_ATTESTATION_PINS = new Map([
  // Production key, Cloud KMS projects/free-sign-com/…/cryptoKeys/pq-attestation
  // version 1 (SLH-DSA-SHA2-128s), published 2026-12-03 and OpenTimestamps-
  // dated in /.well-known/free-sign-pq-attestation-key/1b31dcd6469aeca9e5797071948d8c5cabf569dced2c9d842c72facb1766b483.json(.ots).
  ["1b31dcd6469aeca9e5797071948d8c5cabf569dced2c9d842c72facb1766b483", "current"],
]);

// @noble/post-quantum, loaded on demand — ML-DSA is not in WebCrypto in any
// shipping browser (nor in workerd), so the only way to check a post-quantum
// signature here is a JS implementation. It is imported LAZILY so the
// classical RSA/ECDSA path stays dependency-free: a PDF without a PQ
// co-signature never pulls these ~200 KB.
//
// Two specifiers, one guard: in the browser the library is same-origin
// vendored (public/vendor/noble/…, no CDN — invariant #8's supply-chain
// rationale); under Node (the open-source verifier mirror, the unit tests) it
// resolves from node_modules. Same file contents modulo import rewriting; see
// tools/vendor-deps.mjs.
// "The library isn't here" is a capability gap, not evidence about the
// document. It must never be reported as a signature failure: under Node the
// OSS mirror ships without node_modules by design, and in the browser a stale
// deploy could 404 /vendor/noble/** — in both cases every post-quantum FreeSign
// PDF would otherwise read as tampered.
export class MlDsaUnavailable extends Error {
  constructor(message) {
    super(message);
    this.name = "MlDsaUnavailable";
  }
}

// Same capability-gap rule for the SLH-DSA implementation used by the
// platform attestation.
export class SlhDsaUnavailable extends Error {
  constructor(message) {
    super(message);
    this.name = "SlhDsaUnavailable";
  }
}

// One lazy loader per @noble/post-quantum entry file, with the browser/Node
// specifier fork described above.
function lazyNobleModule(file, label, ErrorClass) {
  let promise = null;
  return () => {
    if (!promise) {
      const specifier = typeof document === "undefined"
        ? `@noble/post-quantum/${file}`
        : `/vendor/noble/post-quantum/${file}`;
      promise = import(/* webpackIgnore: true */ specifier).catch((e) => {
        // Do NOT memoize the rejection: one transient load failure would
        // otherwise poison every later signature in the same page session.
        promise = null;
        throw new ErrorClass(`could not load the ${label} implementation (${specifier}): ${e.message}`);
      });
    }
    return promise;
  };
}
const loadMlDsaModule = lazyNobleModule("ml-dsa.js", "ML-DSA", MlDsaUnavailable);
const loadSlhDsaModule = lazyNobleModule("slh-dsa.js", "SLH-DSA", SlhDsaUnavailable);

/** Resolve an ML-DSA algorithm OID to {label, verify(sig, msg, pubKey)}. */
async function getMlDsa(oid) {
  const info = ML_DSA_INFO[oid];
  if (!info) throw new Error("unsupported ML-DSA algorithm OID " + oid);
  const mod = await loadMlDsaModule();
  const impl = mod[info.module];
  if (!impl) throw new MlDsaUnavailable(`ML-DSA implementation ${info.module} not available`);
  return {
    ...info,
    // FIPS 204 pure mode, empty context — what RFC 9882 mandates for CMS and
    // what the Worker's src/pq-signature.js produces.
    verify: (signature, message, publicKey) => impl.verify(signature, message, publicKey),
  };
}

/** Resolve an SLH-DSA algorithm OID to {label, verify(sig, msg, pubKey)}. */
async function getSlhDsa(oid) {
  const info = SLH_DSA_INFO[oid];
  if (!info) throw new Error("unsupported SLH-DSA algorithm OID " + oid);
  const mod = await loadSlhDsaModule();
  const impl = mod[info.module];
  if (!impl) throw new SlhDsaUnavailable(`SLH-DSA implementation ${info.module} not available`);
  // FIPS 205 pure mode, empty context (RFC 9814's CMS rule; Cloud KMS exposes
  // no context parameter).
  return { ...info, verify: (signature, message, publicKey) => impl.verify(signature, message, publicKey) };
}

// Mapping from digest OID to WebCrypto hash name + raw byte size.
// NOTE: SHA-1 is intentionally NOT in this table. It's known to be vulnerable
// to chosen-prefix collisions (SHAttered, 2017) and unsuitable for new
// signatures. A SHA-1 signature lands as "unsupported digest" rather than
// being silently accepted — matches what Adobe Reader does for SHA-1
// signatures on Acrobat ≥ DC 2017.
const DIGEST_INFO = {
  [OID.sha256]: { name: "SHA-256", size: 32 },
  [OID.sha384]: { name: "SHA-384", size: 48 },
  [OID.sha512]: { name: "SHA-512", size: 64 },
};

// Mapping from signature algorithm OID to {kind, implicitDigest?}. ECDSA OIDs
// carry the digest in their own name; rsaEncryption is the "bring your own
// digest" form that must read from SignerInfo.digestAlgorithm.
const SIGALG_INFO = {
  [OID.ecdsaWithSha256]: { kind: "ECDSA",   implicitDigestOid: OID.sha256 },
  [OID.ecdsaWithSha384]: { kind: "ECDSA",   implicitDigestOid: OID.sha384 },
  [OID.ecdsaWithSha512]: { kind: "ECDSA",   implicitDigestOid: OID.sha512 },
  [OID.sha256WithRsa]:   { kind: "RSA",     implicitDigestOid: OID.sha256 },
  [OID.sha384WithRsa]:   { kind: "RSA",     implicitDigestOid: OID.sha384 },
  [OID.sha512WithRsa]:   { kind: "RSA",     implicitDigestOid: OID.sha512 },
  [OID.rsaEncryption]:   { kind: "RSA",     implicitDigestOid: null }, // BYO digest
  [OID.rsassaPss]:       { kind: "RSA-PSS", implicitDigestOid: null }, // params carry hash, MGF1, saltLength
  [OID.ed25519]:         { kind: "Ed25519", implicitDigestOid: null },
  [OID.ed448]:           { kind: "Ed448",   implicitDigestOid: null },
  // ML-DSA is digest-less in the same sense as Ed25519: the algorithm signs
  // the message itself (FIPS 204 hashes internally with SHAKE).
  [OID.mlDsa44]:         { kind: "ML-DSA",  implicitDigestOid: null },
  [OID.mlDsa65]:         { kind: "ML-DSA",  implicitDigestOid: null },
  [OID.mlDsa87]:         { kind: "ML-DSA",  implicitDigestOid: null },
};

// EC named-curve OID → WebCrypto name + raw integer byte size (for P1363 r||s).
const CURVE_INFO = {
  [OID.p256Curve]: { name: "P-256", scalarBytes: 32 },
  [OID.p384Curve]: { name: "P-384", scalarBytes: 48 },
  [OID.p521Curve]: { name: "P-521", scalarBytes: 66 },
};

// OpenTimestamps .ots file magic (HEADER_MAGIC).
const OTS_MAGIC = new Uint8Array([
  0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70, 0x73,
  0x00, 0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00,
  0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94,
]);
const BTC_ATTESTATION_TAG = new Uint8Array([0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01]);
const OTS_OP_SHA256 = 0x08;
// After this age, calendar-only embedded proof + failed live upgrade → INFO,
// not the hourglass "on its way" copy (production PDFs embed the calendar
// response at /seal time; Bitcoin confirmation arrives later via upgrade).
const OTS_STALE_AFTER_SIGNING_MS = 3 * 60 * 60 * 1000;
const DEFAULT_OTS_CALENDARS = [
  "https://a.pool.opentimestamps.org",
  "https://b.pool.opentimestamps.org",
  "https://finney.calendar.eternitywall.com",
];

// -----------------------------------------------------------------------------
// Bytes / hex / base64.
// -----------------------------------------------------------------------------

function toHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesEq(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

function bytesEqAt(hay, needle, off) {
  if (hay.length - off < needle.length) return false;
  for (let i = 0; i < needle.length; i += 1) if (hay[off + i] !== needle[i]) return false;
  return true;
}

function hexToBytes(hexStr) {
  const clean = hexStr.replace(/\s+/g, "");
  if (clean.length % 2 !== 0) throw new Error("hex length odd");
  // STRICT hex: reject anything that isn't 0-9A-Fa-f. parseInt(.., 16) silently
  // truncates at the first non-hex char (issue #9 from /cr) — an attacker could
  // stuff `4ZZ` and have it decode to 0x04. Validate first.
  if (!/^[0-9a-fA-F]*$/.test(clean)) throw new Error("hex contains non-hex characters");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function b64uToBytes(value) {
  let s = String(value).replace(/-/g, "+").replace(/_/g, "/");
  s += "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64u(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Minimal CBOR reader — only what a COSE_Key map needs (unsigned ints,
// negative ints, byte/text strings, definite-length maps). Used to re-verify
// an embedded WebAuthn passkey assertion (Stage 6E).
function cborReadCoseKey(bytes) {
  let p = 0;
  function read() {
    if (p >= bytes.length) throw new Error("cbor: truncated");
    const b = bytes[p]; p += 1;
    const major = b >> 5;
    const info = b & 0x1f;
    let len = info;
    if (info === 24) { len = bytes[p]; p += 1; }
    else if (info === 25) { len = (bytes[p] << 8) | bytes[p + 1]; p += 2; }
    else if (info === 26) {
      len = ((bytes[p] << 24) | (bytes[p + 1] << 16) | (bytes[p + 2] << 8) | bytes[p + 3]) >>> 0;
      p += 4;
    } else if (info > 26) throw new Error("cbor: unsupported length encoding");
    if (major === 0) return len;
    if (major === 1) return -1 - len;
    if (major === 2) { const v = bytes.slice(p, p + len); p += len; return v; }
    if (major === 3) { const v = new TextDecoder().decode(bytes.slice(p, p + len)); p += len; return v; }
    if (major === 5) {
      const m = new Map();
      for (let i = 0; i < len; i += 1) { const k = read(); m.set(k, read()); }
      return m;
    }
    throw new Error("cbor: unsupported major type " + major);
  }
  return read();
}

// FreeSign's production WebAuthn relying-party identity. The offline verifier
// pins these as CONSTANTS — deriving the expected origin / rpId from the
// assertion's own clientData (a circular check) could never reject a
// wrong-relying-party assertion.
const WEBAUTHN_RP_ID = "free-sign.com";
const WEBAUTHN_ORIGIN = "https://free-sign.com";

// Re-verify an embedded WebAuthn passkey assertion (Stage 6E): its ECDSA
// signature against the embedded COSE public key, its challenge against
// SHA-256(canonicalJson(canonical_payload)) (intent binding), its origin /
// rpId against FreeSign's production RP identity (NOT against values read from
// the assertion itself), the user-presence + user-verification flags, and that
// it names the SAME credential the primary-signed canonical_payload committed
// to. The embedded COSE key is self-asserted — for a passkey signer the trust
// anchor is the server-issued CMS, not this standalone re-check; this function
// confirms the assertion is well-formed and bound to the signed payload.
// Returns { ok, detail }.
async function verifyEmbeddedWebauthnAssertion(ev, {
  expectedOrigin = WEBAUTHN_ORIGIN,
  expectedRpId = WEBAUTHN_RP_ID,
} = {}) {
  const wa = ev.webauthn_assertion;
  for (const k of ["cose_public_key", "authenticator_data", "client_data_json", "signature"]) {
    if (!wa || !wa[k]) return { ok: false, detail: "passkey assertion record is incomplete" };
  }
  const cose = cborReadCoseKey(b64uToBytes(wa.cose_public_key));
  if (!(cose instanceof Map) || cose.get(1) !== 2 || cose.get(3) !== -7 || cose.get(-1) !== 1) {
    return { ok: false, detail: "passkey COSE key is not an ES256 / P-256 key" };
  }
  const x = cose.get(-2);
  const y = cose.get(-3);
  if (!(x instanceof Uint8Array) || x.length !== 32 || !(y instanceof Uint8Array) || y.length !== 32) {
    return { ok: false, detail: "passkey COSE key coordinates are malformed" };
  }
  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x: bytesToB64u(x), y: bytesToB64u(y) },
    { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"],
  );
  const authData = b64uToBytes(wa.authenticator_data);
  if (authData.length < 37) return { ok: false, detail: "passkey authenticatorData is too short" };
  const clientDataBytes = b64uToBytes(wa.client_data_json);
  const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataBytes));
  const signed = new Uint8Array(authData.length + clientDataHash.length);
  signed.set(authData, 0);
  signed.set(clientDataHash, authData.length);
  const sigP1363 = ecdsaDerToP1363(b64uToBytes(wa.signature), 32);
  const sigOk = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sigP1363, signed);
  if (!sigOk) {
    return { ok: false, detail: "passkey assertion signature did NOT verify against its COSE key" };
  }
  const clientData = JSON.parse(new TextDecoder().decode(clientDataBytes));
  if (clientData.type !== "webauthn.get") {
    return { ok: false, detail: "passkey assertion clientData.type is not webauthn.get" };
  }
  // Origin + rpId are checked against FreeSign's production RP — never against
  // values pulled from the assertion (that would be circular and unfalsifiable).
  if (clientData.origin !== expectedOrigin) {
    return { ok: false, detail: `passkey assertion origin "${clientData.origin || "?"}" is not ${expectedOrigin}` };
  }
  const expectedRpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(expectedRpId)),
  );
  const rpIdHash = authData.slice(0, 32);
  for (let i = 0; i < 32; i += 1) {
    if (rpIdHash[i] !== expectedRpIdHash[i]) {
      return { ok: false, detail: `passkey assertion rpIdHash does not match ${expectedRpId}` };
    }
  }
  const flags = authData[32];
  if ((flags & 0x01) === 0) return { ok: false, detail: "passkey assertion user-presence flag not set" };
  if ((flags & 0x04) === 0) return { ok: false, detail: "passkey assertion user-verification flag not set" };
  // Intent binding — the assertion's challenge must equal the payload hash.
  const payloadHash = new Uint8Array(await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(canonicalJson(ev.canonical_payload || {})),
  ));
  if (clientData.challenge !== bytesToB64u(payloadHash)) {
    return { ok: false, detail: "passkey assertion challenge does not match the signed payload hash" };
  }
  // The assertion must name a credential.
  if (!wa.credential_id) {
    return { ok: false, detail: "passkey assertion record is missing credential_id" };
  }
  // Identity binding. When the signed canonical_payload commits a credential id
  // (legacy in-payload flow), the assertion must name THAT exact credential, so a
  // forged assertion can't be substituted wholesale. Discoverable (resident)
  // passkeys cannot commit the id inside the challenge-bound payload — the browser
  // only learns which credential the authenticator picked AFTER get() — so it
  // rides on the assertion instead (canonical_payload.webauthn is just the marker
  // {}). There the binding is the challenge check above (the assertion is signed
  // over THIS payload's hash) plus the assertion-signature check; the credential
  // id is reported, not cross-checked against the payload.
  const committedCredId = ev.canonical_payload && ev.canonical_payload.webauthn
    && ev.canonical_payload.webauthn.credential_id;
  if (committedCredId && wa.credential_id !== committedCredId) {
    return { ok: false, detail: "passkey assertion credential_id does not match the signed payload's webauthn.credential_id" };
  }
  return {
    ok: true,
    detail: `the passkey holder authorised this exact payload (origin ${clientData.origin}); the credential's public key shown here is the server-verified record — the trust anchor for a passkey signer is the FreeSign-issued CMS, not this standalone re-check`,
  };
}

// -----------------------------------------------------------------------------
// ASN.1 DER reader.
// -----------------------------------------------------------------------------

function readLength(buf, off) {
  const first = buf[off];
  if (first < 0x80) return { length: first, headerLen: 1, indefinite: false };
  // BER indefinite-length form: length byte = 0x80. The content runs until
  // an end-of-contents marker (00 00). Common in some CMS emitters; PAdES
  // signatures from a few production vendors arrive in BER form.
  if (first === 0x80) return { length: -1, headerLen: 1, indefinite: true };
  const n = first & 0x7f;
  if (n === 0 || n > 4) throw new Error("unsupported ASN.1 length");
  let len = 0;
  for (let i = 0; i < n; i += 1) len = len * 256 + buf[off + 1 + i];
  return { length: len, headerLen: 1 + n, indefinite: false };
}

function readTlv(buf, off) {
  if (off >= buf.length) throw new Error("readTlv past end");
  const tag = buf[off];
  const { length, headerLen, indefinite } = readLength(buf, off + 1);
  const start = off + 1 + headerLen;
  if (indefinite) {
    // Walk children until we hit an end-of-contents marker (tag 0x00, len 0x00).
    let cursor = start;
    while (cursor + 1 < buf.length) {
      if (buf[cursor] === 0x00 && buf[cursor + 1] === 0x00) {
        return { tag, start, end: cursor, contentLen: cursor - start, headerLen: 1 + headerLen, indefinite: true, eocEnd: cursor + 2 };
      }
      const inner = readTlv(buf, cursor);
      cursor = inner.indefinite ? inner.eocEnd : inner.end;
    }
    throw new Error("BER indefinite-length value missing EOC marker");
  }
  return { tag, start, end: start + length, contentLen: length, headerLen: 1 + headerLen, indefinite: false };
}

function tlvSlice(buf, off) {
  const t = readTlv(buf, off);
  return buf.slice(off, t.end);
}

function decodeOid(buf, start, end) {
  if (start >= end) throw new Error("empty OID");
  const first = buf[start];
  const parts = [Math.floor(first / 40), first % 40];
  let val = 0;
  for (let i = start + 1; i < end; i += 1) {
    val = val * 128 + (buf[i] & 0x7f);
    if ((buf[i] & 0x80) === 0) {
      parts.push(val);
      val = 0;
    }
  }
  return parts.join(".");
}

function decodeInteger(buf, start, end) {
  // Returns BigInt for arbitrary precision.
  let n = 0n;
  for (let i = start; i < end; i += 1) n = (n << 8n) | BigInt(buf[i]);
  return n;
}

export function decodeTime(buf, tlv) {
  const s = new TextDecoder().decode(buf.slice(tlv.start, tlv.end));
  if (tlv.tag === 0x17) {
    // UTCTime YYMMDDHHMMSSZ
    const m = s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/);
    if (!m) throw new Error("invalid UTCTime " + s);
    const yy = parseInt(m[1], 10);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return new Date(Date.UTC(year, +m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
  }
  if (tlv.tag === 0x18) {
    // GeneralizedTime YYYYMMDDHHMMSS[.fraction]Z. RFC 3161 genTime is
    // GeneralizedTime and X.690 allows a fractional-seconds element (the
    // separator is "." in DER; "," shows up in some BER encoders).
    const m = s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:[.,](\d+))?Z$/);
    if (!m) throw new Error("invalid GeneralizedTime " + s);
    const fraction = m[7] ? Number("0." + m[7]) : 0;
    const ms = Number.isFinite(fraction) ? Math.round(fraction * 1000) : 0;
    return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6], ms));
  }
  throw new Error("not a time tag 0x" + tlv.tag.toString(16));
}

function childrenOf(buf, tlv) {
  const out = [];
  let cur = tlv.start;
  while (cur < tlv.end) {
    const t = readTlv(buf, cur);
    out.push(t);
    // For BER indefinite-length children, t.end is the offset of the EOC
    // marker (00 00) — we must advance PAST it (eocEnd) before reading the
    // next sibling. Without this, the next iteration reads the EOC bytes
    // as an empty TLV and indexes get shifted (parseCms then reports
    // "expected signerInfos SET" because position 4 holds an EOC, not the
    // SET). Bug surfaced on Docuten-emitted PDFs.
    cur = t.indefinite ? t.eocEnd : t.end;
  }
  return out;
}

// -----------------------------------------------------------------------------
// X.509 certificate parser — extracts what we need for verification + display.
// -----------------------------------------------------------------------------

// Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE, extnValue }
function extensionIsCritical(buf, extKids) {
  for (const kid of extKids) {
    if (kid.tag === 0x01) return buf[kid.start] !== 0x00;
  }
  return false;
}

// RFC 3161 §2.3: the TSA certificate's extendedKeyUsage contains only
// id-kp-timeStamping and the extension is critical. Anything else means this
// certificate is not a time-stamping certificate.
function assertTsaTimeStampingEku(cert) {
  const eku = cert && cert.extendedKeyUsage;
  if (!eku || eku.duplicate) {
    throw new Error("TSA certificate must contain exactly one extendedKeyUsage extension with id-kp-timeStamping (RFC 3161 §2.3)");
  }
  if (!eku.critical) {
    throw new Error("TSA certificate extendedKeyUsage must be critical (RFC 3161 §2.3)");
  }
  const onlyTimeStamping = eku.purposes.length === 1 && eku.purposes[0] === OID.idKpTimeStamping;
  if (!onlyTimeStamping) {
    throw new Error("TSA certificate extendedKeyUsage must contain only id-kp-timeStamping (1.3.6.1.5.5.7.3.8) (RFC 3161 §2.3)");
  }
}

function parseCertificate(certDer) {
  const top = readTlv(certDer, 0);
  if (top.tag !== 0x30) throw new Error("Certificate not SEQUENCE");
  // Top-level Certificate SEQUENCE has three children: tbsCertificate,
  // signatureAlgorithm, signatureValue. To verify the cert signature later we
  // need the tbsCertificate DER bytes (slice INCLUDING tag+length, since that
  // is what the issuer signed) and the cert-level signature bytes.
  const tbs = readTlv(certDer, top.start);
  if (tbs.tag !== 0x30) throw new Error("tbsCertificate not SEQUENCE");
  const tbsBytes = certDer.slice(tbs.start - tbs.headerLen, tbs.end);
  const certSigAlgTlv = readTlv(certDer, tbs.end);
  const certSigAlgKids = childrenOf(certDer, certSigAlgTlv);
  const certSigAlgOid = decodeOid(certDer, certSigAlgKids[0].start, certSigAlgKids[0].end);
  // For RSA-PSS the parameters carry RSASSA-PSS-params. Plain RSA / ECDSA
  // / Ed25519 / Ed448 cert sigs have absent or NULL parameters.
  const certSigAlgParamsTlv = certSigAlgKids[1] || null;
  const certSigBitTlv = readTlv(certDer, certSigAlgTlv.end);
  if (certSigBitTlv.tag !== 0x03) throw new Error("Certificate signatureValue not BIT STRING");
  // BIT STRING content starts with a single byte of unused-bits count (always 0
  // for cert signatures), followed by the raw signature bytes.
  const certSigBytes = certDer.slice(certSigBitTlv.start + 1, certSigBitTlv.end);

  let cursor = tbs.start;
  let version = 0;
  // Optional [0] EXPLICIT version
  if (certDer[cursor] === 0xa0) {
    const wrap = readTlv(certDer, cursor);
    const inner = readTlv(certDer, wrap.start);
    version = Number(decodeInteger(certDer, inner.start, inner.end));
    cursor = wrap.end;
  }
  // serialNumber INTEGER
  const serialTlv = readTlv(certDer, cursor);
  const serialHex = toHex(certDer.slice(serialTlv.start, serialTlv.end));
  cursor = serialTlv.end;
  // signature AlgorithmIdentifier (skip — same OID as top-level signatureAlgorithm)
  const sigAlgTlv = readTlv(certDer, cursor);
  cursor = sigAlgTlv.end;
  // issuer Name
  const issuerTlv = readTlv(certDer, cursor);
  const issuerDer = certDer.slice(cursor, issuerTlv.end);
  const issuerString = dnToString(certDer, issuerTlv);
  cursor = issuerTlv.end;
  // validity SEQUENCE { notBefore, notAfter }
  const validityTlv = readTlv(certDer, cursor);
  const validityKids = childrenOf(certDer, validityTlv);
  const notBefore = decodeTime(certDer, validityKids[0]);
  const notAfter = decodeTime(certDer, validityKids[1]);
  cursor = validityTlv.end;
  // subject Name
  const subjectTlv = readTlv(certDer, cursor);
  const subjectDer = certDer.slice(cursor, subjectTlv.end);
  const subjectString = dnToString(certDer, subjectTlv);
  const subjectCn = extractRdnValue(certDer, subjectTlv, OID.commonName);
  cursor = subjectTlv.end;
  // subjectPublicKeyInfo SEQUENCE { AlgId, BIT STRING }
  const spkiTlv = readTlv(certDer, cursor);
  const spkiDer = certDer.slice(cursor, spkiTlv.end);
  cursor = spkiTlv.end;

  // Walk remaining for extensions [3] EXPLICIT
  let san = null;
  let ski = null;
  let basicConstraintsCa = false;
  let keyUsageKeyCertSign = false;
  let extendedKeyUsage = null;
  while (cursor < tbs.end) {
    const t = readTlv(certDer, cursor);
    if (t.tag === 0xa3) {
      const extsTlv = readTlv(certDer, t.start);
      const extList = childrenOf(certDer, extsTlv);
      for (const ext of extList) {
        const extKids = childrenOf(certDer, ext);
        const extOid = decodeOid(certDer, extKids[0].start, extKids[0].end);
        // skip critical BOOLEAN if present
        let valTlv = extKids[extKids.length - 1];
        if (extOid === OID.subjectAltName) {
          // valTlv is OCTET STRING wrapping SEQUENCE of GeneralName.
          // OCTET STRING content IS the SEQUENCE TLV — read it once, then walk children.
          const sanSeq = readTlv(certDer, valTlv.start);
          const sanKids = childrenOf(certDer, sanSeq);
          for (const gn of sanKids) {
            // rfc822Name = [1] IMPLICIT IA5String
            if (gn.tag === 0x81) {
              san = new TextDecoder().decode(certDer.slice(gn.start, gn.end));
              break;
            }
          }
        } else if (extOid === OID.subjectKeyIdentifier) {
          // SubjectKeyIdentifier ::= KeyIdentifier (OCTET STRING).
          // extnValue is OCTET STRING containing OCTET STRING(keyId).
          const inner = readTlv(certDer, valTlv.start);
          ski = certDer.slice(inner.start, inner.end);
        } else if (extOid === "2.5.29.19") {
          // basicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }
          // extnValue is OCTET STRING wrapping the SEQUENCE.
          const inner = readTlv(certDer, valTlv.start);
          if (inner.tag === 0x30) {
            const bcKids = childrenOf(certDer, inner);
            for (const k of bcKids) {
              if (k.tag === 0x01) basicConstraintsCa = certDer[k.start] === 0xff;
            }
          }
        } else if (extOid === OID.extendedKeyUsage) {
          // ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId.
          // RFC 3161 §2.3: a TSA cert has exactly one of these extensions,
          // it is critical, and its only purpose is id-kp-timeStamping.
          const critical = extensionIsCritical(certDer, extKids);
          const inner = readTlv(certDer, valTlv.start);
          const purposes = [];
          if (inner.tag === 0x30) {
            for (const purpose of childrenOf(certDer, inner)) {
              if (purpose.tag === 0x06) purposes.push(decodeOid(certDer, purpose.start, purpose.end));
            }
          }
          if (extendedKeyUsage) {
            extendedKeyUsage = { critical, purposes, duplicate: true };
          } else {
            extendedKeyUsage = { critical, purposes, duplicate: false };
          }
        } else if (extOid === "2.5.29.15") {
          // keyUsage ::= BIT STRING. extnValue is OCTET STRING wrapping BIT STRING.
          // Bit assignments (RFC 5280 §4.2.1.3, big-endian):
          //   0: digitalSignature, 1: nonRepudiation, 2: keyEncipherment,
          //   3: dataEncipherment, 4: keyAgreement, 5: keyCertSign,
          //   6: cRLSign, 7: encipherOnly, 8: decipherOnly
          const inner = readTlv(certDer, valTlv.start);
          if (inner.tag === 0x03 && inner.contentLen >= 2) {
            // First byte of BIT STRING content = unused-bits count; remaining = bits.
            const bits = certDer[inner.start + 1] || 0;
            keyUsageKeyCertSign = (bits & (1 << (7 - 5))) !== 0; // bit 5
          }
        }
      }
    }
    cursor = t.end;
  }

  return {
    der: certDer,
    version,
    serialHex,
    issuerDer,
    issuerString,
    subjectDer,
    subjectString,
    subjectCn,
    spkiDer,
    notBefore,
    notAfter,
    rfc822Name: san,
    ski,
    basicConstraintsCa,
    keyUsageKeyCertSign,
    extendedKeyUsage,
    // Bytes + algorithm needed to verify the cert's own signature against an
    // issuer's public key (used by verifyCertSignature in the chain check).
    tbsBytes,
    certSigAlgOid,
    certSigAlgParamsTlv,
    certSigAlgParamsBuf: certSigAlgParamsTlv ? certDer : null,
    certSigBytes,
  };
}

// The legacy freesign_verified_seal variant (/platform-seal route) used ONE
// shared, self-signed platform certificate — an organisational e-seal, CN
// "(Free)Sign Platform Seal", O "free-sign.com", and no rfc822Name SAN. Those
// subject/SAN fields are attacker-controlled in an arbitrary embedded CMS, so
// they are only safe as a compatibility hint for the legacy self-signed seal.
// Never use subject text alone to grant FreeSign platform-seal trust or to skip
// evidence-record signer-name binding for CA-issued leaves: a malicious CMS can
// embed its own CA and issue a spoofed "FreeSign Platform Seal" certificate.
function looksLikePlatformSeal(leaf) {
  if (!leaf) return false;
  if (!bytesEq(leaf.issuerDer, leaf.subjectDer)) return false;
  const cn = String(leaf.subjectCn || "");
  const subject = String(leaf.subjectString || "").toLowerCase();
  return /platform seal/i.test(cn)
    && subject.includes("free-sign.com")
    && !leaf.rfc822Name;
}

// Universal helper: given the SignerInfo signature bytes + the data the
// signer signed + verify params + SPKI info, return {alg, sig, data} ready
// for crypto.subtle.verify. This unifies the RSA/ECDSA/RSA-PSS/Ed25519/Ed448
// dispatch (issue #23, #24).
function buildVerifyInput(signatureBytes, dataBytes, verifyParams, spkiInfo) {
  if (verifyParams.kind === "ECDSA") {
    return {
      alg: { name: "ECDSA", hash: verifyParams.hashName },
      sig: ecdsaDerToP1363(signatureBytes, spkiInfo.scalarBytes),
      data: dataBytes,
    };
  }
  if (verifyParams.kind === "RSA") {
    return { alg: { name: "RSASSA-PKCS1-v1_5" }, sig: signatureBytes, data: dataBytes };
  }
  if (verifyParams.kind === "RSA-PSS") {
    return {
      alg: { name: "RSA-PSS", saltLength: verifyParams.saltLength },
      sig: signatureBytes,
      data: dataBytes,
    };
  }
  if (verifyParams.kind === "Ed25519" || verifyParams.kind === "Ed448") {
    return { alg: { name: verifyParams.kind }, sig: signatureBytes, data: dataBytes };
  }
  if (verifyParams.kind === "ML-DSA") {
    return { alg: { name: "ML-DSA" }, sig: signatureBytes, data: dataBytes };
  }
  throw new Error("buildVerifyInput: unknown kind " + verifyParams.kind);
}

// crypto.subtle.verify, plus the one algorithm WebCrypto can't do. Every
// signature check in this file goes through here so ML-DSA support lands in
// the SignerInfo path, the nested-CMS (TST) path and the certificate-chain
// path at once, with identical semantics.
async function verifyDetached(pubKey, verifyInput) {
  if (pubKey && pubKey.__mlDsaOid) {
    const impl = await getMlDsa(pubKey.__mlDsaOid);
    if (verifyInput.sig.length !== impl.sigBytes) {
      throw new Error(`${impl.label} signature must be ${impl.sigBytes} bytes, got ${verifyInput.sig.length}`);
    }
    return impl.verify(verifyInput.sig, verifyInput.data, pubKey.rawPublicKey);
  }
  return crypto.subtle.verify(verifyInput.alg, pubKey, verifyInput.sig, verifyInput.data);
}

function describeAlg(verifyParams, spkiInfo) {
  if (verifyParams.kind === "ECDSA") return `ECDSA ${spkiInfo.curveName} + ${verifyParams.hashName}`;
  if (verifyParams.kind === "RSA") return `RSA PKCS#1 v1.5 + ${verifyParams.hashName}`;
  if (verifyParams.kind === "RSA-PSS") return `RSA-PSS + ${verifyParams.hashName} (salt ${verifyParams.saltLength}B)`;
  if (verifyParams.kind === "Ed25519") return "Ed25519";
  if (verifyParams.kind === "Ed448") return "Ed448";
  if (verifyParams.kind === "ML-DSA") {
    return (ML_DSA_INFO[verifyParams.mlDsaOid] || {}).label || "ML-DSA";
  }
  return verifyParams.kind;
}

// Map a known signatureAlgorithm OID to a friendly label even when the
// verifier doesn't fully support it. Used for the summary fallback so users
// see "RSA-PSS / Ed25519 / SHA-1-with-RSA" instead of a bare dotted OID.
function sigAlgFriendlyName(oid) {
  const map = {
    [OID.ecdsaWithSha256]: "ECDSA + SHA-256",
    [OID.ecdsaWithSha384]: "ECDSA + SHA-384",
    [OID.ecdsaWithSha512]: "ECDSA + SHA-512",
    [OID.sha256WithRsa]:   "RSA PKCS#1 v1.5 + SHA-256",
    [OID.sha384WithRsa]:   "RSA PKCS#1 v1.5 + SHA-384",
    [OID.sha512WithRsa]:   "RSA PKCS#1 v1.5 + SHA-512",
    [OID.sha1WithRsa]:     "RSA PKCS#1 v1.5 + SHA-1 (weak — rejected)",
    [OID.rsaEncryption]:   "RSA (digest from SignerInfo.digestAlgorithm)",
    [OID.rsassaPss]:       "RSA-PSS",
    [OID.ed25519]:         "Ed25519",
    [OID.ed448]:           "Ed448",
    [OID.mlDsa44]:         "ML-DSA-44 (FIPS 204, post-quantum)",
    [OID.mlDsa65]:         "ML-DSA-65 (FIPS 204, post-quantum)",
    [OID.mlDsa87]:         "ML-DSA-87 (FIPS 204, post-quantum)",
  };
  return map[oid] || "unknown algorithm";
}

// Verify a nested CMS SignedData's SignerInfo signature against its own
// embedded signer cert. Used by the TST check: the TimeStampToken is itself a
// CMS whose SignerInfo authenticates the encapsulated TSTInfo. Certificate
// validity and the timestamp-only purpose are checked at genTime.
async function verifyInnerCmsSignature(innerCms, eContentBytes, genTime, documentTimestamp) {
  const inSi = innerCms.signerInfo;
  if (!inSi.signedAttrsAsHashed) {
    return { ok: false, detail: "inner CMS has no SignedAttributes" };
  }
  // Locate the signer cert by sid (same logic as outer verifySignature).
  let signerCert = null;
  if (inSi.sidIssuerDer && inSi.sidSerialHex) {
    signerCert = innerCms.certs.find((c) =>
      bytesEq(c.issuerDer, inSi.sidIssuerDer)
      && normalizeSerialHex(c.serialHex) === normalizeSerialHex(inSi.sidSerialHex)
    ) || null;
  } else if (inSi.sidSki) {
    signerCert = innerCms.certs.find((c) => c.ski && bytesEq(c.ski, inSi.sidSki)) || null;
  }
  if (!signerCert) return { ok: false, detail: "could not match inner SignerInfo sid to any embedded cert" };
  assertTsaTimeStampingEku(signerCert);
  if (signerCert.basicConstraintsCa || genTime < signerCert.notBefore || genTime > signerCert.notAfter) {
    const kind = documentTimestamp ? "document timestamp" : "timestamp";
    throw new Error(`TSA cert not valid at ${kind} genTime ${genTime.toISOString()}`);
  }
  const singleAttr = (oid, tag) => {
    const matches = inSi.signedAttrs.filter((attr) => attr.oid === oid);
    const attr = matches[0];
    if (matches.length !== 1 || attr.valueCount !== 1 || attr.valueTlv?.tag !== tag) {
      throw new Error("Missing or ambiguous timestamp signed attribute " + oid);
    }
    return attr;
  };
  const ctAttr = singleAttr(OID.contentTypeAttr, 0x06);
  if (innerCms.encapContentTypeOid !== OID.idCtTstInfo
      || decodeOid(ctAttr.buf, ctAttr.valueTlv.start, ctAttr.valueTlv.end) !== OID.idCtTstInfo) {
    throw new Error("Timestamp CMS contentType must be id-ct-TSTInfo");
  }
  const mdAttr = singleAttr(OID.messageDigestAttr, 0x04);
  let innerVerifyParams;
  try {
    innerVerifyParams = pickVerifyParams({
      sigAlgOid: inSi.sigAlgOid,
      digestOid: inSi.digestAlgOid,
      sigAlgParams: inSi.sigAlgParamsTlv ? { paramsBuf: inSi.sigAlgParamsBuf, paramsTlv: inSi.sigAlgParamsTlv } : null,
    });
  } catch (e) {
    return { ok: false, detail: "unsupported inner sigAlg: " + e.message };
  }
  const innerSpkiInfo = parseSpki(signerCert.spkiDer);
  const innerPubKey = await importPublicKey(signerCert.spkiDer, innerSpkiInfo, innerVerifyParams);
  const v = buildVerifyInput(inSi.signatureBytes, inSi.signedAttrsAsHashed, innerVerifyParams, innerSpkiInfo);
  let sigOk = await verifyDetached(innerPubKey, v);
  if (!sigOk && innerVerifyParams.kind === "RSA") {
    sigOk = await rsaPkcs1V15LooseVerify(signerCert.spkiDer, inSi.signatureBytes, inSi.signedAttrsAsHashed, innerVerifyParams.hashName);
  }
  if (!sigOk) return { ok: false, detail: `${describeAlg(innerVerifyParams, innerSpkiInfo)} signature did not verify against signer cert SPKI`, signerCert };
  // Cross-check the inner messageDigest attr against digest of eContent
  // (TSTInfo, embedded as OCTET STRING under [0] EXPLICIT in encapContentInfo).
  const mdHashName = DIGEST_INFO[inSi.digestAlgOid]?.name;
  if (!mdHashName || !bytesEq(mdAttr.valueBytes, await digestBytes(mdHashName, eContentBytes))) {
    return { ok: false, detail: "inner messageDigest attr does not match digest of eContent", signerCert };
  }
  let certBound = false;
  for (const [oid, defaultHash] of [[OID.signingCertificate, "SHA-1"], [OID.signingCertificateV2, "SHA-256"]]) {
    if (!findAttr(inSi.signedAttrs, oid)) continue;
    const attr = singleAttr(oid, 0x30);
    const certs = childrenOf(attr.buf, attr.valueTlv)[0];
    const ess = childrenOf(attr.buf, certs)[0];
    const fields = childrenOf(attr.buf, ess);
    let hashName = defaultHash;
    if (oid === OID.signingCertificateV2 && fields[0]?.tag === 0x30) {
      const algOid = childrenOf(attr.buf, fields.shift())[0];
      hashName = DIGEST_INFO[decodeOid(attr.buf, algOid.start, algOid.end)]?.name;
    }
    if (!hashName || fields[0]?.tag !== 0x04
        || !bytesEq(attr.buf.subarray(fields[0].start, fields[0].end), await digestBytes(hashName, signerCert.der))) {
      throw new Error("Timestamp signingCertificate attribute does not match its signer");
    }
    certBound = true;
  }
  return { ok: true, detail: `${describeAlg(innerVerifyParams, innerSpkiInfo)} verified against ${signerCert.subjectString}`, signerCert, certBound };
}

// Exact fingerprints of trusted timestamp-only issuing CAs. The Sectigo R41
// certificate is published in responses from its HTTPS RFC 3161 endpoint.
// DigiCert pins retain trust for historical FreeSign timestamps.
const TSA_ISSUER_PINS = [
  "38b52fe70bdde4ecf34d77498d7cbfe48efd83294dca04de01868f7735d2db79",
  "ca0b1554ecd901ea19dcad8749e9f2648c8d6dfcea1add9d2c2109415bb82ccd",
  "281734d4592d1291d27190709cb510b07e22c405d5e0d6119b70e73589f98acf",
  // AlfaSign CA Qualified — EU-qualified TSA (eIDAS Art. 42, EU Trusted List).
  "6483f01d5503f688f24ce33e3e1a10d419404e3dfee6f6bfff6ec123b0224088",
];
// Pinned issuers whose timestamps are EU-qualified; the tst detail names them.
export const QUALIFIED_TSA_ISSUERS = new Map([
  ["6483f01d5503f688f24ce33e3e1a10d419404e3dfee6f6bfff6ec123b0224088", "EU-qualified timestamp (AlfaSign, EU Trusted List)"],
]);

export async function verifyTimestampCms(der, { pinnedIssuers = TSA_ISSUER_PINS, documentTimestamp = false, request } = {}) {
  const { eContent, ...info } = extractTstInfo(der);
  if (request) assertTimestampRequestBinding(info, request.imprint, request.nonceBytes);
  const cms = parseCms(der);
  if (!cms.singleSigner) throw new Error("Timestamp CMS must contain exactly one SignerInfo");
  const check = await verifyInnerCmsSignature(cms, eContent, info.genTime, documentTimestamp);
  if (!check.ok) throw new Error(check.detail);
  const signer = check.signerCert;
  for (const issuer of cms.certs) {
    if (!check.certBound || issuer === signer || !bytesEq(signer.issuerDer, issuer.subjectDer)) continue;
    const issuerSha256 = toHex(await sha256(issuer.der));
    if (!pinnedIssuers.includes(issuerSha256)) continue;
    if (!issuer.basicConstraintsCa || !issuer.keyUsageKeyCertSign
        || info.genTime < issuer.notBefore || info.genTime > issuer.notAfter) continue;
    if ((await verifyCertSignature(signer, issuer)).ok) {
      return { ...info, ...check, trusted: true, qualifiedLabel: QUALIFIED_TSA_ISSUERS.get(issuerSha256) || null };
    }
  }
  return { ...info, ...check, trusted: false };
}

// Strip a leading 0x00 sign byte (DER INTEGER encoding pads positive integers
// when the high bit of the magnitude is set). Used for normalizing serial
// numbers before comparing two encodings of the same number — issue #10.
function normalizeSerialHex(hexStr) {
  let s = String(hexStr).toLowerCase();
  while (s.length > 2 && s.startsWith("00")) s = s.slice(2);
  return s;
}

// Verify the cryptographic signature on `child` against `parent`'s public key.
// Returns {ok, detail}. Uses the same dispatch path as the SignerInfo verify —
// supports RSA PKCS#1 v1.5 and ECDSA P-256/P-384/P-521, SHA-256/384/512.
async function verifyCertSignature(child, parent) {
  let verifyParams;
  try {
    verifyParams = pickVerifyParams({
      sigAlgOid: child.certSigAlgOid,
      digestOid: null,
      sigAlgParams: child.certSigAlgParamsTlv ? { paramsBuf: child.certSigAlgParamsBuf, paramsTlv: child.certSigAlgParamsTlv } : null,
    });
  } catch (e) {
    return { ok: false, detail: `unsupported cert sigAlg ${child.certSigAlgOid}: ${e.message}` };
  }
  const spkiInfo = parseSpki(parent.spkiDer);
  const need = verifyParams.kind === "RSA-PSS" ? "RSA" : verifyParams.kind;
  if (spkiInfo.kind !== need) {
    return { ok: false, detail: `cert sigAlg ${verifyParams.kind} but issuer key ${spkiInfo.kind}` };
  }
  const pubKey = await importPublicKey(parent.spkiDer, spkiInfo, verifyParams);
  const v = buildVerifyInput(child.certSigBytes, child.tbsBytes, verifyParams, spkiInfo);
  let ok = await verifyDetached(pubKey, v);
  if (!ok && verifyParams.kind === "RSA") {
    // Same loose-DigestInfo fallback as the SignerInfo path — some legacy
    // CA cert signatures omit the NULL parameter in the DigestInfo too.
    ok = await rsaPkcs1V15LooseVerify(parent.spkiDer, child.certSigBytes, child.tbsBytes, verifyParams.hashName);
  }
  return { ok, detail: ok ? `${describeAlg(verifyParams, spkiInfo)} on TBSCertificate verifies against parent SPKI` : "cert signature did not verify against parent SPKI" };
}

function dnToString(buf, tlv) {
  // Distinguished Name = SEQUENCE OF RDN (SET OF AttributeTypeAndValue)
  const parts = [];
  for (const rdn of childrenOf(buf, tlv)) {
    for (const atv of childrenOf(buf, rdn)) {
      const atvKids = childrenOf(buf, atv);
      const oid = decodeOid(buf, atvKids[0].start, atvKids[0].end);
      const val = atvKids[1];
      const text = new TextDecoder().decode(buf.slice(val.start, val.end));
      const label = oid === OID.commonName ? "CN" : oid === OID.organization ? "O" : oid === OID.country ? "C" : oid;
      parts.push(`${label}=${text}`);
    }
  }
  return parts.join(", ");
}

function extractRdnValue(buf, tlv, wantedOid) {
  for (const rdn of childrenOf(buf, tlv)) {
    for (const atv of childrenOf(buf, rdn)) {
      const atvKids = childrenOf(buf, atv);
      const oid = decodeOid(buf, atvKids[0].start, atvKids[0].end);
      if (oid === wantedOid) {
        return new TextDecoder().decode(buf.slice(atvKids[1].start, atvKids[1].end));
      }
    }
  }
  return null;
}

// -----------------------------------------------------------------------------
// CMS SignedData parser.
// -----------------------------------------------------------------------------

function parseCms(cmsDer) {
  const contentInfo = readTlv(cmsDer, 0);
  if (contentInfo.tag !== 0x30) throw new Error("ContentInfo not SEQUENCE");
  const ciKids = childrenOf(cmsDer, contentInfo);
  const ctOid = decodeOid(cmsDer, ciKids[0].start, ciKids[0].end);
  if (ctOid !== OID.cmsSignedData) throw new Error("Not signed-data (got OID " + ctOid + ")");
  if (ciKids[1].tag !== 0xa0) throw new Error("expected [0] EXPLICIT content");
  const sdTlv = readTlv(cmsDer, ciKids[1].start);
  const sdKids = childrenOf(cmsDer, sdTlv);

  // SignedData: version, digestAlgorithms (SET), encapContentInfo, [0] certs?, [1] crls?, signerInfos (SET)
  let idx = 0;
  const version = Number(decodeInteger(cmsDer, sdKids[idx].start, sdKids[idx].end));
  idx += 1;
  // digestAlgorithms
  idx += 1;
  // encapContentInfo SEQUENCE { eContentType OID, [0] EXPLICIT eContent? }
  const encapKids = childrenOf(cmsDer, sdKids[idx]);
  const encapContentTypeOid = decodeOid(cmsDer, encapKids[0].start, encapKids[0].end);
  idx += 1;
  // Optional [0] IMPLICIT certs
  const certs = [];
  if (sdKids[idx]?.tag === 0xa0) {
    let cur = sdKids[idx].start;
    while (cur < sdKids[idx].end) {
      const certTlv = readTlv(cmsDer, cur);
      const certDer = cmsDer.slice(cur, certTlv.end);
      certs.push(parseCertificate(certDer));
      cur = certTlv.end;
    }
    idx += 1;
  }
  // Optional [1] IMPLICIT crls (skip)
  if (sdKids[idx]?.tag === 0xa1) idx += 1;
  // signerInfos SET
  const signerInfosTlv = sdKids[idx];
  if (signerInfosTlv?.tag !== 0x31) throw new Error("expected signerInfos SET");
  if (idx !== sdKids.length - 1) throw new Error("unexpected fields after signerInfos");
  const signerInfoTlv = readTlv(cmsDer, signerInfosTlv.start);
  const signerInfo = parseSignerInfo(cmsDer, signerInfoTlv);

  const singleSigner = (signerInfoTlv.eocEnd ?? signerInfoTlv.end) === signerInfosTlv.end;
  return { version, certs, signerInfo, encapContentTypeOid, singleSigner };
}

// ESSCertIDv2 ::= SEQUENCE {
//   hashAlgorithm AlgorithmIdentifier DEFAULT id-sha256,
//   certHash OCTET STRING,
//   issuerSerial IssuerSerial OPTIONAL }
// SigningCertificateV2 ::= SEQUENCE {
//   certs SEQUENCE OF ESSCertIDv2,
//   policies SEQUENCE OF PolicyInformation OPTIONAL }
// The OUTER attribute value here is the SigningCertificateV2 SEQUENCE; we
// pull the first ESSCertIDv2's certHash bytes for comparison against
// SHA-256(leafDer).
function extractEssCertIdV2Hash(buf, scv2ValueTlv) {
  if (scv2ValueTlv.tag !== 0x30) return null;
  const scv2Kids = childrenOf(buf, scv2ValueTlv);
  if (!scv2Kids[0] || scv2Kids[0].tag !== 0x30) return null;
  const certsSeqKids = childrenOf(buf, scv2Kids[0]);
  if (!certsSeqKids[0]) return null;
  const essKids = childrenOf(buf, certsSeqKids[0]);
  if (!essKids.length) return null;
  // First child is either hashAlgorithm SEQUENCE (when present) or OCTET STRING
  // certHash (when hashAlgorithm defaulted to id-sha256 and is omitted).
  for (const kid of essKids) {
    if (kid.tag === 0x04) return buf.slice(kid.start, kid.end);
  }
  return null;
}

function parseSignerInfo(buf, siTlv) {
  const kids = childrenOf(buf, siTlv);
  let idx = 0;
  const siVersion = Number(decodeInteger(buf, kids[idx].start, kids[idx].end));
  idx += 1;
  // sid: either IssuerAndSerialNumber SEQUENCE (v1, tag 0x30) or
  //      [0] IMPLICIT SubjectKeyIdentifier OCTET STRING (v3, tag 0x80).
  const sidTlv = kids[idx];
  let sidIssuerDer = null;
  let sidSerialHex = null;
  let sidSki = null;
  if (sidTlv.tag === 0x30) {
    const sidKids = childrenOf(buf, sidTlv);
    sidIssuerDer = buf.slice(sidKids[0].start - sidKids[0].headerLen, sidKids[0].end);
    sidSerialHex = toHex(buf.slice(sidKids[1].start, sidKids[1].end));
  } else if (sidTlv.tag === 0x80) {
    // [0] IMPLICIT OCTET STRING — content is the SKI bytes directly.
    sidSki = buf.slice(sidTlv.start, sidTlv.end);
  } else {
    throw new Error("unsupported SignerInfo sid tag 0x" + sidTlv.tag.toString(16));
  }
  idx += 1;
  // digestAlgorithm AlgorithmIdentifier — extract OID, not just skip.
  const digAlgTlv = kids[idx];
  const digAlgKids = childrenOf(buf, digAlgTlv);
  const digestAlgOid = decodeOid(buf, digAlgKids[0].start, digAlgKids[0].end);
  idx += 1;
  // signedAttrs [0] IMPLICIT  (optional but always present in our flow)
  let signedAttrsAsHashed = null;
  let signedAttrs = null;
  if (kids[idx].tag === 0xa0) {
    const ctTlv = kids[idx];
    const lengthOctets = buf.slice(ctTlv.start - ctTlv.headerLen + 1, ctTlv.start);
    const content = buf.slice(ctTlv.start, ctTlv.end);
    signedAttrsAsHashed = new Uint8Array(1 + lengthOctets.length + content.length);
    signedAttrsAsHashed[0] = 0x31;
    signedAttrsAsHashed.set(lengthOctets, 1);
    signedAttrsAsHashed.set(content, 1 + lengthOctets.length);
    signedAttrs = parseAttributeSet(buf, ctTlv);
    idx += 1;
  }
  // signatureAlgorithm AlgorithmIdentifier { OID, parameters ANY DEFINED BY OID OPTIONAL }
  // For RSA-PSS the parameters carry RSASSA-PSS-params (hash, MGF1, saltLength).
  // For ECDSA / Ed25519 / RSA PKCS#1 v1.5 the parameters are absent or NULL.
  const sigAlgTlv = kids[idx];
  const sigAlgKids = childrenOf(buf, sigAlgTlv);
  const sigAlgOid = decodeOid(buf, sigAlgKids[0].start, sigAlgKids[0].end);
  const sigAlgParamsTlv = sigAlgKids[1] || null;
  const sigAlgParamsBuf = sigAlgParamsTlv ? buf : null;
  idx += 1;
  // signature OCTET STRING
  const sigTlv = kids[idx];
  const signatureBytes = buf.slice(sigTlv.start, sigTlv.end);
  idx += 1;
  // unsignedAttrs [1] IMPLICIT (optional)
  let unsignedAttrs = null;
  if (idx < kids.length && kids[idx].tag === 0xa1) {
    unsignedAttrs = parseAttributeSet(buf, kids[idx]);
  }

  return {
    version: siVersion,
    sidIssuerDer,
    sidSerialHex,
    sidSki,
    digestAlgOid,
    signedAttrsAsHashed,
    signedAttrs,
    sigAlgOid,
    sigAlgParamsTlv,
    sigAlgParamsBuf,
    signatureBytes,
    unsignedAttrs,
  };
}

// Parse RSASSA-PSS-params from the SignerInfo sigAlg parameters bytes.
// RSASSA-PSS-params ::= SEQUENCE {
//   hashAlgorithm           [0] HashAlgorithm    DEFAULT sha1Identifier,
//   maskGenAlgorithm        [1] MaskGenAlgorithm DEFAULT mgf1SHA1Identifier,
//   saltLength              [2] INTEGER          DEFAULT 20,
//   trailerField            [3] INTEGER          DEFAULT 1 }
// Per RFC 4055 §3.1 / RFC 5754: for a valid PAdES PSS signature, the
// maskGenAlgorithm MUST be MGF1 and its inner hash MUST equal the
// messageHashAlgorithm. The trailerField MUST be 1 (no other value is
// defined by the spec — WebCrypto silently assumes 1 and ignores the param).
// Defaults are unsafe (SHA-1) so we REQUIRE the hash to be explicitly
// specified and reject SHA-1.
function parseRsaPssParams(buf, paramsTlv) {
  if (!paramsTlv || paramsTlv.tag !== 0x30) {
    throw new Error("RSA-PSS without parameters not supported (SHA-1 default is too weak to accept)");
  }
  const kids = childrenOf(buf, paramsTlv);
  let hashOid = null;
  let mgfHashOid = null;
  let saltLength = 20;
  let trailerField = 1;
  for (const kid of kids) {
    if (kid.tag === 0xa0) {
      // [0] EXPLICIT HashAlgorithm — AlgorithmIdentifier { hash OID, NULL }
      const hashAlgTlv = readTlv(buf, kid.start);
      const hashAlgKids = childrenOf(buf, hashAlgTlv);
      hashOid = decodeOid(buf, hashAlgKids[0].start, hashAlgKids[0].end);
    } else if (kid.tag === 0xa1) {
      // [1] EXPLICIT MaskGenAlgorithm — AlgorithmIdentifier { mgf1 OID, hashAlg AlgorithmIdentifier }
      const mgfTlv = readTlv(buf, kid.start);
      const mgfKids = childrenOf(buf, mgfTlv);
      const mgfOid = decodeOid(buf, mgfKids[0].start, mgfKids[0].end);
      if (mgfOid !== OID.mgf1) {
        throw new Error(`RSA-PSS maskGenAlgorithm must be MGF1 (${OID.mgf1}); got ${mgfOid}`);
      }
      // The MGF1 inner hash is itself an AlgorithmIdentifier — read its OID.
      if (mgfKids[1] && mgfKids[1].tag === 0x30) {
        const innerHashKids = childrenOf(buf, mgfKids[1]);
        mgfHashOid = decodeOid(buf, innerHashKids[0].start, innerHashKids[0].end);
      }
    } else if (kid.tag === 0xa2) {
      // [2] EXPLICIT saltLength INTEGER
      const intTlv = readTlv(buf, kid.start);
      saltLength = Number(decodeInteger(buf, intTlv.start, intTlv.end));
    } else if (kid.tag === 0xa3) {
      // [3] EXPLICIT trailerField INTEGER
      const intTlv = readTlv(buf, kid.start);
      trailerField = Number(decodeInteger(buf, intTlv.start, intTlv.end));
    }
  }
  if (!hashOid) {
    throw new Error("RSA-PSS hashAlgorithm parameter required (default SHA-1 rejected)");
  }
  const hashInfo = DIGEST_INFO[hashOid];
  if (!hashInfo) throw new Error("RSA-PSS uses unsupported hash OID " + hashOid);
  if (mgfHashOid && mgfHashOid !== hashOid) {
    throw new Error(`RSA-PSS MGF1 inner hash (${mgfHashOid}) must equal messageHash (${hashOid}) — RFC 4055 §3.1`);
  }
  if (trailerField !== 1) {
    throw new Error(`RSA-PSS trailerField must be 1; got ${trailerField}`);
  }
  return { hashName: hashInfo.name, hashOid, saltLength };
}

function parseAttributeSet(buf, setTlv) {
  // setTlv is either tag 0x31 (SET) or 0xa0/0xa1 (context-implicit SET).
  // Iterate Attribute = SEQUENCE { OID, SET OF AttributeValue }
  const out = [];
  let cur = setTlv.start;
  while (cur < setTlv.end) {
    const attrTlv = readTlv(buf, cur);
    const attrKids = childrenOf(buf, attrTlv);
    const oid = decodeOid(buf, attrKids[0].start, attrKids[0].end);
    const valuesSet = attrKids[1];
    const valueTlvs = childrenOf(buf, valuesSet);
    out.push({
      oid,
      // Full Attribute encoding — the platform attestation re-encodes the set
      // without itself (see pqAttestationCore).
      raw: buf.slice(cur, attrTlv.indefinite ? attrTlv.eocEnd : attrTlv.end),
      valueCount: valueTlvs.length,
      valueTlv: valueTlvs[0],
      valueBytes: valueTlvs[0] ? buf.slice(valueTlvs[0].start, valueTlvs[0].end) : null,
      valueRawWithHeader: valueTlvs[0] ? buf.slice(valueTlvs[0].start - valueTlvs[0].headerLen, valueTlvs[0].end) : null,
      buf,
    });
    // BER indefinite-length Attribute SEQUENCEs (`30 80 … 00 00`) end at the
    // EOC marker — advance past it (eocEnd), not onto it, or the next
    // iteration reads a phantom 00 00 TLV and shifts every later attribute.
    cur = attrTlv.indefinite ? attrTlv.eocEnd : attrTlv.end;
  }
  return out;
}

function findAttr(attrs, oid) {
  if (!attrs) return null;
  return attrs.find((a) => a.oid === oid) || null;
}

// -----------------------------------------------------------------------------
// ECDSA signature: DER ECDSA-Sig-Value (SEQUENCE { r INTEGER, s INTEGER }) →
// IEEE P1363 raw r||s (64 bytes for P-256), the form WebCrypto expects.
// -----------------------------------------------------------------------------

function ecdsaDerToP1363(derSig, curveBytes = 32) {
  const seq = readTlv(derSig, 0);
  if (seq.tag !== 0x30) throw new Error("ECDSA sig not SEQUENCE");
  const kids = childrenOf(derSig, seq);
  // Strict shape: ECDSA-Sig-Value is exactly two INTEGERs, nothing else
  // (issue #22 from /cr). Reject trailing garbage.
  if (kids.length !== 2) throw new Error("ECDSA sig SEQUENCE must have exactly 2 children, got " + kids.length);
  if (kids[0].tag !== 0x02 || kids[1].tag !== 0x02) throw new Error("ECDSA sig children must be INTEGERs");
  const r = unsignedIntegerBytes(derSig, kids[0]);
  const s = unsignedIntegerBytes(derSig, kids[1]);
  const out = new Uint8Array(curveBytes * 2);
  out.set(leftPad(r, curveBytes), 0);
  out.set(leftPad(s, curveBytes), curveBytes);
  return out;
}

function unsignedIntegerBytes(buf, intTlv) {
  let bytes = buf.slice(intTlv.start, intTlv.end);
  while (bytes.length > 1 && bytes[0] === 0x00) bytes = bytes.slice(1);
  return bytes;
}

function leftPad(bytes, len) {
  if (bytes.length === len) return bytes;
  if (bytes.length > len) throw new Error("integer too large for curve");
  const out = new Uint8Array(len);
  out.set(bytes, len - bytes.length);
  return out;
}

// -----------------------------------------------------------------------------
// Algorithm-dispatch helpers — universal RSA + ECDSA support.
// -----------------------------------------------------------------------------

// Inspect a SubjectPublicKeyInfo DER and return {kind, curve?, name?}.
// SPKI ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
// AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY DEFINED BY algorithm OPTIONAL }
//   - RSA: parameters = NULL
//   - EC: parameters = namedCurve OID (P-256 / P-384 / P-521)
export function parseSpki(spkiDer) {
  const top = readTlv(spkiDer, 0);
  if (top.tag !== 0x30) throw new Error("SPKI not SEQUENCE");
  const kids = childrenOf(spkiDer, top);
  const algIdKids = childrenOf(spkiDer, kids[0]);
  const algOid = decodeOid(spkiDer, algIdKids[0].start, algIdKids[0].end);
  if (algOid === OID.rsaEncryption) {
    return { kind: "RSA" };
  }
  if (algOid === OID.ecPublicKey) {
    if (algIdKids.length < 2) throw new Error("ecPublicKey SPKI missing curve parameters");
    const curveTlv = algIdKids[1];
    if (curveTlv.tag !== 0x06) throw new Error("ecPublicKey SPKI parameter is not OID (PKCS#1 explicit curves not supported)");
    const curveOid = decodeOid(spkiDer, curveTlv.start, curveTlv.end);
    const info = CURVE_INFO[curveOid];
    if (!info) throw new Error("unsupported EC named curve OID " + curveOid);
    return { kind: "ECDSA", curveOid, curveName: info.name, scalarBytes: info.scalarBytes };
  }
  if (algOid === OID.ed25519) return { kind: "Ed25519" };
  if (algOid === OID.ed448)   return { kind: "Ed448" };
  if (ML_DSA_INFO[algOid]) {
    // RFC 9881 §3-4: parameters MUST be absent, and the subjectPublicKey BIT
    // STRING carries the raw FIPS 204 public key with no wrapping. Rejecting a
    // stray parameter matters because the parameter set is carried by the OID
    // alone — anything else in that slot is an encoding we did not agree to.
    if (algIdKids.length > 1) throw new Error("ML-DSA SPKI AlgorithmIdentifier must have absent parameters (RFC 9881 §3)");
    const bitStr = kids[1];
    if (bitStr.tag !== 0x03) throw new Error("ML-DSA SPKI subjectPublicKey is not a BIT STRING");
    const unusedBits = spkiDer[bitStr.start];
    if (unusedBits !== 0) throw new Error("ML-DSA SPKI BIT STRING must have 0 unused bits");
    const rawPublicKey = spkiDer.slice(bitStr.start + 1, bitStr.end);
    const info = ML_DSA_INFO[algOid];
    if (rawPublicKey.length !== info.keyBytes) {
      throw new Error(`${info.label} public key must be ${info.keyBytes} bytes, got ${rawPublicKey.length}`);
    }
    return { kind: "ML-DSA", mlDsaOid: algOid, label: info.label, rawPublicKey };
  }
  throw new Error("unsupported SPKI algorithm OID " + algOid);
}

// Compose WebCrypto verify params from {sigAlgOid, digestOid, sigAlgParams}.
// Throws if the combination is unsupported / inconsistent. For RSA-PSS the
// caller must pass sigAlgParams = {paramsBuf, paramsTlv} so we can decode the
// PSS hash + saltLength from the AlgorithmIdentifier parameters. For Ed25519
// and Ed448 there is no digest dispatch — the algorithm encodes the message
// itself.
export function pickVerifyParams({ sigAlgOid, digestOid, sigAlgParams }) {
  const sig = SIGALG_INFO[sigAlgOid];
  if (!sig) throw new Error("unsupported SignerInfo signatureAlgorithm OID " + sigAlgOid);
  // Ed25519 / Ed448 — algorithm is digest-less.
  if (sig.kind === "Ed25519" || sig.kind === "Ed448") {
    return { kind: sig.kind, hashName: null, digestOid: null, digestSize: null };
  }
  // ML-DSA — digest-less too; the parameter set is the algorithm OID itself,
  // and RFC 9882 §3 requires the AlgorithmIdentifier parameters to be absent.
  if (sig.kind === "ML-DSA") {
    if (sigAlgParams && sigAlgParams.paramsTlv) {
      throw new Error("ML-DSA signatureAlgorithm must have absent parameters (RFC 9882 §3)");
    }
    return { kind: "ML-DSA", mlDsaOid: sigAlgOid, hashName: null, digestOid: null, digestSize: null };
  }
  // RSA-PSS — read params from the AlgorithmIdentifier.
  if (sig.kind === "RSA-PSS") {
    if (!sigAlgParams || !sigAlgParams.paramsTlv) {
      throw new Error("RSA-PSS requires AlgorithmIdentifier parameters");
    }
    const pss = parseRsaPssParams(sigAlgParams.paramsBuf, sigAlgParams.paramsTlv);
    return { kind: "RSA-PSS", hashName: pss.hashName, digestOid: pss.hashOid, digestSize: DIGEST_INFO[pss.hashOid].size, saltLength: pss.saltLength };
  }
  // RSA PKCS#1 v1.5 / ECDSA — digest from the sigAlg OID or from SignerInfo.digestAlgorithm.
  const effectiveDigestOid = sig.implicitDigestOid || digestOid;
  const dig = DIGEST_INFO[effectiveDigestOid];
  if (!dig) throw new Error("unsupported digest OID " + effectiveDigestOid);
  if (sig.implicitDigestOid && digestOid && sig.implicitDigestOid !== digestOid) {
    throw new Error("digestAlgorithm mismatch between sigAlg and SignerInfo.digestAlgorithm");
  }
  return { kind: sig.kind, hashName: dig.name, digestOid: effectiveDigestOid, digestSize: dig.size };
}

// Import a SPKI cert public key under the curve / algorithm WebCrypto needs.
// `verifyParams` is what pickVerifyParams returned.
export async function importPublicKey(spkiDer, spkiInfo, verifyParams) {
  if (verifyParams.kind === "ECDSA") {
    if (spkiInfo.kind !== "ECDSA") throw new Error("ECDSA signature but non-EC public key in leaf cert");
    return crypto.subtle.importKey("spki", spkiDer, { name: "ECDSA", namedCurve: spkiInfo.curveName }, false, ["verify"]);
  }
  if (verifyParams.kind === "RSA") {
    if (spkiInfo.kind !== "RSA") throw new Error("RSA signature but non-RSA public key in leaf cert");
    return crypto.subtle.importKey("spki", spkiDer, { name: "RSASSA-PKCS1-v1_5", hash: verifyParams.hashName }, false, ["verify"]);
  }
  if (verifyParams.kind === "RSA-PSS") {
    if (spkiInfo.kind !== "RSA") throw new Error("RSA-PSS signature but non-RSA public key in leaf cert");
    return crypto.subtle.importKey("spki", spkiDer, { name: "RSA-PSS", hash: verifyParams.hashName }, false, ["verify"]);
  }
  if (verifyParams.kind === "Ed25519" || verifyParams.kind === "Ed448") {
    if (spkiInfo.kind !== verifyParams.kind) throw new Error(`${verifyParams.kind} signature but SPKI is ${spkiInfo.kind}`);
    return crypto.subtle.importKey("spki", spkiDer, { name: verifyParams.kind }, false, ["verify"]);
  }
  if (verifyParams.kind === "ML-DSA") {
    // No WebCrypto import path exists — hand back a plain descriptor that
    // verifyDetached() routes to the vendored @noble implementation. The
    // signature's parameter set MUST equal the key's: an ML-DSA-44 signature
    // cannot be validated against an ML-DSA-87 key, and letting the two drift
    // would mean verifying under an algorithm the certificate never claimed.
    if (spkiInfo.kind !== "ML-DSA") throw new Error(`ML-DSA signature but SPKI is ${spkiInfo.kind}`);
    if (spkiInfo.mlDsaOid !== verifyParams.mlDsaOid) {
      throw new Error(`ML-DSA parameter-set mismatch: signature ${verifyParams.mlDsaOid} vs key ${spkiInfo.mlDsaOid}`);
    }
    return { __mlDsaOid: spkiInfo.mlDsaOid, rawPublicKey: spkiInfo.rawPublicKey };
  }
  throw new Error("unknown signature kind " + verifyParams.kind);
}

async function digestBytes(hashName, bytes) {
  return new Uint8Array(await crypto.subtle.digest(hashName, bytes));
}

// ----- RSA PKCS#1 v1.5 LOOSE verify ------------------------------------------
// WebCrypto (and OpenSSL strict mode) reject EMSA-PKCS1-v1_5 encoded signatures
// whose DigestInfo's AlgorithmIdentifier OMITS the NULL parameter — even
// though RFC 4055 says NULL is the DEFAULT and may be absent. Several
// production signers (notably the Polish eIDAS QTSP EuroCert / "Profil
// Zaufany" gov.pl seals, some older BouncyCastle versions) emit the no-NULL
// form. Adobe Reader accepts both; we want to as well.
//
// Strategy: when WebCrypto's strict verify returns false on an RSA PKCS#1 v1.5
// signature, do a manual raw-RSA decrypt with the public key, validate the
// PKCS#1 v1.5 padding shape, and require the recovered DigestInfo to be
// byte-exactly one of the two legitimate EMSA-PKCS1-v1_5 encodings (with or
// without the NULL AlgorithmIdentifier parameter) followed by the expected
// hash. The exact-match — NOT a "check only the trailing hash" parser —
// leaves no unchecked region, so it accepts every valid signature while still
// rejecting Bleichenbacher low-exponent forgeries.
async function rsaPkcs1V15LooseVerify(spkiDer, signatureBytes, dataBytes, hashName) {
  // Export modulus + exponent. extractable=true is required for jwk export.
  const key = await crypto.subtle.importKey("spki", spkiDer, { name: "RSASSA-PKCS1-v1_5", hash: hashName }, true, ["verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", key);
  const n = base64UrlToBigInt(jwk.n);
  const e = base64UrlToBigInt(jwk.e);
  const sigInt = bytesToBigInt(signatureBytes);
  if (sigInt >= n) return false; // signature MUST be less than modulus
  const m = modPow(sigInt, e, n);
  const recovered = bigIntToBytes(m, signatureBytes.length);
  // PKCS#1 v1.5 padding: 0x00 0x01 0xFF...0xFF (≥8) 0x00 <DigestInfo>
  if (recovered[0] !== 0x00 || recovered[1] !== 0x01) return false;
  let i = 2;
  while (i < recovered.length && recovered[i] === 0xff) i += 1;
  if (i < 10) return false; // need at least 8 0xFF bytes per RFC 8017
  if (recovered[i] !== 0x00) return false;
  i += 1;
  const di = recovered.slice(i);
  // The recovered DigestInfo MUST be byte-exactly one of the two legitimate
  // EMSA-PKCS1-v1_5 encodings (prefix WITH or WITHOUT the NULL parameter)
  // immediately followed by the digest — nothing before, nothing after. This
  // fixed-prefix exact-match (the approach Go's crypto/rsa and OpenSSL take)
  // leaves NO unchecked region, so it cannot be defeated by a Bleichenbacher
  // low-public-exponent forgery, and it pins the digest-algorithm OID so a
  // forger cannot substitute a different algorithm's DigestInfo.
  const prefixes = digestInfoPrefixes(hashName);
  if (!prefixes) return false; // unknown hash — refuse rather than guess
  const expectedDigest = new Uint8Array(await crypto.subtle.digest(hashName, dataBytes));
  for (const prefix of prefixes) {
    if (di.length !== prefix.length + expectedDigest.length) continue;
    let ok = true;
    for (let k = 0; k < prefix.length && ok; k += 1) {
      if (di[k] !== prefix[k]) ok = false;
    }
    for (let k = 0; k < expectedDigest.length && ok; k += 1) {
      if (di[prefix.length + k] !== expectedDigest[k]) ok = false;
    }
    if (ok) return true;
  }
  return false;
}

// EMSA-PKCS1-v1_5 DigestInfo prefixes — the fixed DER bytes that precede the
// raw hash. Two accepted forms per algorithm: WITH the NULL AlgorithmIdentifier
// parameter (RFC 5754 — what WebCrypto / OpenSSL emit) and WITHOUT it (RFC 4055
// DEFAULT-absent — the Polish gov.pl QTSP form). Any other prefix is rejected.
function digestInfoPrefixes(hashName) {
  switch (hashName) {
    case "SHA-1": return [
      Uint8Array.from([0x30,0x21,0x30,0x09,0x06,0x05,0x2b,0x0e,0x03,0x02,0x1a,0x05,0x00,0x04,0x14]),
      Uint8Array.from([0x30,0x1f,0x30,0x07,0x06,0x05,0x2b,0x0e,0x03,0x02,0x1a,0x04,0x14]),
    ];
    case "SHA-256": return [
      Uint8Array.from([0x30,0x31,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,0x04,0x20]),
      Uint8Array.from([0x30,0x2f,0x30,0x0b,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x04,0x20]),
    ];
    case "SHA-384": return [
      Uint8Array.from([0x30,0x41,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x02,0x05,0x00,0x04,0x30]),
      Uint8Array.from([0x30,0x3f,0x30,0x0b,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x02,0x04,0x30]),
    ];
    case "SHA-512": return [
      Uint8Array.from([0x30,0x51,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03,0x05,0x00,0x04,0x40]),
      Uint8Array.from([0x30,0x4f,0x30,0x0b,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x03,0x04,0x40]),
    ];
    default: return null;
  }
}

function base64UrlToBigInt(b64url) {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - b64url.length % 4) % 4);
  const bin = atob(b64);
  let n = 0n;
  for (let i = 0; i < bin.length; i += 1) n = (n << 8n) | BigInt(bin.charCodeAt(i));
  return n;
}

function bytesToBigInt(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
}

function bigIntToBytes(n, len) {
  const out = new Uint8Array(len);
  let v = n;
  for (let i = len - 1; i >= 0; i -= 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function modPow(base, exp, mod) {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

// Back-compat alias used by the TST + OTS paths that always hash SHA-256.
async function sha256(bytes) {
  return digestBytes("SHA-256", bytes);
}

// -----------------------------------------------------------------------------
// PDF /Sig + /ByteRange extraction.
// -----------------------------------------------------------------------------

// Hard upper bounds for parsing. The Worker writes ~200 KB sealed PDFs; even
// long multi-signer documents rarely exceed 100 MB. Capping protects against
// pathological inputs that would otherwise crash a low-memory tab.
// Issue #35 from /cr: WebCrypto's `crypto.subtle.digest` requires a single
// contiguous buffer (no streaming digest API), so we ALSO allocate a
// `Uint8Array(len1 + len2)` copy of the signed region per signature. The 200
// MB cap matches the PDF-bytes cap so multi-sig PDFs near the limit get an
// upper-bound allocation of ~200 MB per /Sig — acceptable on desktop, fatal
// on memory-constrained mobile. The PDF cap is the gating constraint.
const MAX_PDF_BYTES = 200 * 1024 * 1024;             // 200 MB
const MAX_SIGNED_REGION_BYTES = 200 * 1024 * 1024;   // matches PDF cap
const MAX_SIG_DICT_SCAN = 65536;                     // 64 KB window for sig-dict display fields
const MAX_SIGNATURES = 64;
const MAX_BYTE_RANGE_CANDIDATES = 4096;
const MAX_VERIFICATION_BYTES = 512 * 1024 * 1024;
const MAX_CMS_HEX_CHARS = 2 * 1024 * 1024;

// Resource-limit refusals carry code "too_complex" so callers never mistake
// them for an unsigned file.
function tooComplex(message) {
  return Object.assign(new Error(message), { code: "too_complex" });
}

function extractSignatures(pdfBytes) {
  if (pdfBytes.length > MAX_PDF_BYTES) {
    throw new Error(`PDF too large (${pdfBytes.length} bytes; cap ${MAX_PDF_BYTES})`);
  }
  // Treat PDF as latin-1 text to scan for /ByteRange — PDF syntax is ASCII so
  // binary content streams won't match by chance. A signature must cover the
  // PDF from offset 0 through the signed revision, except for the /Contents
  // gap; otherwise leading bytes can affect viewer rendering while remaining
  // outside the CMS messageDigest. For each /ByteRange we look for the nearest /Contents
  // in BOTH directions (issue #14) within the same enclosing dict, so signers
  // who emit /Contents BEFORE /ByteRange (allowed — PDF dicts are unordered)
  // verify cleanly.
  const text = new TextDecoder("latin1").decode(pdfBytes);
  const found = [];
  const brRe = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g;
  let candidates = 0;
  let verificationBytes = 0;
  let m;
  while ((m = brRe.exec(text)) !== null) {
    if (++candidates > MAX_BYTE_RANGE_CANDIDATES) throw tooComplex("Too many PDF ByteRange candidates");
    const a0 = parseInt(m[1], 10);
    const len1 = parseInt(m[2], 10);
    const off2 = parseInt(m[3], 10);
    const len2 = parseInt(m[4], 10);
    if (![a0, len1, off2, len2].every(Number.isSafeInteger) || off2 < a0 + len1) continue;
    // Skip an out-of-cap /ByteRange like any other invalid match (continue, not
    // throw): attacker-controlled PDF text can carry a fake oversized /ByteRange
    // literal anywhere — throwing here would abort extraction of the real later
    // signature and, on the signing hot path (selfVerifySealedPdf), grief the
    // whole ceremony. A real signature is still gated by the /Contents check below.
    if (len1 + len2 > MAX_SIGNED_REGION_BYTES) continue;
    if (a0 + len1 > pdfBytes.length || off2 + len2 > pdfBytes.length) continue;
    const signedEnd = off2 + len2;
    const declarationEnd = m.index + m[0].length;
    if (!((m.index >= a0 && declarationEnd <= a0 + len1)
      || (m.index >= off2 && declarationEnd <= signedEnd))) continue;
    // Validate the /Contents field at the exact declared gap.
    const span = findContentsSpan(text, m.index, a0 + len1, off2 - 1);
    if (!span) continue;
    if (span.ltIdx !== a0 + len1 || span.gtIdx + 1 !== off2) continue;
    if (span.hexEnd - span.hexStart > MAX_CMS_HEX_CHARS) throw tooComplex("PDF signature CMS size limit");
    let cmsDer;
    try {
      cmsDer = trimTrailingZeros(hexToBytes(text.slice(span.hexStart, span.hexEnd)));
    } catch {
      continue;
    }
    verificationBytes += len1 + len2;
    if (found.length >= MAX_SIGNATURES || verificationBytes > MAX_VERIFICATION_BYTES) {
      throw tooComplex("PDF cumulative signature verification limit");
    }
    const located = locateSignatureDictionary(text, m.index, span.hexStart);
    const sigDictText = located.text;
    found.push({
      byteRange: { a: a0, len1, off2, len2 },
      pdfLength: pdfBytes.length,
      byteRangeEnd: signedEnd,
      hasUnsignedAppend: false,
      cmsDer,
      pdfBytes,
      bracketStart: span.ltIdx,
      bracketEnd: span.gtIdx,
      sigDictText,
      dictUnparsed: sigDictText.length === 0,
      // Used only when no validated dictionary owns this signature. Names
      // inside literal strings, hex strings, and comments do not count.
      rawDocTimestampClaim: sigDictText.length === 0 && located.claim,
    });
  }
  const latestEnd = Math.max(0, ...found.map((sig) => sig.byteRangeEnd));
  const earliest = found.reduce((min, sig) =>
    sig.byteRange.a === 0 ? Math.min(min, sig.byteRangeEnd) : min, Infinity);
  const dssAppend = latestEnd > 0 && latestEnd < pdfBytes.length && isFreeSignDssAppend(pdfBytes, latestEnd);
  for (const sig of found) {
    sig.historicalRevision = sig.byteRangeEnd < latestEnd;
    sig.hasDssAppend = dssAppend && !sig.historicalRevision;
    sig.hasUnsignedAppend = !sig.historicalRevision && !sig.hasDssAppend && latestEnd < pdfBytes.length;
    sig.coversPriorSignature = earliest < sig.byteRangeEnd
      && byteRangeCoversInterval(sig.byteRange, 0, earliest);
  }
  return found;
}

// Allocate one contiguous range only while checking this signature.
function materializeSignedRegion(sig) {
  if (!sig.pdfBytes) return sig.signedRegion;
  const { a, len1, off2, len2 } = sig.byteRange;
  const data = new Uint8Array(len1 + len2);
  data.set(sig.pdfBytes.subarray(a, a + len1));
  data.set(sig.pdfBytes.subarray(off2, off2 + len2), len1);
  return data;
}

// Validate the declared hole without scanning for an end delimiter.
function findContentsSpan(text, byteRangeIdx, ltIdx, gtIdx) {
  if (gtIdx <= ltIdx || text[ltIdx] !== "<" || text[gtIdx] !== ">") return null;
  const earliest = Math.max(0, ltIdx - MAX_SIG_DICT_SCAN, byteRangeIdx - MAX_CMS_HEX_CHARS - MAX_SIG_DICT_SCAN);
  let end = ltIdx;
  while (end > earliest && PDF_WS_RE.test(text[end - 1])) end--;
  const name = "/Contents";
  if (end - name.length < earliest || text.slice(end - name.length, end) !== name
      || end - name.length - byteRangeIdx > MAX_SIG_DICT_SCAN) return null;
  return { ltIdx, gtIdx, hexStart: ltIdx + 1, hexEnd: gtIdx };
}

// ISO 32000 whitespace: NUL, TAB, LF, FF, CR, SPACE. `<<` is a delimiter, so
// `6 0 obj<<` is a real object header.
const PDF_WS_RE = /[\0\t\n\f\r ]/;

function locateSignatureDictionary(text, byteRangeIdx, contentsHexStart) {
  // One backward lexer from the /ByteRange token finds the dictionary that
  // encloses it. Literal strings, hex strings, and comments are skipped, so
  // an `N G obj <<` inside /Reason is never a candidate and cannot evict the
  // real object. The same forward lexer then reads that dictionary. If its
  // close is past the walk limit, direct /Type /DocTimeStamp and
  // /SubFilter /ETSI.RFC3161 already seen on that dictionary still count.
  const offset = Math.max(0, byteRangeIdx - MAX_SIG_DICT_SCAN);
  text = text.slice(offset, byteRangeIdx + 2 * 1024 * 1024);
  byteRangeIdx -= offset;
  contentsHexStart -= offset;
  let cursor = byteRangeIdx;
  for (let depth = 0; cursor > 0 && depth < 16; depth++) {
    const open = findEnclosingDictOpen(text, cursor);
    if (open < 0) break;
    const walked = innermostDictWithDirectKeys(text, open, byteRangeIdx, null);
    if (walked.dict) {
      return { text: text.slice(walked.dict.open, walked.dict.close), claim: false };
    }
    if (walked.claim) return { text: "", claim: true };
    cursor = open;
  }
  const objAt = findObjKeywordBackward(text, byteRangeIdx);
  return {
    text: "",
    claim: objAt >= 0 && regionClaimsDocumentTimestamp(text, objAt, contentsHexStart),
  };
}

// Walk backward from `fromIdx` to the `<<` of the dictionary that contains
// that index. Nested dictionaries are matched. Strings and comments are
// opaque, so a `<<` inside them does not change depth.
function findEnclosingDictOpen(text, fromIdx) {
  let depth = 0;
  let i = fromIdx - 1;
  const commentState = { start: Infinity };
  while (i >= 0) {
    const pct = backwardCommentStart(text, i, commentState);
    if (pct !== -1) {
      i = pct - 1;
      continue;
    }
    const ch = text[i];
    if (ch === ")") {
      i = skipLiteralBackward(text, i);
      continue;
    }
    if (ch === ">" && i > 0 && text[i - 1] === ">") {
      depth += 1;
      i -= 2;
      continue;
    }
    if (ch === ">") {
      let j = i - 1;
      while (j >= 0 && text[j] !== "<") j -= 1;
      if (j < 0) return -1;
      i = j - 1;
      continue;
    }
    if (ch === "<" && i > 0 && text[i - 1] === "<") {
      if (depth === 0) return i - 1;
      depth -= 1;
      i -= 2;
      continue;
    }
    i -= 1;
  }
  return -1;
}

function skipLiteralBackward(text, closeIdx) {
  let depth = 1;
  let j = closeIdx - 1;
  while (j >= 0 && depth > 0) {
    const ch = text[j];
    if (ch === "(" || ch === ")") {
      let slashes = 0;
      for (let k = j - 1; k >= 0 && text[k] === "\\"; k -= 1) slashes += 1;
      if (slashes % 2 === 0) {
        if (ch === ")") depth += 1;
        else depth -= 1;
      }
    }
    j -= 1;
  }
  return j;
}

function findObjKeywordBackward(text, fromIdx) {
  let i = fromIdx - 1;
  const commentState = { start: Infinity };
  while (i >= 2) {
    const pct = backwardCommentStart(text, i, commentState);
    if (pct !== -1) {
      i = pct - 1;
      continue;
    }
    if (text[i] === ")") {
      i = skipLiteralBackward(text, i);
      continue;
    }
    if (text.slice(i - 2, i + 1) === "obj" && objKeywordAt(text, i - 2)) return i - 2;
    i -= 1;
  }
  return -1;
}

function backwardCommentStart(text, index, state) {
  if (index < state.start) {
    let start = index;
    while (start >= 0 && text[start] !== "\n" && text[start] !== "\r") start--;
    state.start = start + 1;
    const line = text.slice(start + 1, index + 1);
    const mark = line.indexOf("%");
    const close = mark === -1 ? -1 : line.indexOf(")", mark);
    state.mark = mark === -1 ? -1 : state.start + mark;
    state.close = close === -1 ? Infinity : state.start + close;
  }
  // A ")" between "%" and here is the end of a string, so this is not a
  // comment. This preserves the backward lexer's existing treatment.
  return state.mark >= 0 && state.mark <= index && index < state.close ? state.mark : -1;
}

function objKeywordAt(text, at) {
  if (text.slice(at, at + 3) !== "obj") return false;
  const prev = at === 0 ? "" : text[at - 1];
  if (prev && !PDF_WS_RE.test(prev)) return false;
  const next = text[at + 3] || "";
  return next === "" || PDF_WS_RE.test(next) || "()<>[]{}/%".includes(next);
}

// Names outside literal strings, hex strings, and comments. `<<` / `>>` are
// dictionary delimiters, not the start of a hex string.
function regionClaimsDocumentTimestamp(text, start, end) {
  let i = start;
  while (i < end) {
    const ch = text[i];
    if (PDF_WS_RE.test(ch)) { i += 1; continue; }
    if (ch === "%") { i = skipPdfComment(text, i); continue; }
    if (ch === "(") { i = skipPdfLiteralString(text, i); continue; }
    if (ch === "<" && text[i + 1] === "<") { i += 2; continue; }
    if (ch === ">" && text[i + 1] === ">") { i += 2; continue; }
    if (ch === "<") {
      const gt = text.indexOf(">", i + 1);
      i = gt === -1 || gt + 1 > end ? end : gt + 1;
      continue;
    }
    if (ch === "/") {
      const name = readPdfName(text, i);
      if (name.text === "DocTimeStamp" || name.text === "ETSI.RFC3161") return true;
      i = name.end;
      continue;
    }
    i += 1;
  }
  return false;
}


// Walk PDF syntax starting at a dictionary open. Direct keys are names read
// in key position at that dictionary's own depth — nested dictionaries,
// arrays, strings, hex strings and comments do not contribute keys.
// `<<` is always a dictionary open, never a hex string. If the close is past
// the walk limit, `claim` is true when this dictionary already showed a
// direct /Type /DocTimeStamp or /SubFilter /ETSI.RFC3161.
function innermostDictWithDirectKeys(text, start, byteRangeIdx, spans) {
  const stack = [];
  const limit = Math.min(text.length, byteRangeIdx + 2 * 1024 * 1024);
  let i = start;
  while (i < limit - 1) {
    const ch = text[i];
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f" || ch === "\0") { i += 1; continue; }
    if (ch === "%") {
      const end = skipPdfComment(text, i);
      if (spans) spans.push([i, end]);
      i = end;
      continue;
    }
    if (ch === "(") {
      const end = skipPdfLiteralString(text, i);
      if (spans) spans.push([i, end]);
      i = end;
      finishDirectValue(stack);
      continue;
    }
    if (ch === "<" && text[i + 1] === "<") {
      stack.push({ open: i, keys: new Set(), expect: "key", arrayDepth: 0, pending: null, docTs: false });
      i += 2;
      continue;
    }
    if (ch === ">" && text[i + 1] === ">") {
      const frame = stack.pop();
      const close = i + 2;
      if (frame
        && frame.keys.has("ByteRange")
        && frame.keys.has("Contents")
        && frame.open <= byteRangeIdx
        && byteRangeIdx < close) {
        return { dict: { open: frame.open, close }, claim: false };
      }
      i = close;
      finishDirectValue(stack);
      if (stack.length === 0) break;
      continue;
    }
    if (ch === "<") {
      const gt = text.indexOf(">", i + 1);
      const end = gt === -1 ? text.length : gt + 1;
      if (spans) spans.push([i, end]);
      i = end;
      finishDirectValue(stack);
      continue;
    }
    if (ch === "[") {
      const top = stack[stack.length - 1];
      if (top) top.arrayDepth += 1;
      i += 1;
      continue;
    }
    if (ch === "]") {
      const top = stack[stack.length - 1];
      if (top && top.arrayDepth > 0) top.arrayDepth -= 1;
      i += 1;
      if (top && top.arrayDepth === 0) finishDirectValue(stack);
      continue;
    }
    if (ch === "/") {
      const name = readPdfName(text, i);
      const top = stack[stack.length - 1];
      i = name.end;
      if (top && top.arrayDepth === 0 && top.expect === "key") {
        top.pending = name.text;
        top.keys.add(name.text);
        top.expect = "value";
      } else {
        if (top && top.arrayDepth === 0 && top.expect === "value") {
          if ((top.pending === "Type" && name.text === "DocTimeStamp")
            || (top.pending === "SubFilter" && name.text === "ETSI.RFC3161")) {
            top.docTs = true;
          }
        }
        finishDirectValue(stack);
      }
      continue;
    }
    const atomStart = i;
    while (i < text.length && /[^\s/<>[\]()%]/.test(text[i])) i += 1;
    if (i === atomStart) i += 1;
    finishDirectValue(stack);
  }
  let claim = false;
  for (let s = stack.length - 1; s >= 0; s -= 1) {
    const frame = stack[s];
    if (frame.open <= byteRangeIdx && frame.docTs && frame.keys.has("ByteRange") && frame.keys.has("Contents")) {
      claim = true;
      break;
    }
  }
  return { dict: null, claim };
}

function finishDirectValue(stack) {
  const top = stack[stack.length - 1];
  if (!top || top.arrayDepth > 0 || top.expect !== "value") return;
  top.expect = "key";
}

function readPdfName(text, slashIdx) {
  const m = /^[^\s/<>[\]()%]+/.exec(text.slice(slashIdx + 1));
  const raw = m ? m[0] : "";
  return { text: raw, end: slashIdx + 1 + raw.length };
}

// Direct keys of the outermost dictionary in `dictText`. Nested dicts are
// values, not additional keys. `onKey(name, valueIdx)` may return true to stop.
function forEachDirectKey(dictText, onKey) {
  const stack = [];
  let i = 0;
  while (i < dictText.length) {
    const ch = dictText[i];
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f") { i += 1; continue; }
    if (ch === "%") { i = skipPdfComment(dictText, i); continue; }
    if (ch === "(") {
      const top = stack[stack.length - 1];
      if (stack.length === 1 && top && top.expect === "value" && top.arrayDepth === 0 && top.pending) {
        if (onKey(top.pending, i)) return;
        top.pending = null;
      }
      i = skipPdfLiteralString(dictText, i);
      finishDirectValue(stack);
      continue;
    }
    if (ch === "<" && dictText[i + 1] === "<") {
      stack.push({ expect: "key", arrayDepth: 0, pending: null });
      i += 2;
      continue;
    }
    if (ch === ">" && dictText[i + 1] === ">") {
      stack.pop();
      i += 2;
      finishDirectValue(stack);
      if (stack.length === 0) return;
      continue;
    }
    if (ch === "<") {
      const top = stack[stack.length - 1];
      if (stack.length === 1 && top && top.expect === "value" && top.arrayDepth === 0 && top.pending) {
        if (onKey(top.pending, i)) return;
        top.pending = null;
      }
      const gt = dictText.indexOf(">", i + 1);
      i = gt === -1 ? dictText.length : gt + 1;
      finishDirectValue(stack);
      continue;
    }
    if (ch === "[") {
      const top = stack[stack.length - 1];
      if (top) top.arrayDepth += 1;
      i += 1;
      continue;
    }
    if (ch === "]") {
      const top = stack[stack.length - 1];
      if (top && top.arrayDepth > 0) top.arrayDepth -= 1;
      i += 1;
      if (top && top.arrayDepth === 0) finishDirectValue(stack);
      continue;
    }
    if (ch === "/") {
      const name = readPdfName(dictText, i);
      const top = stack[stack.length - 1];
      if (top && top.arrayDepth === 0 && top.expect === "value" && top.pending) {
        if (stack.length === 1 && onKey(top.pending, i)) return;
        top.pending = null;
        top.expect = "key";
        i = name.end;
        continue;
      }
      i = name.end;
      if (top && top.arrayDepth === 0 && top.expect === "key") {
        top.pending = name.text;
        top.expect = "value";
      }
      continue;
    }
    const top = stack[stack.length - 1];
    if (stack.length === 1 && top && top.expect === "value" && top.arrayDepth === 0 && top.pending) {
      if (onKey(top.pending, i)) return;
      top.pending = null;
    }
    const atomStart = i;
    while (i < dictText.length && /[^\s/<>[\]()%]/.test(dictText[i])) i += 1;
    if (i === atomStart) i += 1;
    finishDirectValue(stack);
  }
}

// PDF date string (ISO 32000 §7.9.4): D:YYYYMMDDHHmmSS followed by Z,
// +HH'mm' or -HH'mm'. Returns null when absent, malformed, out of range, or
// without a timezone (a local time with no offset is not an exact instant).
export function parsePdfDate(text) {
  const m = /^D:(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:(Z)(?:00'?00'?)?|([+-])(\d{2})'?(\d{2})'?)$/.exec(text || "");
  if (!m) return null;
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number);
  const tzH = m[8] ? Number(m[9]) : 0;
  const tzM = m[8] ? Number(m[10]) : 0;
  if (mo < 1 || mo > 12 || d < 1 || h > 23 || mi > 59 || se > 59 || tzH > 23 || tzM > 59) return null;
  if (d > new Date(Date.UTC(y, mo, 0)).getUTCDate()) return null;
  const offsetMs = (m[8] === "-" ? -1 : 1) * (tzH * 60 + tzM) * 60000;
  return new Date(Date.UTC(y, mo - 1, d, h, mi, se) - offsetMs);
}

function parseSigDictField(dictText, key) {
  // Parse a direct /Key (literal string) entry. Nested dictionaries do not
  // contribute. PDF literal strings allow balanced parens, octal escapes
  // (\nnn), and line continuations (\\<newline>).
  let i = -1;
  forEachDirectKey(dictText, (name, valueIdx) => {
    if (name === key && dictText[valueIdx] === "(") {
      i = valueIdx;
      return true;
    }
    return false;
  });
  if (i < 0) return null;
  {
    let j = i;
    // Walk through balanced parens, respecting escapes.
    let depth = 1;
    let out = "";
    j += 1;
    while (j < dictText.length && depth > 0) {
      const ch = dictText[j];
      if (ch === "\\") {
        const next = dictText[j + 1];
        if (next === "n") { out += "\n"; j += 2; }
        else if (next === "r") { out += "\r"; j += 2; }
        else if (next === "t") { out += "\t"; j += 2; }
        else if (next === "b") { out += "\b"; j += 2; }
        else if (next === "f") { out += "\f"; j += 2; }
        else if (next === "(") { out += "("; j += 2; }
        else if (next === ")") { out += ")"; j += 2; }
        else if (next === "\\") { out += "\\"; j += 2; }
        else if (/[0-7]/.test(next)) {
          // Octal escape: 1-3 octal digits.
          let oct = "";
          let k = 0;
          while (k < 3 && /[0-7]/.test(dictText[j + 1 + k])) { oct += dictText[j + 1 + k]; k += 1; }
          out += String.fromCharCode(parseInt(oct, 8));
          j += 1 + k;
        } else if (next === "\n" || next === "\r") {
          // Line continuation — skip newline.
          j += (next === "\r" && dictText[j + 2] === "\n") ? 3 : 2;
        } else {
          // Unknown escape — drop the backslash.
          out += next || "";
          j += 2;
        }
      } else if (ch === "(") { depth += 1; out += ch; j += 1; }
      else if (ch === ")") { depth -= 1; if (depth > 0) out += ch; j += 1; }
      else { out += ch; j += 1; }
    }
    return depth === 0 ? out : null;
  }
  return null;
}

// Advance past a PDF comment starting at "%". EOL is CR, LF, or CRLF
// (ISO 32000); stopping only at LF leaves a CR-terminated comment covering
// the next dictionary keys.
function skipPdfComment(text, percentIdx) {
  let j = percentIdx + 1;
  while (j < text.length && text[j] !== "\n" && text[j] !== "\r") j += 1;
  if (text[j] === "\r" && text[j + 1] === "\n") return j + 2;
  return j < text.length ? j + 1 : j;
}

// Advance past a PDF literal string starting at the opening "(". Handles
// balanced parentheses and the escapes parseSigDictField understands, so a
// name search never treats "/Type /DocTimeStamp" inside /Reason (...) as a key.
function skipPdfLiteralString(text, openIdx) {
  let depth = 1;
  let j = openIdx + 1;
  while (j < text.length && depth > 0) {
    const ch = text[j];
    if (ch === "\\") {
      const next = text[j + 1];
      if (/[0-7]/.test(next || "")) {
        let k = 0;
        while (k < 3 && /[0-7]/.test(text[j + 1 + k] || "")) k += 1;
        j += 1 + k;
      } else {
        j += 2;
      }
    } else if (ch === "(") {
      depth += 1;
      j += 1;
    } else if (ch === ")") {
      depth -= 1;
      j += 1;
    } else {
      j += 1;
    }
  }
  return j;
}

// Parse a /Key entry whose value is a PDF name (e.g. /SubFilter /adbe.pkcs7.detached).
// Names run until whitespace or a delimiter; we don't decode #xx escapes since the
// names we care about (SubFilter values) never contain them. Literal strings and
// hex strings are skipped, so a /Reason that mentions /Type /DocTimeStamp cannot
// be read as the dictionary's own /Type.
function parseSigDictName(dictText, key) {
  // Only a direct key of this dictionary. A nested `/Custom << /Type /DocTimeStamp >>`
  // must not supply /Type or /SubFilter for the signature that encloses it.
  let found = null;
  forEachDirectKey(dictText, (name, valueIdx) => {
    if (name !== key || dictText[valueIdx] !== "/") return false;
    found = readPdfName(dictText, valueIdx).text;
    return true;
  });
  return found;
}

function trimTrailingZeros(bytes) {
  // /Contents hex is padded with 0x00 to a fixed placeholder width. Trim by
  // reading the outer SEQUENCE's length. Handles BER indefinite-length too:
  // for that case readTlv walks until the EOC marker and gives us .eocEnd.
  if (bytes.length === 0) return bytes;
  if (bytes[0] !== 0x30) throw new Error("CMS does not start with SEQUENCE");
  const { length, headerLen, indefinite } = readLength(bytes, 1);
  if (indefinite) {
    // Need to find the matching EOC. Easiest: parse the top TLV.
    const t = readTlv(bytes, 0);
    const total = t.eocEnd != null ? t.eocEnd : t.end;
    if (total > bytes.length) throw new Error("BER CMS truncated");
    return bytes.slice(0, total);
  }
  const total = 1 + headerLen + length;
  if (total > bytes.length) throw new Error("CMS truncated");
  return bytes.slice(0, total);
}

// -----------------------------------------------------------------------------
// Verification pipeline.
// -----------------------------------------------------------------------------

// Test / embedding override: a Map(sha256hex -> "current"|"archived") of
// trusted FreeSign CAs, or null to restore the default (fetch in browser,
// no pin in Node).
let trustedFreeSignCasOverride;
function setTrustedFreeSignCas(map) {
  trustedFreeSignCasOverride = map === null ? undefined : map;
}

// Test / embedding override for the platform attestation key pins: a
// Map(sha256hex -> "current"|"archived") that REPLACES the default pin set
// (an empty Map means "no pins loaded"), or null to restore the default
// (the compiled PQ_ATTESTATION_PINS, plus the trust list in the browser).
let trustedPqAttestationKeysOverride;
function setTrustedPqAttestationKeys(map) {
  trustedPqAttestationKeysOverride = map === null ? undefined : map;
}

// The deployment's trust list (/.well-known/free-sign-signing-cas.json),
// parsed JSON, or NO_TRUST_LIST where no list applies (a served JSON `null`
// stays `null`, so the CA pin check rejects it as malformed). Browser /verify runs on the
// same origin that serves it; Node-based unit tests import this module without
// a browser location — keep those deterministic and skip the live list there.
// verifySignature wraps this in a per-signature memo so the CA pin and the
// attestation pins share one fetch.
const NO_TRUST_LIST = Symbol("no trust list");
async function fetchTrustListBody() {
  if (typeof window === "undefined" || typeof fetch !== "function") return NO_TRUST_LIST;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    const res = await fetch("/.well-known/free-sign-signing-cas.json", {
      cache: "no-store",
      signal: controller.signal,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

function makeTrustListLoader() {
  let promise = null;
  return () => (promise ||= fetchTrustListBody());
}

// Returns Map(sha256hex -> "current"|"archived") of the FreeSign CAs this
// deployment trusts (current + archived after a CA rotation), or null when
// no pin applies.
async function fetchTrustedFreeSignCas(loadTrustList = makeTrustListLoader()) {
  if (trustedFreeSignCasOverride !== undefined) return trustedFreeSignCasOverride;
  try {
    const body = await loadTrustList();
    if (body === NO_TRUST_LIST) return null;
    const map = new Map();
    for (const ca of (body && Array.isArray(body.cas) ? body.cas : [])) {
      const fp = String(ca && ca.sha256 || "").toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(fp)) continue;
      map.set(fp, ca.status === "archived" ? "archived" : "current");
    }
    if (!map.size) throw new Error("malformed fingerprint response");
    return map;
  } catch (e) {
    throw new Error("could not load pinned FreeSign CA fingerprint: " + e.message);
  }
}

// Returns Map(sha256hex -> "current"|"archived") of trusted platform
// attestation keys; an empty Map means no pins are loaded. A trust list that
// fails to load leaves only the compiled pins — the CA check reports that
// failure, the attestation must not invent a second one.
async function fetchTrustedPqAttestationKeys(loadTrustList = makeTrustListLoader()) {
  if (trustedPqAttestationKeysOverride !== undefined) return trustedPqAttestationKeysOverride;
  const pins = new Map(PQ_ATTESTATION_PINS);
  try {
    const body = await loadTrustList();
    for (const k of (body && Array.isArray(body.pq_attestation_keys) ? body.pq_attestation_keys : [])) {
      const fp = String(k && k.sha256 || "").toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(fp)) continue;
      pins.set(fp, k.status === "archived" ? "archived" : "current");
    }
  } catch {
    // Compiled pins only.
  }
  return pins;
}

// A PDF document timestamp (ETSI EN 319 142-1, the PAdES-B-LTA archival
// layer) stores an RFC 3161 TimeStampToken in /Contents. That token is not a
// detached CAdES signature: signedAttrs.messageDigest is the digest of the
// encapsulated TSTInfo, and the ByteRange digest is TSTInfo.messageImprint.
// The CMS eContentType has to be id-ct-TSTInfo. /Type /DocTimeStamp or
// /SubFilter /ETSI.RFC3161 alone is not enough: an id-data payload that
// merely looks like TSTInfo is a different object, and a dictionary that
// claims a document timestamp while carrying that payload fails closed.
const DOC_TS_CONTENT_MISMATCH = "signature dictionary claims a document timestamp (/Type /DocTimeStamp or /SubFilter /ETSI.RFC3161) but encapContentInfo.eContentType is not id-ct-TSTInfo (1.2.840.113549.1.9.16.1.4)";

function dictionaryClaimsDocumentTimestamp(sig) {
  const dict = sig.sigDictText || "";
  // A validated dictionary is the only source of /Type and /SubFilter.
  // Text that merely appears in one of its strings is not a claim.
  if (dict) {
    return parseSigDictName(dict, "SubFilter") === "ETSI.RFC3161"
      || parseSigDictName(dict, "Type") === "DocTimeStamp";
  }
  return !!sig.rawDocTimestampClaim;
}

function isPdfDocumentTimestamp(cms) {
  return !!(cms && cms.encapContentTypeOid === OID.idCtTstInfo);
}

// True when [start, end) lies entirely inside a signature ByteRange and does
// not overlap that signature's /Contents hole.
function byteRangeCoversInterval(byteRange, start, end) {
  if (end < start) return false;
  const holeStart = byteRange.a + byteRange.len1;
  const holeEnd = byteRange.off2;
  const coverEnd = byteRange.off2 + byteRange.len2;
  if (start < byteRange.a || end > coverEnd) return false;
  if (end <= holeStart || start >= holeEnd) return true;
  return false;
}

// `opts.skipOtsCalendarUpgrade` suppresses the live OpenTimestamps calendar
// lookups both anchor checks would otherwise make. The signing ceremony's own
// post-seal self-check passes it: that path gates only on `cms` and `chain`,
// so the upgrade fetches were pure latency on the user's critical path — and
// two of them, once the SignedAttributes anchor landed. Everything else about
// the verdict is unchanged; an un-upgraded calendar proof simply stays
// "waiting" instead of resolving to a block hash.
async function verifySignature(sig, { skipOtsCalendarUpgrade = false, otsSignal } = {}) {
  const cms = parseCms(sig.cmsDer);
  if (!cms.singleSigner) return parseErrorResult("Multiple CMS SignerInfos are unsupported", { review: true });
  const loadTrustList = makeTrustListLoader();
  let signedRegion;
  const digests = new Map();
  function digestSignedRegion(algorithm) {
    if (!digests.has(algorithm)) {
      signedRegion ??= materializeSignedRegion(sig);
      digests.set(algorithm, digestBytes(algorithm, signedRegion));
    }
    return digests.get(algorithm);
  }
  const si = cms.signerInfo;
  const isDocTs = isPdfDocumentTimestamp(cms);
  const docTsMismatch = !isDocTs && dictionaryClaimsDocumentTimestamp(sig);

  // ---- Locate the leaf cert. Three matching strategies, in order:
  //   (1) sid=IssuerAndSerialNumber → byte-match issuerDer + serial
  //   (2) sid=SubjectKeyIdentifier → byte-match the cert's SKI extension
  //   (3) fallback: first cert in the CMS certs set
  // Locate the leaf cert by sid (issue #10 + #34 from /cr): normalize serials
  // so a leading 0x00 sign byte in one encoding doesn't break the byte-match,
  // and report when sid-match fails entirely rather than silently using
  // certs[0] (which can pick the wrong cert in non-leaf-first orderings).
  let leaf = null;
  let leafFallbackReason = null;
  if (si.sidIssuerDer && si.sidSerialHex) {
    const wantedSerial = normalizeSerialHex(si.sidSerialHex);
    leaf = cms.certs.find((c) =>
      bytesEq(c.issuerDer, si.sidIssuerDer)
      && normalizeSerialHex(c.serialHex) === wantedSerial
    ) || null;
    if (!leaf) leafFallbackReason = "no cert in CMS matches SignerInfo.sid {issuer DN, serial}";
  } else if (si.sidSki) {
    leaf = cms.certs.find((c) => c.ski && bytesEq(c.ski, si.sidSki)) || null;
    if (!leaf) leafFallbackReason = "no cert in CMS matches SignerInfo.sid (SubjectKeyIdentifier)";
  }
  if (!leaf) {
    if (cms.certs.length === 1) {
      leaf = cms.certs[0];
      leafFallbackReason = null;
    } else if (cms.certs.length > 1) {
      // Multiple certs and sid didn't match — bail rather than guess. Better
      // to surface a CMS check failure than silently pick the wrong cert.
      throw new Error(leafFallbackReason || "could not match SignerInfo.sid to any cert in CMS");
    } else {
      throw new Error("no certificates in CMS");
    }
  }
  // CA candidate = any cert whose subject matches the leaf's issuer (and that
  // isn't the leaf itself). For self-signed CAs in test fixtures this can
  // collapse to the same cert; treat that as "no separate CA in CMS".
  const ca = cms.certs.find((c) => c !== leaf && bytesEq(c.subjectDer, leaf.issuerDer)) || null;

  // Parse the TST genTime EARLY so the chain check (below) can prefer it over
  // the signer-claimed signingTime when deciding "was the cert valid at
  // signing time?". Full TST CMS verification (issue #2) runs as Check 3.
  // A document timestamp IS the TimeStampToken, so its genTime comes from the
  // outer CMS eContent rather than from a signature-time-stamp unsignedAttr.
  let tstSignedAt = null;
  let tstInfoEarly = null;
  let tstAttrEarly = null;
  let signatureTst = null;
  let signatureTstError = null;
  if (isDocTs) {
    try {
      tstInfoEarly = extractTstInfo(sig.cmsDer);
      tstSignedAt = tstInfoEarly.genTime;
    } catch {
      // leave tstSignedAt null; the TST check below will report the parse error
    }
  } else {
    tstAttrEarly = findAttr(si.unsignedAttrs, OID.signatureTimeStampToken);
    if (tstAttrEarly) {
      try {
        signatureTst = await verifyTimestampCms(tstAttrEarly.valueRawWithHeader);
        const algorithm = DIGEST_INFO[signatureTst.imprintHashOid];
        if (!algorithm || !bytesEq(signatureTst.imprint, await digestBytes(algorithm.name, si.signatureBytes))) {
          throw new Error("TST messageImprint does not match the outer signature");
        }
        // Only a trusted, signature-bound TST can determine certificate
        // validity or date an OpenTimestamps/PQ commitment.
        if (signatureTst.trusted) tstSignedAt = signatureTst.genTime;
      } catch (error) {
        signatureTstError = error;
      }
    }
  }
  // Signer-claimed time: the CMS signing-time attribute (legacy seals), else
  // the signature dictionary /M — PAdES baseline forbids the attribute, so
  // seals from 2026-12 carry the time only in /M (covered by the ByteRange)
  // and the TST.
  const signingTimeAttr = findAttr(si.signedAttrs, OID.signingTimeAttr);
  const signerClaimedAt = signingTimeAttr
    ? decodeTime(signingTimeAttr.buf, signingTimeAttr.valueTlv)
    : parsePdfDate(parseSigDictField(sig.sigDictText || "", "M"));

  // ---- Check 1: cryptographic signature (universal: RSA + ECDSA).
  // Enforces (in order): supported sigAlg, well-formed SignedAttributes,
  // contentType attr == encapContentInfo.eContentType (RFC 5652 §11.1),
  // signingCertificateV2.ESSCertIDv2.certHash == SHA-256(leafDer)
  // (RFC 5126 / RFC 5035, PAdES-required), outer SignerInfo signature
  // cryptographically verifies against the leaf SPKI, messageDigest attr
  // matches the digest of the ByteRange. Any one of those failing → FAIL.
  let cmsState = "fail";
  let cmsOk = false;
  let cmsDetail = "";
  let verifyParams = null;
  let spkiInfo = null;
  // SignerInfo.digestAlgorithm and the digest it actually produced. Kept
  // apart from TSTInfo.messageImprint, which names its own hash.
  let signerDigest = null;
  try {
    if (docTsMismatch) throw new Error(DOC_TS_CONTENT_MISMATCH);
    if (sig.byteRange?.a !== 0) {
      throw new Error("ByteRange starts after offset 0 — unsigned leading PDF bytes could affect the displayed document");
    }
    if (!si.signedAttrsAsHashed) throw new Error("SignedAttributes missing");
    if (!si.digestAlgOid) throw new Error("SignerInfo.digestAlgorithm missing");
    verifyParams = pickVerifyParams({
      sigAlgOid: si.sigAlgOid,
      digestOid: si.digestAlgOid,
      sigAlgParams: si.sigAlgParamsTlv ? { paramsBuf: si.sigAlgParamsBuf, paramsTlv: si.sigAlgParamsTlv } : null,
    });
    spkiInfo = parseSpki(leaf.spkiDer);
    // contentType attr — must be present AND equal encapContentInfo.eContentType.
    const ctAttr = findAttr(si.signedAttrs, OID.contentTypeAttr);
    if (!ctAttr) throw new Error("contentType SignedAttribute missing (RFC 5652 §11.1)");
    const ctValOid = decodeOid(ctAttr.buf, ctAttr.valueTlv.start, ctAttr.valueTlv.end);
    if (cms.encapContentTypeOid && ctValOid !== cms.encapContentTypeOid) {
      throw new Error(`contentType attr (${ctValOid}) != encapContentInfo.eContentType (${cms.encapContentTypeOid})`);
    }
    // signingCertificate(V2) — when present, binds the SignerInfo to a hash
    // of the leaf cert. RFC 5126 §5.7.3 + ETSI EN 319 122-1 §5.2.2.3 make
    // it mandatory for PAdES-B-B specifically, but pure CMS (RFC 5652
    // §5.3) only requires contentType + messageDigest. Many production
    // signers (Docuten, older Acrobat, plain CAdES) emit signatures
    // without it. So: ENFORCE the leaf binding WHEN the attribute is
    // present; treat absence as a profile-conformance note, not a
    // verification failure. Adobe Reader behaves the same way.
    const scv2 = findAttr(si.signedAttrs, OID.signingCertificateV2);
    const scv1 = scv2 ? null : findAttr(si.signedAttrs, OID.signingCertificate);
    if (scv2) {
      const certHash = extractEssCertIdV2Hash(scv2.buf, scv2.valueTlv);
      if (!certHash) throw new Error("signingCertificateV2 ESSCertIDv2.certHash unparseable");
      const leafHash = new Uint8Array(await crypto.subtle.digest("SHA-256", leaf.der));
      if (!bytesEq(certHash, leafHash)) {
        throw new Error("signingCertificateV2 ESSCertIDv2.certHash does not match SHA-256 of leaf cert — leaf substitution attempt");
      }
    } else if (scv1) {
      // Legacy ESS v1: ESSCertID.certHash is SHA-1 of the leaf cert. SHA-1
      // is broken for collision resistance in adversarial contexts, but
      // for a "pointer to which cert in the certs set is the signer's"
      // it's still meaningful — the actual signature uses SHA-256 and the
      // leaf is verified cryptographically below.
      const certHash = extractEssCertIdV2Hash(scv1.buf, scv1.valueTlv);
      // The attribute is present, so its leaf binding MUST be enforceable: an
      // unparseable or non-20-byte certHash cannot be silently waved through
      // while the detail below still claims "leaf-binding enforced".
      if (!certHash || certHash.length !== 20) {
        throw new Error("signingCertificate v1 ESSCertID.certHash unparseable or not 20 bytes (SHA-1)");
      }
      const leafSha1 = new Uint8Array(await crypto.subtle.digest("SHA-1", leaf.der));
      if (!bytesEq(certHash, leafSha1)) {
        throw new Error("signingCertificate v1 ESSCertID.certHash does not match SHA-1 of leaf cert");
      }
    }
    const pubKey = await importPublicKey(leaf.spkiDer, spkiInfo, verifyParams);

    const verifyInput = buildVerifyInput(si.signatureBytes, si.signedAttrsAsHashed, verifyParams, spkiInfo);
    let ok = await verifyDetached(pubKey, verifyInput);
    if (!ok && verifyParams.kind === "RSA") {
      // Fallback for the DigestInfo-without-NULL-parameter encoding (Polish
      // QTSP "Profil Zaufany" seals, some BouncyCastle outputs). Adobe
      // accepts both; WebCrypto only accepts the with-NULL form.
      ok = await rsaPkcs1V15LooseVerify(leaf.spkiDer, si.signatureBytes, si.signedAttrsAsHashed, verifyParams.hashName);
    }
    if (!ok) throw new Error(`${verifyParams.kind} signature verification failed`);
    // Cross-check messageDigest. For a detached CMS/PAdES signature it is the
    // digest of the ByteRange. For a document timestamp the CMS eContent IS
    // the TSTInfo, so messageDigest covers that TSTInfo and the ByteRange
    // digest is checked later against TSTInfo.messageImprint. Comparing the
    // two directly is a false "document was modified" on every valid
    // DocTimeStamp. The digest algorithm is SignerInfo.digestAlgorithm (the
    // PSS hash for RSA-PSS; Ed25519/Ed448 still use digestAlgorithm).
    const mdAttr = findAttr(si.signedAttrs, OID.messageDigestAttr);
    if (!mdAttr) throw new Error("messageDigest attribute missing");
    const expectedMd = mdAttr.valueBytes;
    const mdHashName = verifyParams.hashName || (DIGEST_INFO[si.digestAlgOid] && DIGEST_INFO[si.digestAlgOid].name);
    if (!mdHashName) throw new Error("cannot determine digest for messageDigest cross-check");
    let actualMd;
    let mdCovers;
    if (isDocTs) {
      const { eContent: tstInfoBytes } = tstInfoEarly || extractTstInfo(sig.cmsDer);
      actualMd = await digestBytes(mdHashName, tstInfoBytes);
      signerDigest = { name: mdHashName, hex: toHex(actualMd) };
      if (!bytesEq(expectedMd, actualMd)) {
        throw new Error(`messageDigest (${mdHashName} = ${signerDigest.hex.slice(0, 16)}…) does not match digest of encapsulated TSTInfo`);
      }
      mdCovers = "encapsulated TSTInfo";
    } else {
      actualMd = await digestSignedRegion(mdHashName);
      if (!bytesEq(expectedMd, actualMd)) {
        throw new Error(`messageDigest (${mdHashName}) does not match ByteRange digest — document was modified after signing`);
      }
      mdCovers = "ByteRange";
    }
    cmsOk = true;
    const algLabel = describeAlg(verifyParams, spkiInfo);
    const extras = [];
    if (scv2) {
      cmsState = "ok";
      extras.push("signingCertificateV2 leaf-binding enforced");
    } else if (scv1) {
      cmsState = "ok";
      extras.push("signingCertificate v1 leaf-binding enforced (legacy ESS / SHA-1)");
    } else {
      // The signature verifies, but with NO signingCertificate(V2) attribute
      // the leaf is bound to this SignerInfo only by sid (issuer + serial) —
      // unsigned CMS metadata, weaker than a signed certificate hash. Surface
      // it as a caveat (yellow), not a clean green. The wording depends on the
      // /SubFilter: ETSI.CAdES.detached *declares* PAdES, so omitting the ESS
      // attribute is a real conformance defect; adbe.pkcs7.* is legacy Adobe
      // PKCS#7, where signingCertificateV2 is genuinely optional — there it is
      // "valid CMS, just not PAdES", not "broken".
      cmsState = "warn";
      const subFilter = parseSigDictName(sig.sigDictText || "", "SubFilter");
      const sidNote = "the leaf is bound to this signature only by the unsigned SignerInfo.sid (issuer + serial), not a signed certificate hash";
      if (subFilter === "ETSI.CAdES.detached") {
        extras.push(`SubFilter is ETSI.CAdES.detached (declares PAdES) yet carries no signingCertificate(V2) attribute — NOT PAdES-conformant (ETSI EN 319 122-1 §5.2.2 makes signingCertificateV2 mandatory); ${sidNote}`);
      } else if (subFilter && subFilter.startsWith("adbe.")) {
        extras.push(`legacy Adobe PKCS#7 signature (SubFilter ${subFilter}) — valid CMS, but not a PAdES signature: no signingCertificate(V2) attribute (optional for this SubFilter, mandatory for PAdES), so ${sidNote}`);
      } else if (isDocTs) {
        extras.push(`document timestamp without a signingCertificate(V2) attribute — the TSA certificate is bound only by SignerInfo.sid; ${sidNote}`);
      } else {
        extras.push(`no signingCertificate(V2) attribute present — basic CMS, not PAdES-conformant; ${sidNote}`);
      }
    }
    extras.push(`contentType attr = ${ctValOid}`);
    const signerLabel = isDocTs ? "the TSA certificate" : "leaf SPKI";
    cmsDetail = `${algLabel} over SignedAttributes verifies against ${signerLabel}; messageDigest attr matches ${mdHashName}(${mdCovers}) (${toHex(actualMd).slice(0, 16)}…); ${extras.join("; ")}.`;
    if (sig.hasUnsignedAppend) {
      cmsState = "fail";
      cmsDetail += ` ByteRange ends at byte ${sig.byteRangeEnd}; unsigned bytes were appended after the signed revision and have not been verified.`;
    }
  } catch (e) {
    cmsDetail = "FAILED: " + e.message;
  }
  // An empty signature dictionary must not become a silent green pass.
  // docTsMismatch already failed CMS above when the token walk claimed a
  // document timestamp. Any other unparsed dictionary is a warning. The
  // warning does not clear cmsOk: cryptographic success still decides
  // whether an unauthenticated attribute (the OpenTimestamps anchor) can
  // fail the document.
  if (sig.dictUnparsed && cmsState !== "fail") {
    cmsState = "warn";
    cmsDetail += " Signature dictionary could not be parsed; /Type and /SubFilter were not read, so this is not a clean pass.";
  }

  // ---- Check 2: certificate chain.
  // Robust against AATL-anchored signatures where the root lives in Adobe's
  // local trust store and isn't embedded in the CMS — that case is INFO, not
  // FAIL. Only an explicit issuer/subject mismatch OR a forged cert signature
  // is FAIL. For the trust-time decision we PREFER the TST genTime over the
  // signer-claimed signingTime (PAdES requires it when present) — see below.
  let chainState = "fail";
  let chainOk = false;
  let chainDetail = "";
  let tsaUnanchored = false;
  let freeSignCaPinned = false;
  let caArchivedSha256 = null;
  try {
    const selfSigned = bytesEq(leaf.issuerDer, leaf.subjectDer);
    if (selfSigned) {
      // A self-signed leaf is internally consistent at best — we explicitly
      // flag this as WARN, not INFO (issue #31 from /cr). Anyone can make a
      // self-signed cert claiming any subject or SAN email; a green-looking
      // tile would invite impersonation. Crypto-verify the self-signature so
      // a tampered self-signed cert is still surfaced as FAIL.
      const sigCheck = await verifyCertSignature(leaf, leaf);
      if (!sigCheck.ok) throw new Error("self-signed leaf signature failed cryptographic verification: " + sigCheck.detail);
      chainState = "warn";
      if (looksLikePlatformSeal(leaf)) {
        // The freesign_verified_seal platform e-seal on a legacy self-signed
        // cert. It is an ORGANISATIONAL seal, not a personal signature — it
        // makes no individual-identity claim (no typed name, no SAN email), so
        // the generic "displayed signer identity is un-verified" wording does
        // not apply. The relevant caveat is authenticity of the seal itself.
        chainDetail = `⚠ This is the FreeSign platform e-seal ("${leaf.subjectString}") — an organisational seal, not a personal signature. It attests that the document passed through the FreeSign platform; it deliberately does NOT vouch for any individual's identity (that is the job of the per-user signer certificate and the embedded evidence record). The seal certificate is self-signed (${sigCheck.detail}), so it is not anchored to any public trust root — you can only confirm it is genuinely FreeSign's seal by checking its certificate fingerprint out of band.`;
      } else {
        // A self-signed per-person leaf: here the CN and SAN email ARE
        // identity claims, and self-signed means nobody vouched for them.
        chainDetail = `⚠ Leaf cert is SELF-SIGNED (issuer == subject = "${leaf.subjectString}"). Its self-signature is internally consistent (${sigCheck.detail}), but ANY identity claim in this cert — the typed name, the SAN email — is asserted by the signer themselves with NO third party vouching. Treat the displayed signer identity as un-verified unless you separately confirm you trust the cert's fingerprint out of band.`;
      }
    } else if (!ca) {
      if (isDocTs) {
        // No embedded issuer means we cannot anchor the TSA either. `info`
        // counts as a core pass and would paint the green banner. A document
        // timestamp with no trust root stays the same warning as one whose
        // embedded issuer is not in a trust store this verifier holds.
        tsaUnanchored = true;
        chainState = "warn";
        chainOk = false;
        chainDetail = `Leaf cert subject "${leaf.subjectString}", issuer "${leaf.issuerString}". The TSA issuer certificate is not embedded, so the chain cannot be completed. This verifier holds no AATL/EUTL trust store, so the TSA is not trust-anchored. The timestamp's CMS signature can still be checked against the leaf; trusting that TSA is a policy decision.`;
      } else {
        // We can't cryptographically verify the chain without the issuer cert,
        // but we CAN report the bind shape so the user knows what to look up.
        chainState = "warn";
        chainDetail = `Leaf cert subject "${leaf.subjectString}", issuer "${leaf.issuerString}". Intermediate / root NOT embedded in CMS — for AATL- or EUTL-anchored signatures the chain terminates in the verifier's local trust store. This page cannot complete path validation without the issuer cert; treat this as "structure looks plausible, trust depends on whether you have the issuer in your local store".`;
      }
    } else {
      if (!bytesEq(leaf.issuerDer, ca.subjectDer)) throw new Error("leaf.issuer DN != embedded CA cert subject DN");
      // Cryptographically verify the leaf's signature against the CA's
      // public key — the byte-match alone proves nothing (issue #1 from the
      // /cr review). A forged CA cert with a matching subject DN would
      // otherwise sneak through this branch.
      const sigCheck = await verifyCertSignature(leaf, ca);
      if (!sigCheck.ok) throw new Error("leaf cert signature did not verify against embedded CA: " + sigCheck.detail);
      // RFC 5280 §4.2.1.9 / §4.2.1.3: the issuing CA cert MUST have
      // basicConstraints.cA = TRUE AND keyUsage.keyCertSign asserted. A cert
      // missing either is not authorized to issue subordinate certs; a
      // forged "CA" without these extensions but with a real key would
      // otherwise satisfy the signature check above.
      if (!ca.basicConstraintsCa) throw new Error("embedded CA cert is missing basicConstraints.cA=TRUE");
      if (!ca.keyUsageKeyCertSign) throw new Error("embedded CA cert is missing keyUsage.keyCertSign");
      // The FreeSign CA pin is the trust anchor for *signer* certificates this
      // deployment issued. A document timestamp's signer is a TSA (DigiCert,
      // a private test TSA, …). Pinning that issuer to the FreeSign list fails
      // every third-party DocTimeStamp in the browser, where the pin is loaded.
      // The TSA chain is still checked cryptographically above; public-list
      // membership (AATL / EUTL) stays a policy decision, same as Check 3.
      if (!isDocTs) {
        const trustedFreeSignCas = await fetchTrustedFreeSignCas(loadTrustList);
        if (trustedFreeSignCas) {
          const caSha256 = toHex(await sha256(ca.der));
          const caStatus = trustedFreeSignCas.get(caSha256);
          if (!caStatus) {
            throw new Error("embedded CA cert does not match this deployment's pinned FreeSign CA fingerprint");
          }
          freeSignCaPinned = true;
          if (caStatus === "archived") caArchivedSha256 = caSha256;
        }
      }
      // PAdES: when a TST is present, the AUTHORITATIVE signing time is
      // tstSignedAt (genTime). Fall back to signer-claimed only when no TST.
      const trustTime = tstSignedAt || signerClaimedAt;
      if (trustTime) {
        if (trustTime < leaf.notBefore || trustTime > leaf.notAfter) throw new Error("leaf cert not valid at signing time " + trustTime.toISOString());
        if (trustTime < ca.notBefore || trustTime > ca.notAfter) throw new Error("CA cert not valid at signing time " + trustTime.toISOString());
      }
      const timeSource = tstSignedAt
        ? (isDocTs
          ? `document timestamp genTime ${tstSignedAt.toISOString()} (authoritative for the token)`
          : `TST genTime ${tstSignedAt.toISOString()} (authoritative)`)
        : (signerClaimedAt ? `signer-claimed ${signerClaimedAt.toISOString()} (no TST, unattested)` : "no signing time available");
      chainDetail = `Leaf signature verifies against embedded CA pubkey (${sigCheck.detail}). DN match on Issuer/Subject. Leaf validity: ${leaf.notBefore.toISOString()} → ${leaf.notAfter.toISOString()}. Checked against: ${timeSource}.`;
      if (isDocTs) {
        // Cryptographic path validation is not a trust anchor. This verifier
        // has no AATL/EUTL store, and the FreeSign signer-CA pin does not
        // apply to a TSA. A green "third-party attested" result would claim
        // a trust decision we did not make. Warn, the same way an unanchored
        // signer chain withholds a clean pass.
        tsaUnanchored = true;
        chainState = "warn";
        chainOk = false;
        chainDetail += " Document-timestamp TSA chain: the embedded issuer's signature was checked and is not compared to this deployment's FreeSign signing CA. This verifier holds no AATL/EUTL trust store, so the TSA is not trust-anchored. The timestamp is cryptographically valid; trusting that TSA is a policy decision.";
      } else {
        chainState = "ok";
        chainOk = true;
      }
      if (caArchivedSha256) {
        chainDetail += ` Issuing CA is an ARCHIVED FreeSign CA (SHA-256 ${caArchivedSha256}) — retired from signing after a CA rotation, still trusted for verifying documents it signed.`;
      }
    }
  } catch (e) {
    chainDetail = "FAILED: " + e.message;
  }


  // ---- Check 3: RFC 3161 timestamp (PAdES-B-T), or a PDF document timestamp.
  // A signature-time-stamp is an unsignedAttr whose TST messageImprint is
  // digest(outer SignerInfo.signature). A document timestamp (/DocTimeStamp,
  // /SubFilter /ETSI.RFC3161, eContentType id-ct-TSTInfo) has no such
  // attribute: the CMS itself is the TimeStampToken, and messageImprint is
  // the digest of the ByteRange. The imprint hash is the one TSTInfo
  // declares, not assumed SHA-256. Either form also requires the TST
  // SignerInfo signature to verify against the embedded TSA cert, and that
  // cert to be valid at TSTInfo.genTime.
  // The verifier can authenticate the issuer against its timestamping CA
  // pins. Other cryptographically intact timestamps need policy review.
  // PAdES-B-B is valid PAdES — it just doesn't carry a TST. Absent → INFO.
  let tstState = "fail";
  let tstOk = false;
  let documentTsaTrusted = false;
  let tstDetail = "";
  try {
    if (docTsMismatch) throw new Error(DOC_TS_CONTENT_MISMATCH);
    if (isDocTs) {
      // The signature dictionary's /Contents is the TimeStampToken. There is
      // no outer CAdES signature and no signature-time-stamp unsignedAttr:
      // messageImprint binds the token to the ByteRange, and the CMS
      // signature (Check 1, repeated here against the TSA cert) binds the
      // TSA to the TSTInfo. The imprint hash is independent of the CMS
      // signer digest recorded in signerDigest.
      const tstInfo = tstInfoEarly || extractTstInfo(sig.cmsDer);
      const imprintHashInfo = DIGEST_INFO[tstInfo.imprintHashOid];
      if (!imprintHashInfo) throw new Error("unsupported document timestamp messageImprint hash OID " + tstInfo.imprintHashOid);
      const docDigest = await digestSignedRegion(imprintHashInfo.name);
      const imprintHex = toHex(tstInfo.imprint);
      const signerNote = signerDigest
        ? `CMS signer digest ${signerDigest.name} = ${signerDigest.hex.slice(0, 16)}…`
        : "CMS signer digest was not established";
      if (!bytesEq(tstInfo.imprint, docDigest)) {
        throw new Error(`document timestamp messageImprint (${imprintHashInfo.name} = ${imprintHex.slice(0, 16)}…) does not match ${imprintHashInfo.name}(ByteRange) — document was modified after the timestamp. ${signerNote}`);
      }
      const tsaCheck = await verifyTimestampCms(sig.cmsDer, { documentTimestamp: true });
      const genTime = tsaCheck.genTime;
      documentTsaTrusted = tsaCheck.trusted;
      tsaUnanchored = !documentTsaTrusted;
      if (documentTsaTrusted) {
        chainState = "ok";
        chainOk = true;
        chainDetail = "TSA signer chains to a pinned timestamping CA at genTime.";
      }
      if (genTime) tstSignedAt = genTime;
      const tsaSubject = tsaCheck.signerCert ? tsaCheck.signerCert.subjectString : "(no TSA cert embedded)";
      tstState = "ok";
      tstOk = true;
      const trust = tsaCheck.trusted ? "The TSA chains to a pinned timestamping CA." : "The TSA is not trust-anchored.";
      tstDetail = `RFC 3161 document timestamp cryptographically verified. TSA: ${tsaSubject}. genTime: ${genTime.toISOString()}. ${signerNote}. messageImprint ${imprintHashInfo.name} = ${imprintHex.slice(0, 16)}… matches ${imprintHashInfo.name}(ByteRange). Timestamp token signature: ${tsaCheck.detail}. A document timestamp is the TimeStampToken itself (eContentType id-ct-TSTInfo): the CMS signer digest covers the encapsulated TSTInfo, and TSTInfo.messageImprint covers the signed revision. Those two digests are independent. ${trust}`;
    } else if (!tstAttrEarly) {
      tstState = "info";
      tstDetail = "No RFC 3161 TimeStampToken embedded. This is a PAdES-B-B signature — valid PAdES, just without an embedded TSA timestamp. The signingTime attribute (if present) is signer-claimed, not third-party attested. Many B-B signatures get an LTV/T upgrade later.";
    } else {
      if (signatureTstError) throw signatureTstError;
      tstState = signatureTst.trusted ? "ok" : "warn";
      tstOk = signatureTst.trusted;
      const trust = signatureTst.trusted
        ? "The TSA certificate chains to a pinned timestamping CA."
        : "The TSA is not trust-anchored. Its genTime is not used as signing time.";
      const qualified = signatureTst.trusted && signatureTst.qualifiedLabel ? `${signatureTst.qualifiedLabel}. ` : "";
      tstDetail = `${qualified}RFC 3161 token bound to the outer signature. TSA: ${signatureTst.signerCert.subjectString}. genTime: ${signatureTst.genTime.toISOString()}. ${trust}`;
    }
  } catch (e) {
    if (isDocTs) tstSignedAt = null;
    tstDetail = "FAILED: " + e.message;
  }

  const byteRangeDigest = await digestSignedRegion("SHA-256");
  signedRegion = null;
  // ---- Check 4: OpenTimestamps / Bitcoin anchor (FreeSign-specific bonus).
  // No other signing vendor embeds this attribute today. The OTS attribute
  // itself is just a commitment — anyone can synthesize one with the right
  // shape. Only a Bitcoin block-header attestation is cryptographic evidence
  // a third party didn't backdate the file. So:
  //   - Absent → INFO ("not a FreeSign signature, this anchor doesn't apply").
  //   - Calendar-only present, no Bitcoin attestation yet → INFO ("provisional,
  //     calendar promise to upgrade; this verifier won't call it green").
  //   - Replayable Bitcoin attestation whose digest matches the block Merkle root → OK.
  //   - Malformed / digest mismatch / etc. → FAIL.
  let otsState = "fail";
  let otsOk = false;
  let otsDetail = "";
  let otsBlockHash = null;
  try {
    const otsAttr = findAttr(si.unsignedAttrs, OID.freeSignOtsCommitment);
    if (!otsAttr) {
      otsState = "info";
      otsDetail = "No OpenTimestamps Bitcoin anchor (unsignedAttribute 1.3.6.1.4.1.65834.1.1) — this is a FreeSign-specific bonus. Adobe Sign / DocuSign / GlobalSign / QTSP signatures don't use it; their RFC 3161 timestamp is the durability layer. Doesn't reduce the validity of this signature.";
    } else {
      if (otsAttr.valueTlv.tag !== 0x04) throw new Error("OTS attribute value is not OCTET STRING");
      const otsBytes = otsAttr.valueBytes;
      const signingTimeMs = tstSignedAt ? tstSignedAt.getTime() : (signerClaimedAt ? signerClaimedAt.getTime() : null);
      const otsEval = await evaluateEmbeddedOtsProof(otsBytes, byteRangeDigest, {
        signingTimeMs, skipCalendarUpgrade: skipOtsCalendarUpgrade, signal: otsSignal,
      });
      otsState = otsEval.state;
      otsOk = otsEval.ok;
      otsDetail = otsEval.detail;
      otsBlockHash = otsEval.blockHash;
    }
  } catch (e) {
    otsDetail = "FAILED: " + e.message;
  }
  // Same unauthenticated-attribute reasoning as Check 4b below: this attribute
  // sits in the mutable /Contents gap, so a broken one is only evidence about
  // the DOCUMENT when the classical signature is broken too. With an intact
  // signature, a mismatched or malformed anchor means someone appended or
  // corrupted an attribute that no signature vouches for — which anyone can do
  // to any signed PDF, FreeSign's or not. Report it, don't fail the document
  // over it. (When the document really was altered, Check 1 fails and this
  // stays a failure, so genuine tampering is still surfaced twice.)
  if (otsState === "fail" && cmsOk) {
    otsState = "warn";
    otsOk = false;
    otsDetail += " The classical signature above is intact, so this anchor — which it does not cover, and which anyone can append — is reported rather than treated as evidence against the document.";
  }

  // ---- Check 4b: the SignedAttributes OpenTimestamps anchor
  // (unsignedAttribute 1.3.6.1.4.1.65834.1.5) — same OpenTimestamps machinery,
  // different commitment, and its MEANING is the post-quantum one.
  //
  // The anchor above dates the DOCUMENT. It does not date the *attributes*: an
  // adversary with a quantum computer could forge a whole new CMS over the same
  // bytes — new leaf key, new ML-DSA key, new commitment — and the document
  // anchor would still check out. This one commits to SHA-256(SignedAttributes),
  // which covers the messageDigest, the signingCertificateV2 binding to the
  // signer's certificate AND the post-quantum public-key commitment. It is the
  // hash-based (therefore quantum-resistant) evidence that this exact attribute
  // set existed before such a machine did.
  //
  // Verdict placement: it is folded into `checks.ots` rather than given a
  // seventh tile — it is an OpenTimestamps anchor, evaluated by exactly the same
  // code, and a second Bitcoin tile would say "waiting" next to the first one
  // for the same hour after signing. It can only ever make the OTS verdict
  // WORSE (a mismatched or malformed proof fails it, like a mismatched document
  // anchor already does); a healthy one adds a sentence here and one in the
  // post-quantum check's detail. Absent → informational, never a downgrade:
  // every PDF sealed before this shipped, and every non-FreeSign signature,
  // lacks it.
  let otsSignedAttrsState = "info";
  let otsSignedAttrsDetail = "";
  let otsSignedAttrsBlockHash = null;
  let otsSignedAttrsPresent = false;
  try {
    const saAttr = findAttr(si.unsignedAttrs, OID.freeSignSignedAttrsOtsCommitment);
    if (!saAttr) {
      otsSignedAttrsDetail = "No SignedAttributes OpenTimestamps anchor (unsignedAttribute 1.3.6.1.4.1.65834.1.5) — the FreeSign-specific proof that the signed attributes (and with them any post-quantum key commitment) existed at a given time. Absent from every non-FreeSign signature and from FreeSign seals made before this anchor shipped; it does not reduce this signature's validity.";
    } else {
      otsSignedAttrsPresent = true;
      if (saAttr.valueTlv.tag !== 0x04) throw new Error("SignedAttributes OTS attribute value is not OCTET STRING");
      if (!si.signedAttrsAsHashed) throw new Error("SignedAttributes missing — nothing for this anchor to commit to");
      const signedAttrsDigest = await sha256(si.signedAttrsAsHashed);
      const signingTimeMsForSa = tstSignedAt ? tstSignedAt.getTime() : (signerClaimedAt ? signerClaimedAt.getTime() : null);
      const saEval = await evaluateEmbeddedOtsProof(saAttr.valueBytes, signedAttrsDigest, {
        signingTimeMs: signingTimeMsForSa,
        commitmentLabel: "SHA-256(SignedAttributes)",
        skipCalendarUpgrade: skipOtsCalendarUpgrade,
        signal: otsSignal,
      });
      otsSignedAttrsState = saEval.state;
      otsSignedAttrsBlockHash = saEval.blockHash;
      otsSignedAttrsDetail = `SignedAttributes anchor: ${saEval.detail}`;
    }
  } catch (e) {
    otsSignedAttrsState = "fail";
    otsSignedAttrsDetail = "SignedAttributes anchor FAILED: " + e.message;
  }
  // A broken anchor only drags the OTS verdict down when the classical
  // signature ALSO failed — i.e. when the document itself really changed.
  //
  // Otherwise the classical signature is intact and this attribute lives in the
  // mutable /Contents gap, so its mere presence is unauthenticated: anyone can
  // append a bogus `…65834.1.5` to ANY signed PDF — an Adobe Sign, DocuSign or
  // QTSP file that never touched FreeSign — without breaking a single
  // signature. Failing on it would hand an unauthenticated third party the
  // power to flip a perfectly valid document's verdict to FAIL. Nothing inside
  // signedAttrs promises that an anchor exists, so there is no authenticated
  // hook to appeal to; the honest verdict is "present, not usable, ignored".
  // (Same reasoning as the post-quantum signature attribute below — see the
  // "Deliberately WARN, not FAIL" note there.)
  if (otsSignedAttrsState === "fail" && !cmsOk) {
    otsState = "fail";
    otsOk = false;
  } else if (otsSignedAttrsState === "fail") {
    otsSignedAttrsState = "warn";
    otsSignedAttrsDetail += " The classical signature above is intact, so this attribute — which is not covered by it and can be appended by anyone — is ignored rather than treated as evidence against the document.";
    if (otsState !== "fail") otsState = "warn";
    otsOk = false;
  }
  otsDetail = `${otsDetail} ${otsSignedAttrsDetail}`.trim();

  // ---- FreeSign signing-evidence record (signedAttribute 1.3.6.1.4.1.65834.1.2).
  // The pre-seal ceremony JSON the browser produced is embedded by /seal into
  // THIS signer's CMS signedAttrs. Because signedAttrs are covered by the
  // outer CMS signature, changing the evidence in the PDF /Contents gap now
  // invalidates Check 2 instead of producing a forged-but-verified record. We
  // still re-verify the browser ECDSA signature inside the evidence as a
  // second, independent check of the ceremony payload.
  let evidenceState = "info";
  let evidenceDetail = "";
  let evidenceData = null;
  try {
    const signedEvAttr = findAttr(si.signedAttrs, OID.freeSignEvidence);
    const unsignedEvAttr = findAttr(si.unsignedAttrs, OID.freeSignEvidence);
    const evAttr = signedEvAttr || unsignedEvAttr;
    if (!evAttr) {
      evidenceState = "info";
      evidenceDetail = "No FreeSign evidence record (signedAttribute 1.3.6.1.4.1.65834.1.2). Pre-embedding PDFs and non-FreeSign signatures don't carry one — it does not reduce signature validity.";
    } else if (!signedEvAttr) {
      // `warn`, not `fail`: an unsignedAttr is outside the signature, so ANYONE
      // can append one to any signed PDF — failing here would let a third party
      // flip an intact signature red (same reasoning as the PQ signature and
      // the …65834.1.5 anchor). FreeSign seals made before the evidence moved
      // into signedAttrs carry it here legitimately; either way it is ignored.
      evidenceState = "warn";
      evidenceDetail = "FreeSign evidence record is present only as a CMS unsignedAttribute — the location FreeSign used before the record moved into the signed attributes. That location is not covered by the CMS signature and can be modified (or appended by anyone) without invalidating it, so this record is ignored rather than trusted. The signature itself is unaffected; seals made today embed the record as a signedAttribute.";
    } else {
      if (evAttr.valueTlv.tag !== 0x04) throw new Error("evidence attribute value is not OCTET STRING");
      const ev = JSON.parse(new TextDecoder().decode(evAttr.valueBytes));
      evidenceData = ev;
      const cp = ev.canonical_payload;
      const jwk = ev.public_key_jwk;
      const sigB64u = ev.signature_base64url;
      if (!cp || !jwk || !sigB64u) {
        evidenceState = "warn";
        evidenceDetail = `Evidence record embedded (signer "${ev.signer_name || "?"}", schema ${ev.schema || "?"}) but missing canonical_payload / public_key_jwk / signature — cannot re-verify its primary signature here.`;
      } else {
        const key = await crypto.subtle.importKey(
          "jwk", { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
          { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"],
        );
        const sigStd = String(sigB64u).replace(/-/g, "+").replace(/_/g, "/");
        const sigBin = atob(sigStd + "=".repeat((4 - sigStd.length % 4) % 4));
        const sigBytes = Uint8Array.from(sigBin, (c) => c.charCodeAt(0));
        const msg = new TextEncoder().encode(canonicalJson(cp));
        const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sigBytes, msg);
        if (ok) {
          // Bind the record to THIS signature. The per-user FreeSign seal
          // (signer_certificate variant) mints a fresh leaf cert per signer
          // with Subject CN = the typed name, and the evidence
          // canonical_payload carries the same name. The evidence attribute is
          // a signedAttribute here, but the record's own ECDSA signature is
          // independent of this CMS, so a whole record could have been carried
          // over into a different signer's seal — verifying its own
          // self-signature does not prove it belongs here. A name mismatch is
          // a transplant: fail it instead of showing it as this signer's.
          //
          // EXCEPTION: the legacy self-signed freesign_verified_seal variant
          // (/platform-seal route) signs every document with ONE shared platform
          // certificate ("(Free)Sign Platform Seal") — its CN is deliberately
          // not a person, so a name mismatch there is expected. CA-issued
          // certificates must not get this exception from spoofable subject
          // text alone; otherwise transplanted evidence could be accepted for
          // an attacker-controlled "platform seal" leaf.
          const evName = String(cp.signer_name || "").trim();
          const certName = String(leaf.subjectCn || "").trim();
          const isPlatformSeal = looksLikePlatformSeal(leaf);
          if (!isPlatformSeal && evName && certName && evName !== certName) {
            evidenceState = "fail";
            evidenceDetail = `FreeSign evidence record's own ECDSA signature verifies, but the record names signer "${evName}" while this signature's certificate names "${certName}" — the record does not belong to this CMS (transplanted from another signature).`;
          } else {
            evidenceState = "ok";
            // Report the cryptographically-VERIFIED values from canonical_payload
            // (covered by the signature we just checked), not the cosmetic
            // top-level copies (which are not signed and could be edited).
            const identity = (ev.identity_method === "passkey" || ev.webauthn_assertion)
              ? "passkey (biometric / device PIN)"
              : `email OTP verified ${cp.otp_verified_at || "?"}`;
            const bindingClause = isPlatformSeal
              ? `the record names signer "${evName || "?"}" — this document carries the shared FreeSign Platform Seal certificate (one cert for every signer), so the certificate itself cannot bind the record to an individual by name; the record's own ECDSA signature is what stands behind it`
              : `the record's signer name matches this signature's certificate`;
            evidenceDetail = `FreeSign evidence record verified — the primary ECDSA P-256 signature over canonical_payload checks out against the embedded public_key_jwk, and ${bindingClause}. Signer "${cp.signer_name || "?"}", consent ${cp.consent_version || "?"}, identity: ${identity}. This is the signer's own pre-seal ceremony record, embedded in their CMS — extractable and checkable with no FreeSign server call. Fields outside canonical_payload (request fingerprint, etc.) are contextual and not covered by this signature.`;
            // Stage 6E: a passkey signer also carries a WebAuthn assertion.
            // Re-verify it — ECDSA signature against the embedded COSE key,
            // challenge against SHA-256(canonical_payload) — so a tampered
            // assertion FAILS here instead of being shown as fact.
            if (ev.webauthn_assertion) {
              try {
                const wa = await verifyEmbeddedWebauthnAssertion(ev);
                if (wa.ok) {
                  evidenceDetail += ` WebAuthn passkey assertion re-verified — ${wa.detail}.`;
                } else {
                  evidenceState = "fail";
                  evidenceDetail = `FreeSign evidence record: ${wa.detail}.`;
                }
              } catch (waErr) {
                evidenceState = "fail";
                evidenceDetail = `FreeSign evidence record: passkey assertion check failed — ${waErr.message}.`;
              }
            }
            // FS-3: the record must name the document this signature was
            // appended to (public/verify-document-binding.js). Needs the file.
            if (evidenceState === "ok" && sig.pdfBytes && Number.isInteger(sig.bracketStart)) {
              const binding = await evaluateDocumentBinding({
                pdfBytes: sig.pdfBytes, contentsStart: sig.bracketStart, evidence: ev,
              });
              evidenceState = binding.state;
              evidenceDetail = binding.state === "fail"
                ? `FreeSign evidence record: ${binding.detail}`
                : `${evidenceDetail} ${binding.detail}`;
            }
          }
        } else {
          evidenceState = "fail";
          evidenceDetail = "FreeSign evidence record is present but its primary signature did NOT verify against the embedded public key — the canonical_payload or the signature was altered after signing.";
        }
      }
    }
  } catch (e) {
    evidenceState = "fail";
    evidenceDetail = "FAILED: " + e.message;
  }

  // ---- Check 6: post-quantum co-signature (FreeSign-specific, invariant #14).
  // A pair of attributes: a SIGNED commitment to an ML-DSA public key
  // (…65834.1.3) and the ML-DSA signature itself over the same SignedAttributes
  // the classical signature covers (…65834.1.4, unsigned — a signature cannot
  // be inside the bytes it signs).
  //
  // What the pair is worth: today the classical ECDSA/RSA signature binds the
  // ML-DSA key to this signer, and a TST + the OpenTimestamps anchor date that
  // binding. If ECDSA/RSA later falls to a quantum computer, the ML-DSA
  // signature still ties this exact document to a key that was provably
  // committed to before that happened. It adds nothing to today's validity —
  // absent → INFO, never a downgrade.
  //
  // Both halves must agree: an ML-DSA signature with no signed commitment is
  // unbound (anyone could mint one), and a commitment with no signature means
  // the PQ half was stripped out of the mutable /Contents gap after signing.
  // Both are FAIL — this attribute pair is FreeSign's own, so a broken pair is
  // never "some other vendor's PDF".
  let pqState = "info";
  let pqDetail = "";
  try {
    const commitAttr = findAttr(si.signedAttrs, OID.freeSignPqCommitment);
    const pqSigAttr = findAttr(si.unsignedAttrs, OID.freeSignPqSignature);
    if (!commitAttr && !pqSigAttr) {
      pqDetail = "No post-quantum co-signature (signedAttribute 1.3.6.1.4.1.65834.1.3 + unsignedAttribute 1.3.6.1.4.1.65834.1.4). This is a FreeSign-specific addition — no other signing vendor emits one today, and no PDF viewer requires it. Its absence says nothing about this signature's validity.";
    } else if (commitAttr && !pqSigAttr) {
      pqState = "fail";
      pqDetail = "The signed attributes commit to an ML-DSA public key, but the matching post-quantum signature (unsignedAttribute 1.3.6.1.4.1.65834.1.4) is MISSING. That attribute lives in the mutable /Contents gap, so it can be removed without breaking the classical signature — this document was stripped of its post-quantum half after signing.";
    } else if (!commitAttr && pqSigAttr) {
      // Deliberately WARN, not FAIL. Attribute *presence* in the unsigned set is
      // unauthenticated: anyone can append this attribute to any CMS — including
      // a third-party Adobe/QTSP signature that never touched FreeSign — without
      // breaking a single signature. Failing here would hand an unauthenticated
      // attacker the ability to flip a perfectly valid document's overall verdict
      // to FAIL. An unbound key is worth nothing, so we say so and ignore it.
      // (The mirror case — a signed commitment whose signature attribute is gone
      // — stays FAIL: that one IS authenticated, the signer vouched for a PQ key
      // that is no longer there.)
      pqState = "warn";
      pqDetail = "A post-quantum signature attribute is present but the SIGNED attributes carry no commitment to its public key. Nothing binds that key to this signer — anyone can append such an attribute to any PDF without breaking its signature — so it carries no evidential weight and is ignored here. It does not reduce the validity of the signature above.";
    } else {
      const commit = parsePqCommitment(commitAttr);
      const pqSig = parsePqSignature(pqSigAttr);
      if (commit.algOid !== pqSig.algOid) {
        throw new Error(`algorithm mismatch: commitment says ${commit.algOid}, signature attribute says ${pqSig.algOid}`);
      }
      const impl = await getMlDsa(pqSig.algOid);
      if (pqSig.publicKey.length !== impl.keyBytes) {
        throw new Error(`${impl.label} public key must be ${impl.keyBytes} bytes, got ${pqSig.publicKey.length}`);
      }
      if (pqSig.signature.length !== impl.sigBytes) {
        throw new Error(`${impl.label} signature must be ${impl.sigBytes} bytes, got ${pqSig.signature.length}`);
      }
      const actualHash = await sha256(pqSig.publicKey);
      if (!bytesEq(actualHash, commit.publicKeyHash)) {
        throw new Error("the embedded ML-DSA public key does not match the SHA-256 committed to in the signed attributes — the post-quantum key was swapped after signing");
      }
      if (!si.signedAttrsAsHashed) throw new Error("SignedAttributes missing — nothing for the ML-DSA signature to cover");
      const pqVerified = impl.verify(pqSig.signature, si.signedAttrsAsHashed, pqSig.publicKey);
      if (!pqVerified) throw new Error(`${impl.label} signature did not verify over the SignedAttributes`);
      // Green only when the classical signature verified as well. The commitment
      // that binds this ML-DSA key to the signer IS the classical signature — if
      // that failed, a self-consistent PQ pair proves only that whoever minted
      // the key signed these attributes, which anyone can do. Caveat, not green.
      pqState = cmsOk ? "ok" : "warn";
      const classicalNote = cmsOk
        ? "The classical signature above verifies too, so the key binding holds under today's assumptions"
        : "NOTE: the classical signature above did NOT verify — and that signature is the only thing binding this ML-DSA key to the signer, so on its own this proves only that whoever minted the key signed these attributes";
      // The binding above is only as good as the proof that it was made BEFORE
      // a quantum attacker existed — that proof is the SignedAttributes
      // OpenTimestamps anchor evaluated in the OpenTimestamps check.
      // Only an anchor that reached a Bitcoin block header is quantum-resistant
      // EVIDENCE. A calendar-only anchor ("waiting", the normal state for the
      // first hour or two after signing) is a calendar operator's unconfirmed
      // promise — saying "hash-based, therefore quantum-resistant" about it
      // would be the kind of overclaim this whole page exists to avoid.
      let anchorNote;
      if (!otsSignedAttrsPresent) {
        anchorNote = " These SignedAttributes are not separately OpenTimestamps-anchored (no unsignedAttribute 1.3.6.1.4.1.65834.1.5), so the evidence for WHEN this commitment was made rests on the document anchor and the RFC 3161 timestamp alone.";
      } else if (otsSignedAttrsState === "ok") {
        anchorNote = " These SignedAttributes are themselves anchored into the Bitcoin blockchain (unsignedAttribute 1.3.6.1.4.1.65834.1.5), so the moment this key commitment was made has hash-based — therefore quantum-resistant — evidence behind it, not just the classical signature.";
      } else if (otsSignedAttrsState === "fail" || otsSignedAttrsState === "warn") {
        anchorNote = " WARNING: these SignedAttributes carry an OpenTimestamps anchor (1.3.6.1.4.1.65834.1.5) that did NOT check out — see the OpenTimestamps result above. Treat the timing of this key commitment as attested only by the RFC 3161 timestamp.";
      } else {
        anchorNote = " These SignedAttributes carry an OpenTimestamps anchor (unsignedAttribute 1.3.6.1.4.1.65834.1.5), but it has not reached a Bitcoin block header yet — it is a calendar commitment, typically confirmed within an hour or two of signing. Until then the timing of this key commitment rests on the RFC 3161 timestamp; re-check this PDF later and the anchor becomes independent, quantum-resistant evidence.";
      }
      pqDetail = `${impl.label} (FIPS 204, post-quantum) signature verified over the same SignedAttributes bytes the classical signature covers — so it transitively covers messageDigest = SHA-256(ByteRange), the whole signed revision. The public key (${pqSig.publicKey.length} bytes) matches the SHA-256 committed inside the signed attributes, which binds it to this signer. ${classicalNote}.${anchorNote} Checked locally with @noble/post-quantum — WebCrypto has no ML-DSA yet, in any browser.`;
    }
  } catch (e) {
    if (e instanceof MlDsaUnavailable) {
      // Capability gap, not a verdict about the document — see MlDsaUnavailable.
      pqState = "warn";
      pqDetail = `This PDF carries a post-quantum co-signature, but the ML-DSA implementation could not be loaded, so it was NOT checked: ${e.message}. This says nothing about the document. Under Node, run \`npm install @noble/post-quantum\`; in a browser this means the vendored copy under /vendor/noble/ did not load.`;
    } else {
      pqState = "fail";
      pqDetail = "FAILED: " + e.message;
    }
  }

  // ---- Check 6b: FreeSign post-quantum platform attestation (…65834.1.6).
  // Folded into `pq` like the SignedAttributes anchor folds into `ots`: no
  // tile of its own. Combined verdict: fail if either half fails, else warn if
  // either warns, else ok if either is ok, else info.
  const attestation = await evaluatePqAttestation(si, cmsOk, loadTrustList, {
    present: otsSignedAttrsPresent,
    state: otsSignedAttrsState,
  });
  const pqIdentityBinding = attestation.state === "ok" ? "platform"
    : (pqState === "ok" ? "classical" : null);
  const halves = [pqState, attestation.state];
  const pqCombinedState = halves.includes("fail") ? "fail"
    : halves.includes("warn") ? "warn"
    : halves.includes("ok") ? "ok"
    : "info";
  if (attestation.present) pqDetail = `${pqDetail} ${attestation.detail}`;
  if (pqIdentityBinding === "classical" && !attestation.present) {
    pqDetail += " Identity binding: classical only — this seal carries no verified FreeSign post-quantum attestation (signedAttribute 1.3.6.1.4.1.65834.1.6), so what ties the ML-DSA key to the signer is the classical signature above. Seals made before the attestation shipped do not carry one. Informational; it does not reduce this signature's validity.";
  }

  // Display fields.
  // PAdES: TST genTime is AUTHORITATIVE when present; signer-claimed time is
  // unattested. Display order corrected (issue #25 from /cr): TST first.
  const displayTime = tstSignedAt || signerClaimedAt;
  const sigDict = sig.sigDictText || "";
  const sigDictName = parseSigDictField(sigDict, "Name");
  const sigDictContact = parseSigDictField(sigDict, "ContactInfo");
  // Human-friendly signature algorithm label even when verifyParams isn't
  // populated (issue #29 from /cr). When the OID is recognized but
  // unsupported, we still report something users can google.
  let sigAlgLabel;
  if (verifyParams && spkiInfo) {
    sigAlgLabel = describeAlg(verifyParams, spkiInfo);
  } else {
    sigAlgLabel = sigAlgFriendlyName(si.sigAlgOid) + ` (OID ${si.sigAlgOid})`;
  }

  return {
    cms,
    leaf,
    ca,
    summary: {
      signerName: leaf.subjectCn || sigDictName || "(unknown)",
      // /ContactInfo is "Signer contact" per PDF spec, not specifically email.
      // Prefer the cert's verified rfc822Name SAN; show /ContactInfo only as
      // free-form fallback (issue #30 from /cr).
      signerEmail: leaf.rfc822Name || "(none in cert)",
      signerContact: sigDictContact || "(none)",
      signingTime: displayTime ? displayTime.toISOString() : "(unknown)",
      signingTimeSource: isDocTs && tstSignedAt
        ? (documentTsaTrusted ? "document timestamp (trusted TSA)" : "document timestamp (cryptographically valid; TSA not trust-anchored)")
        : (tstSignedAt ? "TST (third-party attested)" : (signerClaimedAt ? "signer-claimed (unattested)" : "(unknown)")),
      byteRangeSha256: toHex(byteRangeDigest),
      // A document timestamp is not a PAdES-B-B/B-T signature. On its own it
      // is just a document timestamp; covering an earlier signature (or an
      // earlier document timestamp) is the archival half of PAdES-B-LTA.
      cmsProfile: isDocTs
        ? (sig.coversPriorSignature ? "PAdES-B-LTA document timestamp" : "document timestamp")
        : (tstOk ? "PAdES-B-T" : (tstAttrEarly ? "signature timestamp (review)" : "PAdES-B-B")),
      signedCoverage: sig.hasUnsignedAppend ? "Earlier signed revision — unverified unsigned changes"
        : sig.historicalRevision ? "Earlier signed revision — later signatures have separate coverage"
        : sig.hasDssAppend ? "Signed revision + structural DSS-only update"
        : "Entire current revision",
      documentTimestamp: isDocTs,
      sigAlg: sigAlgLabel,
      caSubject: ca ? ca.subjectString : (!bytesEq(leaf.issuerDer, leaf.subjectDer) ? "(not embedded — verify externally)" : "(missing)"),
      selfSignedCertificate: bytesEq(leaf.issuerDer, leaf.subjectDer),
      ...(caArchivedSha256 ? { caArchived: true, caSha256: caArchivedSha256 } : {}),
      platformSeal: looksLikePlatformSeal(leaf),
      ...(tsaUnanchored ? { tsaUnanchored: true } : {}),
    },
    checks: {
      // `intact`: the signed revision's own CMS verified, even when the
      // verdict fails because unsigned bytes follow it (summarizeVerification
      // reports that as modified_after_signing rather than a forgery).
      cms:   { ok: cmsOk && !sig.hasUnsignedAppend, intact: cmsOk, state: cmsState, detail: cmsDetail },
      chain: { ok: chainOk, state: chainState, detail: chainDetail,
        trustAnchored: chainOk && (documentTsaTrusted || freeSignCaPinned), freeSignTrustAnchored: chainOk && freeSignCaPinned },
      tst:   { ok: tstOk,   state: tstState,   detail: tstDetail },
      ots:   {
        ok: otsOk, state: otsState, detail: otsDetail, blockHash: otsBlockHash,
        // The second anchor's own verdict, surfaced for tooling. It has no
        // tile of its own — it can only pull `ots` down (see check 4b).
        signedAttrs: {
          present: otsSignedAttrsPresent,
          state: otsSignedAttrsState,
          detail: otsSignedAttrsDetail,
          blockHash: otsSignedAttrsBlockHash,
        },
      },
      evidence: { ok: evidenceState === "ok", state: evidenceState, detail: evidenceDetail, data: evidenceData },
      pq:    {
        ok: pqCombinedState === "ok", state: pqCombinedState, detail: pqDetail,
        // "platform": a pinned FreeSign attestation verified; "classical": the
        // ML-DSA pair verified but only the classical signature binds it.
        identityBinding: pqIdentityBinding,
        attestation,
      },
    },
  };
}

// FreeSignPqCommitment ::= SEQUENCE { algorithm OID, publicKeyHash OCTET STRING }
// Exported for test/verifier.test.mjs — hostile attribute bytes reach these
// parsers directly, so their failure modes are worth pinning.
export function parsePqCommitment(attr) {
  if (!attr.valueTlv) throw new Error("PQ commitment attribute has an empty value SET");
  if (attr.valueTlv.tag !== 0x30) throw new Error("PQ commitment attribute value is not a SEQUENCE");
  const kids = childrenOf(attr.buf, attr.valueTlv);
  if (kids.length < 2) throw new Error("PQ commitment attribute has too few fields");
  if (kids[0].tag !== 0x06) throw new Error("PQ commitment algorithm is not an OID");
  if (kids[1].tag !== 0x04) throw new Error("PQ commitment publicKeyHash is not an OCTET STRING");
  const publicKeyHash = attr.buf.slice(kids[1].start, kids[1].end);
  if (publicKeyHash.length !== 32) throw new Error("PQ commitment publicKeyHash is not a 32-byte SHA-256");
  return { algOid: decodeOid(attr.buf, kids[0].start, kids[0].end), publicKeyHash };
}

// FreeSignPqSignature ::= SEQUENCE { algorithm OID, publicKey OCTET STRING,
//                                    signature OCTET STRING }
export function parsePqSignature(attr) {
  if (!attr.valueTlv) throw new Error("PQ signature attribute has an empty value SET");
  if (attr.valueTlv.tag !== 0x30) throw new Error("PQ signature attribute value is not a SEQUENCE");
  const kids = childrenOf(attr.buf, attr.valueTlv);
  if (kids.length < 3) throw new Error("PQ signature attribute has too few fields");
  if (kids[0].tag !== 0x06) throw new Error("PQ signature algorithm is not an OID");
  if (kids[1].tag !== 0x04) throw new Error("PQ signature publicKey is not an OCTET STRING");
  if (kids[2].tag !== 0x04) throw new Error("PQ signature value is not an OCTET STRING");
  return {
    algOid: decodeOid(attr.buf, kids[0].start, kids[0].end),
    publicKey: attr.buf.slice(kids[1].start, kids[1].end),
    signature: attr.buf.slice(kids[2].start, kids[2].end),
  };
}

// FreeSignPqAttestation ::= SEQUENCE { algorithm OID, publicKey OCTET STRING,
//                                      signature OCTET STRING }
// Strict: exactly one attribute value, exactly three fields.
export function parsePqAttestation(attr) {
  if (attr.valueCount !== 1 || !attr.valueTlv) throw new Error("PQ attestation attribute must carry exactly one value");
  if (attr.valueTlv.tag !== 0x30) throw new Error("PQ attestation attribute value is not a SEQUENCE");
  const kids = childrenOf(attr.buf, attr.valueTlv);
  if (kids.length !== 3) throw new Error("PQ attestation attribute must have exactly three fields");
  if (kids[0].tag !== 0x06) throw new Error("PQ attestation algorithm is not an OID");
  if (kids[1].tag !== 0x04) throw new Error("PQ attestation publicKey is not an OCTET STRING");
  if (kids[2].tag !== 0x04) throw new Error("PQ attestation signature is not an OCTET STRING");
  return {
    algOid: decodeOid(attr.buf, kids[0].start, kids[0].end),
    publicKey: attr.buf.slice(kids[1].start, kids[1].end),
    signature: attr.buf.slice(kids[2].start, kids[2].end),
  };
}

// DER SET OF every signed attribute except the attestation, sorted by
// encoding (X.690 §11.6) — what the attestation signs a digest of.
export function pqAttestationCore(signedAttrs) {
  const parts = signedAttrs.filter((a) => a.oid !== OID.freeSignPqAttestation).map((a) => a.raw);
  parts.sort((a, b) => {
    const len = Math.min(a.length, b.length);
    for (let i = 0; i < len; i += 1) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  });
  const contentLen = parts.reduce((n, p) => n + p.length, 0);
  const header = [0x31];
  if (contentLen < 0x80) {
    header.push(contentLen);
  } else {
    const lenBytes = [];
    for (let n = contentLen; n > 0; n = Math.floor(n / 256)) lenBytes.unshift(n & 0xff);
    header.push(0x80 | lenBytes.length, ...lenBytes);
  }
  const out = new Uint8Array(header.length + contentLen);
  out.set(header, 0);
  let off = header.length;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

// The exact message the platform key signs for a given core attribute set.
export async function pqAttestationMessage(core) {
  const prefix = new TextEncoder().encode(PQ_ATTESTATION_PREFIX);
  const digest = await sha256(core);
  const msg = new Uint8Array(prefix.length + 1 + digest.length);
  msg.set(prefix, 0);
  msg[prefix.length] = 0x00;
  msg.set(digest, prefix.length + 1);
  return msg;
}

// How the SignedAttributes OpenTimestamps anchor (…65834.1.5) dates an
// attestation that sits inside the signed attributes — from that anchor's
// actual verdict, never assumed.
function attestationDatingText({ present, state }) {
  if (present && state === "ok") {
    return "and the SignedAttributes OpenTimestamps anchor (unsignedAttribute 1.3.6.1.4.1.65834.1.5) dates it by the Bitcoin blockchain.";
  }
  if (present && state !== "fail" && state !== "warn") {
    return "and the SignedAttributes OpenTimestamps anchor (unsignedAttribute 1.3.6.1.4.1.65834.1.5) is present but its Bitcoin confirmation has not been verified here (still a calendar commitment, or the block could not be checked), so its quantum-resistant dating is pending.";
  }
  return "but this file carries no usable SignedAttributes OpenTimestamps anchor (unsignedAttribute 1.3.6.1.4.1.65834.1.5), so its only dating is the classical RFC 3161 timestamp, if any — not quantum-resistant evidence.";
}

// Verdict on the platform attestation for one SignerInfo. Never throws.
// Returns { present, location, state, algorithm, keySha256, pinned, detail }.
//
// In signedAttrs the attribute is authenticated by the classical signature,
// so anything broken about it is a plain `fail`. In unsignedAttrs it is not
// authenticated: a valid signature by a pinned key still authenticates itself
// (`ok`, but nothing dates it), anything else is ignored as `warn`.
async function evaluatePqAttestation(si, cmsOk, loadTrustList, signedAttrsAnchor = { present: false, state: "info" }) {
  const signedHits = (si.signedAttrs || []).filter((a) => a.oid === OID.freeSignPqAttestation);
  const unsignedHits = (si.unsignedAttrs || []).filter((a) => a.oid === OID.freeSignPqAttestation);
  const result = { present: false, location: null, state: "info", algorithm: null, keySha256: null, pinned: false, detail: "" };
  if (!signedHits.length && !unsignedHits.length) {
    result.detail = "No FreeSign post-quantum attestation (signedAttribute 1.3.6.1.4.1.65834.1.6).";
    return result;
  }
  result.present = true;
  const signed = signedHits.length > 0;
  result.location = signed ? "signed" : "unsigned";
  const where = signed ? "inside the signed attributes" : "only as a CMS unsignedAttribute";
  // Unsigned placement: whatever goes wrong, ignore it as a caveat.
  const ignore = (why) => {
    result.state = "warn";
    result.detail = `A FreeSign post-quantum attestation attribute (1.3.6.1.4.1.65834.1.6) is present ${where}, which the classical signature does not cover, and it is ignored: ${why} Anyone can append such an attribute to any PDF, so it does not reduce the validity of the signature above.`;
    return result;
  };
  try {
    if (signedHits.length > 1) throw new Error("more than one attestation attribute in the signed attributes");
    if (!signed && unsignedHits.length > 1) return ignore("more than one such attribute.");
    const att = parsePqAttestation(signed ? signedHits[0] : unsignedHits[0]);
    const info = SLH_DSA_INFO[att.algOid];
    if (!info) {
      if (!signed) return ignore(`unknown algorithm ${att.algOid}.`);
      // Capability gap, not a verdict — a newer parameter set this verifier
      // does not know yet.
      result.state = "warn";
      result.algorithm = att.algOid;
      result.detail = `This PDF carries a FreeSign post-quantum attestation with an algorithm this verifier does not support (${att.algOid}), so it was NOT checked. This says nothing about the document; a newer verifier may support it.`;
      return result;
    }
    result.algorithm = info.label;
    if (att.publicKey.length !== info.keyBytes) throw new Error(`${info.label} public key must be ${info.keyBytes} bytes, got ${att.publicKey.length}`);
    if (att.signature.length !== info.sigBytes) throw new Error(`${info.label} signature must be ${info.sigBytes} bytes, got ${att.signature.length}`);
    result.keySha256 = toHex(await sha256(att.publicKey));
    if (!si.signedAttrs) throw new Error("SignedAttributes missing — nothing for the attestation to cover");
    const impl = await getSlhDsa(att.algOid);
    const message = await pqAttestationMessage(pqAttestationCore(si.signedAttrs));
    if (!impl.verify(att.signature, message, att.publicKey)) {
      throw new Error(`${info.label} signature did not verify over the other signed attributes`);
    }
    const pins = await fetchTrustedPqAttestationKeys(loadTrustList);
    const pinStatus = pins.get(result.keySha256);
    result.pinned = !!pinStatus;
    const keyText = `FreeSign platform key (SHA-256 ${result.keySha256}${pinStatus === "archived" ? ", an archived key" : ""})`;
    if (!pinStatus) {
      if (!signed) return ignore(`its signature verifies, but the key (SHA-256 ${result.keySha256}) is not a pinned FreeSign attestation key.`);
      if (pins.size) throw new Error(`the attestation verifies, but its key (SHA-256 ${result.keySha256}) is not one of FreeSign's published attestation keys`);
      result.state = "info";
      result.detail = `A post-quantum attestation ${where} verifies mathematically (${info.label}), but its key (SHA-256 ${result.keySha256}) is not anchored: this verifier has no FreeSign attestation key pins loaded, so it is NOT counted as a FreeSign attestation. Compare the fingerprint with the keys FreeSign publishes.`;
      return result;
    }
    if (!cmsOk) {
      result.state = "warn";
      result.detail = `The FreeSign post-quantum attestation (${info.label}) by the ${keyText} verifies, but the classical signature above did NOT — the attested attributes do not verify against this document, so the attestation is not counted.`;
      return result;
    }
    result.state = "ok";
    result.detail = signed
      ? `FreeSign post-quantum attestation verified: an ${info.label} (FIPS 205, hash-based) signature by the ${keyText} over every other signed attribute — the document digest, the signer certificate, the evidence record and any ML-DSA key commitment. It sits inside the signed attributes, ${attestationDatingText(signedAttrsAnchor)} Identity binding: post-quantum (FreeSign platform attestation).`
      // Accepted outside signedAttrs on purpose (plan §7, needed for the §9
      // backfill splice): the signature covers this document's signed core.
      : `FreeSign post-quantum attestation verified: an ${info.label} (FIPS 205, hash-based) signature by the ${keyText} over the signed attributes. It was found only as an unsignedAttribute, outside the signed attributes, so nothing in this PDF dates it (undated). Identity binding: post-quantum (FreeSign platform attestation).`;
    return result;
  } catch (e) {
    if (e instanceof SlhDsaUnavailable) {
      if (!signed) return ignore("the SLH-DSA implementation could not be loaded.");
      result.state = "warn";
      result.detail = `This PDF carries a FreeSign post-quantum attestation, but the SLH-DSA implementation could not be loaded, so it was NOT checked: ${e.message}. This says nothing about the document. Under Node, run \`npm install @noble/post-quantum\`; in a browser this means the vendored copy under /vendor/noble/ did not load.`;
      return result;
    }
    if (!signed) return ignore(`${e.message}.`);
    result.state = "fail";
    result.detail = "FreeSign post-quantum attestation FAILED: " + e.message;
    return result;
  }
}

export function extractTstInfo(tstContentInfoDer) {
  // ContentInfo { OID id-signedData, [0] EXPLICIT SignedData }
  // Per RFC 3161 §2.4.2 TSTInfo ::= SEQUENCE {
  //   version    INTEGER,
  //   policy     TSAPolicyId (OID),
  //   messageImprint MessageImprint,
  //   serialNumber INTEGER,
  //   genTime    GeneralizedTime,
  //   ... }
  // Issue #26 from /cr: assert tag conformance per child position. A
  // non-conformant emitter that shifts offsets must FAIL rather than read
  // garbage as the imprint.
  if (tstContentInfoDer.length > 64 * 1024) throw new Error("TimeStampToken oversized");
  const ci = readTlv(tstContentInfoDer, 0);
  if (ci.tag !== 0x30 || (ci.eocEnd ?? ci.end) !== tstContentInfoDer.length) throw new Error("Invalid TST ContentInfo SEQUENCE");
  const ciKids = childrenOf(tstContentInfoDer, ci);
  if (ciKids.length !== 2 || ciKids[0].tag !== 0x06
      || decodeOid(tstContentInfoDer, ciKids[0].start, ciKids[0].end) !== OID.cmsSignedData
      || ciKids[1].tag !== 0xa0) throw new Error("Invalid TST ContentInfo");
  const [sd, ...extra] = childrenOf(tstContentInfoDer, ciKids[1]);
  if (sd?.tag !== 0x30 || extra.length) throw new Error("TST SignedData not SEQUENCE");
  const sdKids = childrenOf(tstContentInfoDer, sd);
  const enc = sdKids[2];
  if (sdKids[0]?.tag !== 0x02 || sdKids[1]?.tag !== 0x31 || enc?.tag !== 0x30) {
    throw new Error("Invalid TST SignedData fields");
  }
  const encKids = childrenOf(tstContentInfoDer, enc);
  const wrapper = encKids[1];
  if (encKids.length !== 2 || encKids[0].tag !== 0x06
      || decodeOid(tstContentInfoDer, encKids[0].start, encKids[0].end) !== OID.idCtTstInfo
      || wrapper.tag !== 0xa0) throw new Error("TST missing id-ct-TSTInfo eContent");
  const [octet, ...extraOctets] = childrenOf(tstContentInfoDer, wrapper);
  if (octet?.tag !== 0x04 || extraOctets.length) throw new Error("TST eContent not OCTET STRING");
  const tstInfoTlv = readTlv(tstContentInfoDer, octet.start);
  if (tstInfoTlv.tag !== 0x30 || tstInfoTlv.end !== octet.end) throw new Error("TSTInfo not SEQUENCE");
  const tiKids = childrenOf(tstContentInfoDer, tstInfoTlv);
  if (tiKids.length < 5) throw new Error("TSTInfo too few fields");
  if (tiKids[0].tag !== 0x02 || decodeInteger(tstContentInfoDer, tiKids[0].start, tiKids[0].end) !== 1n) {
    throw new Error("TSTInfo.version must be 1");
  }
  if (tiKids[1].tag !== 0x06) throw new Error("TSTInfo.policy not OID");
  if (tiKids[2].tag !== 0x30) throw new Error("TSTInfo.messageImprint not SEQUENCE");
  if (tiKids[3].tag !== 0x02) throw new Error("TSTInfo.serialNumber not INTEGER");
  if (tiKids[4].tag !== 0x18) throw new Error("TSTInfo.genTime not GeneralizedTime");
  const miKids = childrenOf(tstContentInfoDer, tiKids[2]);
  if (miKids.length !== 2 || miKids[0].tag !== 0x30) throw new Error("messageImprint.hashAlgorithm not SEQUENCE");
  if (miKids[1].tag !== 0x04) throw new Error("messageImprint.hashedMessage not OCTET STRING");
  const hashAlgKids = childrenOf(tstContentInfoDer, miKids[0]);
  if (hashAlgKids[0]?.tag !== 0x06) throw new Error("messageImprint.hashAlgorithm missing OID");
  const imprintHashOid = decodeOid(tstContentInfoDer, hashAlgKids[0].start, hashAlgKids[0].end);
  const imprint = tstContentInfoDer.slice(miKids[1].start, miKids[1].end);
  const genTime = decodeTime(tstContentInfoDer, tiKids[4]);
  const policy = decodeOid(tstContentInfoDer, tiKids[1].start, tiKids[1].end);
  const optionalTags = [0x30, 0x01, 0x02, 0xa0, 0xa1];
  let lastField = -1;
  let nonce = null;
  for (const field of tiKids.slice(5)) {
    const position = optionalTags.indexOf(field.tag);
    if (position <= lastField) throw new Error("Invalid TSTInfo optional fields");
    lastField = position;
    if (field.tag === 0x02) {
      const length = field.end - field.start;
      if (length < 1 || length > 33 || (tstContentInfoDer[field.start] & 0x80)) throw new Error("Invalid TSTInfo nonce");
      nonce = decodeInteger(tstContentInfoDer, field.start, field.end);
    }
  }
  return { imprint, imprintHashOid, genTime, policy, nonce, eContent: tstContentInfoDer.subarray(octet.start, octet.end) };
}

export function assertTimestampRequestBinding(info, imprint, nonceBytes) {
  if (!(imprint instanceof Uint8Array) || imprint.length !== 32) throw new Error("expectedImprint must be Uint8Array(32)");
  if (!(nonceBytes instanceof Uint8Array) || !nonceBytes.length || nonceBytes.length > 32) {
    throw new Error("nonceBytes required to bind the TST");
  }
  if (info.imprintHashOid !== OID.sha256) throw new Error("messageImprint hashAlgorithm must be SHA-256");
  if (!bytesEq(info.imprint, imprint)) throw new Error("TST messageImprint does not match SHA-256(signature)");
  if (info.nonce !== decodeInteger(nonceBytes, 0, nonceBytes.length)) throw new Error("TST nonce does not match the request nonce");
}

// Legacy diagnostic for existing tooling. It does not validate a proof and
// must never contribute to a verification verdict.
function findBitcoinAttestation(blob) {
  // Bound was strict `<` (issue #20 from /cr) — that missed a marker whose
  // last byte was the final byte of `blob`. Now `<=`.
  for (let i = 0; i + BTC_ATTESTATION_TAG.length <= blob.length; i += 1) {
    if (!bytesEqAt(blob, BTC_ATTESTATION_TAG, i)) continue;
    try {
      const { offset: payloadStart } = readVarUint(blob, i + BTC_ATTESTATION_TAG.length);
      const { value: blockHeight } = readVarUint(blob, payloadStart);
      if (Number.isInteger(blockHeight) && blockHeight > 0 && blockHeight < 1e9) {
        return { found: true, blockHeight };
      }
    } catch {
      // marker bytes appeared inside arbitrary content — keep scanning
    }
  }
  return { found: false };
}

/**
 * Poll public calendars for a Bitcoin-upgraded Timestamp tree when the
 * embedded .ots in the PDF is still calendar-only (normal at /seal time).
 */
async function tryUpgradeOtsTimestamp(timestampBytes, msgBytes, { fetchImpl, signal, timeoutMs } = {}) {
  return upgradeTimestampFromTree(timestampBytes, msgBytes, { fetchImpl, signal, timeoutMs });
}

/**
 * Evaluate an embedded FreeSign .ots blob against SHA-256(ByteRange). When the
 * PDF carries a calendar-only proof, queries public calendars for the BTC
 * upgrade before showing the hourglass state.
 */
async function evaluateEmbeddedOtsProof(otsBytes, byteRangeDigest, { signingTimeMs, fetchImpl, signal, timeoutMs, commitmentLabel, skipCalendarUpgrade = false } = {}) {
  // `commitmentLabel` names what the proof is supposed to commit to. Defaults
  // to the document anchor's SHA-256(ByteRange); the SignedAttributes anchor
  // (…65834.1.5) passes its own so a mismatch message says which digest broke.
  const label = commitmentLabel || "SHA-256(ByteRange)";
  if (otsBytes.length < OTS_MAGIC.length + 1 + 1 + 32) throw new Error(".ots truncated");
  for (let i = 0; i < OTS_MAGIC.length; i += 1) {
    if (otsBytes[i] !== OTS_MAGIC[i]) throw new Error(".ots magic mismatch");
  }
  if (otsBytes[OTS_MAGIC.length] !== 1) throw new Error("Unsupported .ots version");
  if (otsBytes[OTS_MAGIC.length + 1] !== OTS_OP_SHA256) {
    throw new Error(".ots uses a non-SHA-256 file_hash_op");
  }
  const msgStart = OTS_MAGIC.length + 1 + 1;
  const otsMsg = otsBytes.slice(msgStart, msgStart + 32);
  if (!bytesEq(otsMsg, byteRangeDigest)) {
    throw new Error(`.ots commits to a different digest than ${label} — content was modified after signing`);
  }
  const embeddedBlob = otsBytes.slice(msgStart + 32);
  let attestations = await replayBitcoinAttestations(embeddedBlob, otsMsg);
  let liveUpgrade = false;
  if (!attestations.length && !skipCalendarUpgrade && !signal?.aborted) {
    const up = await tryUpgradeOtsTimestamp(embeddedBlob, otsMsg, { fetchImpl, signal, timeoutMs });
    if (up.upgraded) {
      liveUpgrade = true;
      try {
        // The commitment was derived by replaying the embedded prefix from
        // the document hash. The calendar response continues at that node.
        attestations = await replayBitcoinAttestations(up.timestampBytes, hexToBytes(up.commitmentHex));
      } catch {
        // A malformed remote response does not damage the embedded proof.
      }
    }
  }

  if (attestations.length || liveUpgrade) {
    let mismatch = false;
    if (BLOCKSTREAM_LOOKUP_ENABLED) {
      for (const { blockHeight, digest } of attestations.slice(0, 4)) {
        if (signal?.aborted) break;
        const block = await fetchBitcoinBlock(blockHeight, { fetchImpl, signal, timeoutMs });
        if (block && toHex(digest.slice().reverse()) === block.merkle_root) {
          return {
            ok: true, state: "ok", blockHash: block.id,
            detail: `Replayed ${label} to the Merkle root of Bitcoin block ${blockHeight} (${block.id}), as reported by blockstream.info.`,
          };
        }
        mismatch ||= !!block;
      }
    }
    if (!liveUpgrade && mismatch) {
      return {
        ok: false, state: "fail", blockHash: null,
        detail: "Embedded Bitcoin attestation does not match the reported Merkle root.",
      };
    }
    return {
      ok: false, state: liveUpgrade ? "waiting" : "info", blockHash: null,
      detail: liveUpgrade
        ? "The live calendar response did not establish a matching Bitcoin Merkle root."
        : "Bitcoin attestation present. A matching Bitcoin Merkle root could not be established here.",
    };
  }

  const ageMs = signingTimeMs != null ? Date.now() - signingTimeMs : null;
  const stale = ageMs != null && ageMs > OTS_STALE_AFTER_SIGNING_MS;
  if (stale) {
    return {
      ok: false,
      state: "info",
      blockHash: null,
      detail: `Embedded OpenTimestamps proof is calendar-only (${otsBytes.length} bytes) and public calendars did not return a Bitcoin attestation for this commitment when queried just now. Signing was ${Math.round(ageMs / 3_600_000)}h ago — if you expected on-chain confirmation, download a fresh \`.ots\` from the receipt's proof URL (server cron upgrades stored proofs) or run \`ots upgrade\` on the embedded bytes. This does NOT reduce CMS signature validity.`,
    };
  }
  return {
    ok: false,
    state: "waiting",
    blockHash: null,
    detail: `OpenTimestamps proof embedded (${otsBytes.length} bytes) and matches ${label}. Public calendars were queried; Bitcoin confirmation is still pending (typically within about an hour of signing). This expected right after signing does NOT reduce signature validity.`,
  };
}

function readVarUint(buf, offset) {
  let result = 0;
  let shift = 0;
  let i = offset;
  while (i < buf.length) {
    const byte = buf[i];
    i += 1;
    result |= (byte & 0x7f) << shift;
    if (!(byte & 0x80)) return { value: result, offset: i };
    shift += 7;
    if (shift > 35) throw new Error("varuint too long");
  }
  throw new Error("varuint truncated");
}

// Resolve a height to the block and its Merkle root via Blockstream's Esplora
// API. Only public heights and block IDs are sent, with the referrer omitted.
// Without a Bitcoin data source, the browser cannot confirm the anchor.
let BLOCKSTREAM_LOOKUP_ENABLED = true;
function setBlockstreamLookupEnabled(v) { BLOCKSTREAM_LOOKUP_ENABLED = !!v; }
async function fetchBitcoinBlock(height, { fetchImpl, signal, timeoutMs = 5_000 }) {
  const timeout = AbortSignal.timeout(timeoutMs);
  const opts = {
    method: "GET",
    referrerPolicy: "no-referrer",
    redirect: "error",
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
  };
  const doFetch = fetchImpl || fetch;
  try {
    const res = await doFetch(`https://blockstream.info/api/block-height/${height}`, {
      ...opts,
      headers: { accept: "text/plain" },
    });
    if (!res.ok) return null;
    const id = (await res.text()).trim();
    if (!/^[0-9a-f]{64}$/.test(id)) return null;
    const metadata = await doFetch(`https://blockstream.info/api/block/${id}`, {
      ...opts, headers: { accept: "application/json" },
    });
    if (!metadata.ok) return null;
    const block = await metadata.json();
    return block?.id === id && block.height === height && /^[0-9a-f]{64}$/.test(block.merkle_root)
      ? block : null;
  } catch {
    return null;
  }
}

// The checks that decide the page-level verdict. A "fail" in any of them turns
// the banner red; a "warn" withholds the green one. All six are load-bearing
// because four of them (tst, ots, evidence, pq) live wholly or partly in CMS
// attributes inside the mutable /Contents gap: an attacker can edit those
// without breaking cms/chain, so leaving one out of this list means shipping a
// PASS on a document we know was tampered with. Exported so
// test/verifier.test.mjs can pin the set and so the OSS mirror's CLI (which
// duplicates it as FATAL_CHECKS) can be diffed against it.
export const FATAL_CHECK_NAMES = ["cms", "chain", "tst", "ots", "evidence", "pq"];

// The result shape rendered for a signature whose CMS could not even be
// parsed. It MUST carry every check key renderResultIntoBlock reads
// (cms/chain/tst/ots/evidence/pq) — a missing key throws inside the renderer and
// aborts the whole block, which in a multi-signature PDF would suppress every
// other signature's result too. Exported so test/verifier.test.mjs can pin
// that contract.
export function parseErrorResult(message, { review = false } = {}) {
  const notEval = review ? "Not evaluated — unsupported CMS." : "Not evaluated — CMS parse failed.";
  const state = review ? "info" : "fail";
  return {
    summary: { signerName: review ? "(unsupported CMS)" : "(parse error)", signerEmail: "", signingTime: "", signingTimeSource: "", byteRangeSha256: "", cmsProfile: "", sigAlg: "", caSubject: "" },
    checks: {
      cms:      { ok: false, state: review ? "warn" : "fail", detail: review ? message : "FAILED: " + message },
      chain:    { ok: false, state, detail: notEval },
      tst:      { ok: false, state, detail: notEval },
      ots:      { ok: false, state, detail: notEval, blockHash: null },
      evidence: { ok: false, state, detail: notEval },
      pq:       {
        ok: false, state, detail: notEval, identityBinding: null,
        attestation: { present: false, location: null, state, algorithm: null, keySha256: null, pinned: false, detail: notEval },
      },
    },
  };
}

// Exported for Node-side smoke testing (tools/smoke-verify-js.mjs) and for
// the dispatch-helper unit tests in test/verifier.test.mjs. The browser path
// uses the side-effect listeners further down. setBlockstreamLookupEnabled
// is also exported so the UI checkbox + future test harnesses can flip the
// opt-in (issue: prior regression — flag was defined but unreachable).
export {
  MAX_PDF_BYTES,
  extractSignatures, verifySignature, parseCms, parseCertificate,
  OID, DIGEST_INFO, SIGALG_INFO, CURVE_INFO,
  setBlockstreamLookupEnabled,
  setTrustedFreeSignCas,
  setTrustedPqAttestationKeys,
  findBitcoinAttestation,
  tryUpgradeOtsTimestamp,
  evaluateEmbeddedOtsProof,
  DEFAULT_OTS_CALENDARS,
  BTC_ATTESTATION_TAG,
  // Lower-level helpers — exported for test/verifier.test.mjs to exercise
  // edge-case paths (BER indefinite-length parsing, loose-DigestInfo RSA
  // verify) without re-implementing them in the test. The bigint helpers are
  // exported so the test crafts signatures with the SAME modexp the
  // production loose-verify uses — not a divergent copy.
  readTlv, readLength, childrenOf, rsaPkcs1V15LooseVerify,
  base64UrlToBigInt, bytesToBigInt, bigIntToBytes, modPow,
  // Stage 6E — exported so test/verifier.test.mjs can exercise the embedded
  // WebAuthn passkey-assertion re-verification directly.
  cborReadCoseKey, verifyEmbeddedWebauthnAssertion,
  // Exported so test/verifier.test.mjs can pin the platform-seal identity gate:
  // the evidence transplant-check exception must be bound to the real FreeSign
  // Platform Seal cert identity, never to "is self-signed" alone.
  looksLikePlatformSeal,
};

// -----------------------------------------------------------------------------
// Whole-file verification + verdict. The /verify page and the home page's
// Verify tab both call these, so the two can never disagree on a verdict.
// -----------------------------------------------------------------------------

// Runs every signature in `bytes` through verifySignature, in document order.
// outcomes[i] = { index, total, result } or { index, total, error }, plus the
// signature's revision facts (byteRangeEnd, historicalRevision,
// hasUnsignedAppend) that summarizeVerification needs. Throws an Error with a
// human message and a stable `code` ("not_pdf" | "no_signatures") when the
// file is not a PDF or carries no signature, "too_complex" when it exceeds the
// verifier's resource limits; other extraction errors may be codeless.
// Only "no_signatures" means unsigned. `signal` (optional AbortSignal) stops
// the run between signatures — it rejects with the signal's reason; otsSignal
// still bounds only the OTS calendar calls.
export async function verifyPdfBytes(bytes, { otsSignal, signal, onSignature } = {}) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 5
      || bytes[0] !== 0x25 || bytes[1] !== 0x50 || bytes[2] !== 0x44 || bytes[3] !== 0x46) {
    throw Object.assign(new Error("File does not start with %PDF — not a PDF."), { code: "not_pdf" });
  }
  const sigs = extractSignatures(bytes);
  if (sigs.length === 0) {
    throw Object.assign(
      new Error("No /Sig dict found in this PDF. It may be unsigned, or signed with a flavor this page doesn't understand."),
      { code: "no_signatures" },
    );
  }
  const outcomes = [];
  for (let i = 0; i < sigs.length; i += 1) {
    signal?.throwIfAborted();
    const sig = sigs[i];
    const outcome = {
      index: i, total: sigs.length,
      byteRangeEnd: sig.byteRangeEnd,
      historicalRevision: sig.historicalRevision,
      hasUnsignedAppend: sig.hasUnsignedAppend,
      hasDssAppend: !!sig.hasDssAppend,
      pdfLength: bytes.length,
    };
    try {
      outcome.result = await verifySignature(sig, { otsSignal });
    } catch (e) {
      outcome.error = e instanceof Error ? e : new Error(String(e));
    }
    outcomes.push(outcome);
    onSignature?.(i, sigs.length, outcome);
  }
  return { outcomes, summary: summarizeVerification(outcomes) };
}

const CHECK_STATES = new Set(["ok", "warn", "fail", "info"]);
// Check states in the summary: ok | warn | fail | info | pending | skip.
// "pending" is only ever ots: a genuine calendar proof awaiting Bitcoin.
const knownValue = (v) => (typeof v === "string" && v && !v.startsWith("(") ? v : null);

// Only the unsigned append failed this signature: its own CMS verified and no
// other load-bearing check failed.
function failsOnlyByAppend(outcome) {
  const checks = outcome.result?.checks;
  return !!(outcome.hasUnsignedAppend && checks?.cms?.intact
    && FATAL_CHECK_NAMES.every((name) => name === "cms" || checks[name]?.state !== "fail"));
}

// Pure, synchronous verdict over verifyPdfBytes outcomes. Returns codes, not
// sentences, so each page localizes its own copy. The precedence below is the
// /verify banner's: earlier-revision tampering, then any failed check, then an
// unsupported CMS, then caveats (identity, untrusted TSA, other), then valid.
// An unsigned append after an otherwise intact signature is still "invalid"
// (appended bytes can change what a viewer shows), with the more specific
// reason modified_after_signing; any other failed check outranks it.
// Certificate expiry after signing is normal aging, never a failure.
export function summarizeVerification(outcomes) {
  const list = Array.isArray(outcomes) ? outcomes : [];
  let priorBroken = false;
  let anyFail = false;
  let anyAppendOnly = false;
  let anyUncheckedCms = false;
  let anyCaveat = false;
  let anyIdentityCaveat = false;
  let anyTsaUnanchored = false;
  let allCoreOk = true;
  const signatures = list.map((outcome) => {
    const { index, result, error } = outcome;
    // Literal: nothing at all follows this signature. A structural DSS-only
    // update after the last signature is accepted by the verdict but reported
    // separately as dssOnlyAppend.
    const coversWholeFile = outcome.byteRangeEnd != null && outcome.byteRangeEnd === outcome.pdfLength;
    const dssOnlyAppend = !!outcome.hasDssAppend;
    const base = {
      index, signerName: null, signerEmail: null, signingTime: null, issuer: null, profile: null,
      coversWholeFile, dssOnlyAppend, byteRangeEnd: outcome.byteRangeEnd ?? 0,
    };
    if (error || !result) {
      anyFail = true;
      allCoreOk = false;
      if (outcome.historicalRevision) priorBroken = true;
      return { ...base, verdict: "invalid",
        checks: { cms: "fail", chain: "skip", tst: "skip", ots: "skip", evidence: "skip", pq: "skip" } };
    }
    const { checks, summary = {} } = result;
    const trustAnchored = !!checks.chain?.trustAnchored;
    const appendOnly = failsOnlyByAppend(outcome);
    const sigFail = !appendOnly && FATAL_CHECK_NAMES.some((name) => checks[name]?.state === "fail");
    const sigCoreOk = checks.cms?.state === "ok" && trustAnchored;
    const sigCaveat = FATAL_CHECK_NAMES.some((name) => checks[name]?.state === "warn") || !trustAnchored;
    if (checks.cms?.state === "warn" && !checks.cms.ok) anyUncheckedCms = true;
    if (sigFail) anyFail = true;
    if (appendOnly) anyAppendOnly = true;
    if (sigCaveat) anyCaveat = true;
    if (!trustAnchored) {
      if (summary.tsaUnanchored) anyTsaUnanchored = true;
      else anyIdentityCaveat = true;
    }
    if (!sigCoreOk) allCoreOk = false;
    if (outcome.historicalRevision && classifyEarlierRevision(result)?.kind === "tampered") priorBroken = true;
    const stateOf = (name) => {
      const state = checks[name]?.state;
      return CHECK_STATES.has(state) ? state : (state === "waiting" ? "pending" : "skip");
    };
    return {
      ...base,
      verdict: sigFail || appendOnly ? "invalid" : (sigCaveat || !sigCoreOk ? "review" : "valid"),
      signerName: knownValue(summary.signerName),
      signerEmail: knownValue(summary.signerEmail),
      signingTime: knownValue(summary.signingTime),
      issuer: knownValue(summary.caSubject),
      profile: knownValue(summary.cmsProfile),
      checks: Object.fromEntries(FATAL_CHECK_NAMES.map((name) => [name, stateOf(name)])),
    };
  });
  let verdict;
  let reason;
  if (!list.length) [verdict, reason] = ["none", "no_signatures"];
  else if (priorBroken) [verdict, reason] = ["invalid", "earlier_revision_broken"];
  else if (anyFail) [verdict, reason] = ["invalid", "signature_failed"];
  else if (anyAppendOnly) [verdict, reason] = ["invalid", "modified_after_signing"];
  else if (anyUncheckedCms) [verdict, reason] = ["review", "cms_unchecked"];
  else if (anyCaveat) {
    verdict = "review";
    reason = anyIdentityCaveat ? "identity_caveat" : (anyTsaUnanchored ? "tsa_unanchored" : "caveat");
  } else if (allCoreOk) [verdict, reason] = ["valid", "all_valid"];
  else [verdict, reason] = ["review", "caveat"];
  return {
    verdict, reason,
    signatureCount: list.length,
    laterRevisionsUnsigned: list.some((outcome) => outcome.hasUnsignedAppend),
    signatures,
  };
}

// -----------------------------------------------------------------------------
// UI wiring — only runs in the browser.
// -----------------------------------------------------------------------------

if (typeof document === "undefined") {
  // Imported in Node for testing; skip the DOM section.
} else if (document.getElementById("verify-dropzone")) {
  // Only the /verify page carries #verify-dropzone. public/main.js imports
  // this module purely for extractSignatures + verifySignature (the post-seal
  // self-check) and must NOT trigger the verifier's drop-zone UI wiring.
  bindUi();
}

// Earlier-revision banner. A broken document timestamp fails on
// TSTInfo.messageImprint, not on the CMS messageDigest, so the banner has to
// read the timestamp check as well as the CMS check. Exported for the
// regression test; the /verify status line uses the same classification.
export function classifyEarlierRevision(result) {
  const cmsDetail = result?.checks?.cms?.detail || "";
  const tstDetail = result?.checks?.tst?.detail || "";
  const chainDetail = result?.checks?.chain?.detail || "";
  const cmsTampered = result?.checks?.cms?.state === "fail"
    && /messageDigest|signature verification failed|unsigned bytes were appended|ByteRange starts after offset 0/i.test(cmsDetail);
  // A signature-time-stamp imprint covers the outer CMS signature, not the
  // ByteRange. Only a document-timestamp imprint mismatch means the signed
  // revision was modified.
  const docTsTampered = result?.summary?.documentTimestamp === true
    && result?.checks?.tst?.state === "fail"
    && /document timestamp messageImprint|modified after the timestamp/i.test(tstDetail);
  const chainForged = result?.checks?.chain?.state === "fail"
    && /signature did not verify|signature failed cryptographic/i.test(chainDetail);
  const chainExpired = result?.checks?.chain?.state === "fail"
    && /not valid at signing time/i.test(chainDetail);
  if (cmsTampered || docTsTampered || chainForged) {
    const detail = cmsTampered ? cmsDetail : (docTsTampered ? tstDetail : chainDetail);
    return { kind: "tampered", detail };
  }
  if (chainExpired) return { kind: "expired", detail: chainDetail };
  return null;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
}

export function updateAatlTile(block, result) {
  const el = block.querySelector("[data-check='aatl']");
  if (!el) return;
  const body = el.children[1];
  if (!body) return;
  const caSubject = (result.summary && result.summary.caSubject) || "";
  const chainState = result.checks && result.checks.chain && result.checks.chain.state;
  const isFreeSign = /FreeSign CA/i.test(caSubject);

  // A document-timestamp chain warning means the TSA is not trust-anchored.
  // It is not a self-signed signer leaf (a CA-issued DigiCert TSA is the
  // usual case). Same split as the status banner and the chain tile.
  if (result.summary && result.summary.tsaUnanchored) {
    body.innerHTML = `<h3>Adobe Reader AATL trust</h3>
      <p>The TSA certificate chain is not anchored to a trust root this verifier holds. This page has no AATL/EUTL store, so it does not decide whether Adobe Reader will trust that timestamp authority. The timestamp can still be cryptographically valid.</p>
      <div class="verify-cta-row">
        <a href="/faq#adobe">Why Adobe trust status is separate from cryptographic validity</a>
      </div>`;
    return;
  }
  // Self-signed leaf — there's no third-party issuer for AATL to vouch for;
  // recipient must trust the cert fingerprint out of band.
  if (chainState === "warn" && result.summary?.selfSignedCertificate !== false) {
    const isSeal = !!(result.summary && result.summary.platformSeal);
    body.innerHTML = `<h3>Adobe Reader AATL trust</h3>
      <p>${isSeal
        ? "This document carries the <strong>FreeSign platform e-seal</strong> on a self-signed certificate. AATL is a list of trusted third-party CAs &mdash; it doesn't apply to an organisational seal. Adobe Reader will show a yellow triangle; a recipient confirms the seal is genuinely FreeSign's by checking its certificate fingerprint out of band."
        : "This signer used a <strong>self-signed certificate</strong>. AATL is a list of trusted third-party CAs &mdash; it doesn't apply here. Adobe Reader will show a yellow triangle, and there is no &ldquo;add this CA to AATL&rdquo; path. The recipient has to explicitly trust the cert fingerprint out of band before Reader will go green."}</p>
      <div class="verify-cta-row">
        <a href="/faq#adobe">Why yellow &ne; invalid for self-signed</a>
      </div>`;
    return;
  }
  // CA not embedded in the CMS — we can't say anything
  // about AATL membership without the issuer cert.
  if (chainState === "info" || !caSubject || /^\(/.test(caSubject)) {
    body.innerHTML = `<h3>Adobe Reader AATL trust</h3>
      <p>This signature's issuer cert isn't embedded in the CMS, so this page can't report on AATL membership directly. Adobe Reader will use its local trust store to decide whether to show green or yellow &mdash; depends on what's installed locally / shipped in the Reader AATL bundle.</p>
      <div class="verify-cta-row">
        <a href="/faq#adobe">Why Adobe trust status is separate from cryptographic validity</a>
      </div>`;
    return;
  }
  if (isFreeSign) {
    body.innerHTML = `<h3>Adobe Reader AATL trust</h3>
      <p>Adobe Reader shows a yellow triangle because the <strong>FreeSign CA</strong> is not on the Adobe Approved Trust List. The signature is cryptographically valid &mdash; this is a UX warning about issuer recognition, not a verification failure. Repeat recipients can add the FreeSign CA to local Adobe trust:</p>
      <div class="verify-cta-row">
        <a class="button-primary" href="/guides/trust-freesign-in-adobe">FreeSign Adobe Trust Setup</a>
        <a href="/faq#adobe">Why yellow &ne; invalid</a>
      </div>`;
    return;
  }
  body.innerHTML = `<h3>Adobe Reader AATL trust</h3>
    <p>Whether this signature shows a green check in Adobe Reader depends on whether <strong>${escapeHtml(caSubject)}</strong> is on the Adobe Approved Trust List (AATL) or in your local Adobe trust store. This page does not make AATL trust decisions &mdash; ask your Adobe Reader or check Adobe&rsquo;s AATL listing directly. The cryptographic checks above are independent of AATL.</p>
    <div class="verify-cta-row">
      <a href="/faq#adobe">Why Adobe trust status is separate from cryptographic validity</a>
    </div>`;
}

function bindUi() {
const els = {
  dropzone: document.getElementById("verify-dropzone"),
  file: document.getElementById("verify-file"),
  status: document.getElementById("verify-status"),
  results: document.getElementById("verify-results"),
  template: document.getElementById("verify-result-template"),
};

function setStatus(msg, kind = "info") {
  if (!msg) {
    els.status.hidden = true;
    return;
  }
  els.status.hidden = false;
  const isOk = kind === "ok";
  if (isOk) {
    // Fully-valid verdict: lead with the same big green check the homepage
    // shows after signing (.receipt-check). Icon markup is static; the message
    // stays a text node so app-generated copy is never parsed as HTML.
    const icon = document.createElement("span");
    icon.className = "verify-status-check";
    icon.setAttribute("aria-hidden", "true");
    icon.innerHTML =
      '<svg viewBox="0 0 16 16" width="22" height="22"><path d="M3.5 8.5 6.5 11.5 12.5 5" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
    const text = document.createElement("span");
    text.textContent = msg;
    els.status.replaceChildren(icon, text);
  } else {
    els.status.textContent = msg;
  }
  els.status.classList.toggle("is-error", kind === "error");
  els.status.classList.toggle("is-ok", isOk);
  // A caveat banner (e.g. self-signed leaf): deliberately NOT green. Falls back
  // to neutral styling where .is-warn is unstyled — the point is to withhold the
  // reassuring green "valid" presentation, not to look like an error.
  els.status.classList.toggle("is-warn", kind === "warn");
}

function setPanelStatus(value, pill, done = false) {
  const valueEl = document.getElementById("verify-panel-status-value");
  const pillEl = document.getElementById("verify-panel-status-pill");
  if (valueEl) valueEl.textContent = value;
  if (pillEl) {
    pillEl.textContent = pill;
    pillEl.classList.toggle("is-done", done);
  }
}

function setPanelStatusInitial() {
  const valueEl = document.getElementById("verify-panel-status-value");
  const pillEl = document.getElementById("verify-panel-status-pill");
  if (valueEl) {
    valueEl.replaceChildren(
      Object.assign(document.createElement("span"), {
        className: "panel-status-value-long",
        textContent: "Drop a PDF to run six checks locally",
      }),
      Object.assign(document.createElement("span"), {
        className: "panel-status-value-short",
        textContent: "Drop PDF to check locally",
      }),
    );
  }
  if (pillEl) {
    pillEl.textContent = "WAITING";
    pillEl.classList.remove("is-done");
  }
}

function makeResultBlock(sigIndex, sigCount) {
  const frag = els.template.content.cloneNode(true);
  const block = frag.querySelector(".verify-result-block");
  block.dataset.sigIndex = String(sigIndex);
  const heading = block.querySelector("[data-field='heading']");
  if (sigCount > 1) {
    heading.innerHTML = `Signature <span class="sig-index">${sigIndex + 1} of ${sigCount}</span>`;
  } else {
    heading.textContent = "Signature details";
  }
  els.results.appendChild(block);
  return block;
}

function renderCheck(checkEl, state, summary, detail) {
  checkEl.classList.remove("is-green", "is-yellow", "is-red", "is-grey");
  const icon = checkEl.querySelector(".verify-check-icon");
  if (state === "ok") {
    checkEl.classList.add("is-green");
    icon.textContent = "✓"; // check mark
  } else if (state === "warn") {
    checkEl.classList.add("is-yellow");
    icon.textContent = "⚠"; // warning sign
  } else if (state === "fail") {
    checkEl.classList.add("is-red");
    icon.textContent = "✗"; // ballot X
  } else if (state === "info") {
    checkEl.classList.add("is-grey");
    icon.textContent = "○"; // hollow circle — "not applicable / not used by this signature"
  } else if (state === "waiting") {
    checkEl.classList.add("is-grey");
    icon.textContent = "⏳"; // hourglass — anchor in progress, Bitcoin confirmation pending (~1h)
  } else {
    checkEl.classList.add("is-grey");
    icon.textContent = "…"; // ellipsis (pending)
  }
  checkEl.querySelector("[data-field='summary']").textContent = summary;
  checkEl.querySelector("[data-field='detail']").textContent = detail || "";
}

function fillSummary(block, summary) {
  const summaryEl = block.querySelector(".verify-summary");
  if (!summaryEl) return;
  for (const [k, v] of Object.entries(summary)) {
    const dd = summaryEl.querySelector(`[data-field='${camelToKebab(k)}']`);
    if (dd) dd.textContent = v;
  }
  summaryEl.hidden = false;
}

function camelToKebab(s) {
  return s.replace(/[A-Z]/g, (m) => "-" + m.toLowerCase());
}

function renderResultIntoBlock(block, result) {
  fillSummary(block, result.summary);
  const docTs = !!(result.summary && result.summary.documentTimestamp);
  const cmsSummary = {
    ok:   docTs
      ? `${result.summary.sigAlg} verified; messageDigest matches the encapsulated TSTInfo.`
      : `${result.summary.sigAlg} verified; messageDigest matches the ByteRange digest.`,
    fail: "Signature failed to verify — see details.",
    info: "Signature not evaluated.",
    warn: result.checks.cms.ok
      ? "Signature verified with caveats — see details."
      : "Signature verification incomplete — see details.",
  };
  const chainSummary = {
    ok:   `Leaf chains to "${result.summary.caSubject}"${result.summary.caArchived ? " (archived FreeSign CA — retired from signing, still trusted for verification)" : ""}; signature on TBSCertificate verifies; validity windows cover the signing time.`,
    fail: "Chain check failed — see details.",
    info: "Leaf cert present; intermediate / root not embedded in CMS. Common for AATL-anchored signatures.",
    warn: result.summary?.tsaUnanchored
      ? (result.summary.caSubject && !/^\(/.test(result.summary.caSubject)
        ? `TSA certificate cryptographically verifies against "${result.summary.caSubject}", but that issuer is not a trust anchor this verifier holds.`
        : "TSA certificate chain is not anchored to a trust root this verifier holds.")
      : "Certificate identity could not be established under this verifier's trust policy.",
  };
  const tstSummary = docTs ? {
    ok:   "RFC 3161 document timestamp verified; messageImprint matches the ByteRange digest.",
    fail: "Document timestamp is present but broken — see details.",
    info: "Document timestamp could not be evaluated.",
    warn: "Document timestamp present with caveats — see details.",
  } : {
    ok:   "RFC 3161 timestamp present and verified against the outer signature.",
    fail: "RFC 3161 timestamp is present but broken — see details.",
    info: "No RFC 3161 timestamp embedded (PAdES-B-B). Valid PAdES — just no third-party attested signing time.",
    warn: "RFC 3161 timestamp present with caveats — see details.",
  };
  const otsSummary = {
    ok: `OpenTimestamps proof matches the reported Bitcoin Merkle root (block ${result.checks.ots.blockHash || "resolved"}).`,
    fail: "OpenTimestamps proof is present but broken — see details.",
    waiting: "OpenTimestamps Bitcoin confirmation is pending. See details.",
    info: "OpenTimestamps Bitcoin confirmation was not established here. See details.",
    warn: "OpenTimestamps anchor with caveats — see details.",
  };
  const evidenceSummary = {
    ok:   "FreeSign evidence record embedded in this signer's CMS — its primary signature re-verifies against the embedded public key.",
    fail: "FreeSign evidence record is present but did not re-verify — see details.",
    info: "No FreeSign evidence record embedded. Pre-embedding or non-FreeSign signatures don't carry one; doesn't reduce signature validity.",
    warn: "FreeSign evidence record present but not counted (incomplete, or outside the signed attributes) — see details. Doesn't reduce signature validity.",
  };
  renderCheck(block.querySelector("[data-check='cms']"),   result.checks.cms.state,   cmsSummary[result.checks.cms.state]     || "", result.checks.cms.detail);
  renderCheck(block.querySelector("[data-check='chain']"), result.checks.chain.state, chainSummary[result.checks.chain.state] || "", result.checks.chain.detail);
  renderCheck(block.querySelector("[data-check='tst']"),   result.checks.tst.state,   tstSummary[result.checks.tst.state]     || "", result.checks.tst.detail);
  renderCheck(block.querySelector("[data-check='ots']"),   result.checks.ots.state,   otsSummary[result.checks.ots.state]     || "", result.checks.ots.detail);
  const pqSummary = {
    ok:   "Post-quantum protection verified — the ML-DSA co-signature and/or the FreeSign post-quantum attestation over the signed attributes. See details for the identity binding.",
    fail: "Post-quantum co-signature or attestation is present but broken, or the signed commitment to it was left dangling — see details.",
    info: "No verified post-quantum co-signature or attestation. A FreeSign-specific addition; no other vendor emits one and no viewer requires it. Doesn't reduce signature validity.",
    warn: "Post-quantum material present but not counted — either it isn't bound to the signer, the classical signature above failed, or a post-quantum library could not be loaded. See details.",
  };
  renderCheck(block.querySelector("[data-check='evidence']"), result.checks.evidence.state, evidenceSummary[result.checks.evidence.state] || "", result.checks.evidence.detail);
  // The PQ tile is optional in the DOM: older cached verify.html has no such
  // element, and a missing tile must not abort the whole render.
  const pqEl = block.querySelector("[data-check='pq']");
  if (pqEl && result.checks.pq) {
    renderCheck(pqEl, result.checks.pq.state, pqSummary[result.checks.pq.state] || "", result.checks.pq.detail);
  }
  updateAatlTile(block, result);
}

// Status copy per summarizeVerification reason. The verdict itself comes from
// the shared summary so this page and the home page cannot disagree.
function renderVerdictStatus(summary, outcomes) {
  const n = summary.signatureCount;
  const intact = n === 1 ? "the signature is cryptographically intact" : `all ${n} signatures are cryptographically intact`;
  const earlier = (kind) => {
    for (const o of outcomes) {
      if (!o.historicalRevision) continue;
      if (o.error) { if (kind === "tampered") return { index: o.index + 1, detail: o.error.message }; continue; }
      const c = classifyEarlierRevision(o.result);
      if (c?.kind === kind) return { index: o.index + 1, detail: c.detail };
    }
    return null;
  };
  switch (summary.reason) {
    case "earlier_revision_broken": {
      const prior = earlier("tampered");
      setStatus(`Verification complete — signature ${prior?.index ?? "?"} of ${n} (earlier revision) did NOT verify: ${prior?.detail ?? ""}.`, "error");
      setPanelStatus("Earlier revision failed — expand tiles for detail", "FAIL");
      return;
    }
    case "signature_failed":
      setStatus("Verification complete — one or more checks did not pass. Expand each tile for details.", "error");
      setPanelStatus("One or more checks did not pass", "REVIEW");
      return;
    case "modified_after_signing":
      setStatus(`Verification complete — ${intact} over what was signed, but bytes were appended after the last signature and are not covered by any signature. Compare the signed version with the current file before relying on it.`, "error");
      setPanelStatus("Changed after signing — appended content is not signed", "FAIL");
      return;
    case "cms_unchecked":
      setStatus("Verification incomplete — at least one signature uses a CMS format this verifier does not support.", "warn");
      setPanelStatus("Unsupported CMS format — expand tiles for detail", "REVIEW");
      return;
    case "identity_caveat":
      setStatus(`Verification complete — ${intact}, but signer identity could not be established for at least one signature. Expand the certificate-chain tile and confirm signer identity separately.`, "warn");
      setPanelStatus("Cryptographically intact — review identity (self-asserted / not trust-anchored)", "REVIEW");
      return;
    case "tsa_unanchored":
      setStatus(`Verification complete — ${intact}, but the document timestamp's TSA is not trust-anchored. The token is cryptographically valid; this verifier holds no AATL/EUTL store, so trusting that TSA is a policy decision. Expand the certificate-chain tile.`, "warn");
      setPanelStatus("Cryptographically valid — TSA not trust-anchored", "REVIEW");
      return;
    case "all_valid": {
      const expired = earlier("expired");
      const expiredNote = expired ? ` Note: signature ${expired.index} of ${n}'s cert expired post-signing (legitimate aging, not tampering).` : "";
      setStatus(`Verification complete — ${n === 1 ? "signature is valid" : `all ${n} signatures verify over their own signed revisions`}.${expiredNote}`, "ok");
      setPanelStatus("CMS · X.509 · RFC 3161 · OpenTimestamps · evidence · post-quantum — core checks passed", "PASS", true);
      return;
    }
    default:
      setStatus(`Verification complete — ${intact}, but at least one carries a caveat. Expand the yellow tiles for details.`, "warn");
      setPanelStatus("Cryptographically intact — review the caveats", "REVIEW");
  }
}

let verifyFileGeneration = 0;
let verifyFileAbort;

// Events for page modules (verify-report.js, verify-audit.js):
//   freesign:verify-start    detail { file }
//   freesign:verify-complete detail { file, bytes, outcomes, summary, auditEvidence, finalPdfSha256 }
//   freesign:verify-failed   detail { file, message, code? } (code from verifyPdfBytes)
// and one inbound hook: dispatch freesign:verify-file with detail { file }
// to verify a File obtained elsewhere (the tab hand-off).
async function handleFile(file) {
  const generation = ++verifyFileGeneration;
  verifyFileAbort?.abort();
  verifyFileAbort = new AbortController();
  const otsSignal = AbortSignal.any([verifyFileAbort.signal, AbortSignal.timeout(15_000)]);
  document.dispatchEvent(new CustomEvent("freesign:verify-start", { detail: { file } }));
  const isCurrent = () => generation === verifyFileGeneration;
  const fail = (message, code) => document.dispatchEvent(new CustomEvent("freesign:verify-failed", { detail: { file, message, code } }));
  while (els.results.firstChild) els.results.removeChild(els.results.firstChild);
  if (!file || typeof file !== "object" || typeof file.arrayBuffer !== "function") {
    setStatus("Drop one PDF file (folder/text-drag not supported).", "error");
    setPanelStatusInitial();
    fail("Not a file.", "not_file");
    return;
  }
  if (file.size > MAX_PDF_BYTES) {
    setStatus(`That PDF is ${formatBytes(file.size)} — over the ${formatBytes(MAX_PDF_BYTES)} cap. Refusing to load it in-memory.`, "error");
    setPanelStatus("File too large to verify in-browser", "ERROR");
    fail("File too large.", "too_large");
    return;
  }
  setStatus(`Verifying ${file.name} (${formatBytes(file.size)}) — fully in this browser, no upload.`);
  setPanelStatus("Running CMS · X.509 · RFC 3161 · OpenTimestamps · evidence · post-quantum checks…", "CHECKING");
  try {
    const buf = new Uint8Array(await file.arrayBuffer());
    if (!isCurrent()) return;
    // One result block per /Sig in document order, rendered as each finishes.
    // Earlier revisions come first; the latest revision sits at the bottom.
    const { outcomes, summary } = await verifyPdfBytes(buf, {
      otsSignal,
      signal: verifyFileAbort.signal,
      onSignature(index, total, outcome) {
        if (!isCurrent()) return;
        const block = makeResultBlock(index, total);
        // parseErrorResult carries every check key the renderer reads, so one
        // bad signature cannot abort the remaining signatures' blocks.
        renderResultIntoBlock(block, outcome.error ? parseErrorResult(outcome.error.message) : outcome.result);
      },
    });
    if (!isCurrent()) return;
    // Only evidence carried by a verified CMS and our pinned FreeSign CA
    // authenticates the final-attestation key. Evidence's own signature
    // alone merely proves that somebody controls the embedded key.
    const auditEvidence = [];
    for (const { result } of outcomes) {
      if (result?.checks.cms.state === "ok"
          && result.checks.chain.freeSignTrustAnchored
          && result.checks.evidence.state === "ok") {
        const ev = result.checks.evidence.data;
        const context = await auditEvidenceContext(ev.canonical_payload, ev.public_key_jwk);
        if (!isCurrent()) return;
        if (context) auditEvidence.push(context);
      }
    }
    renderVerdictStatus(summary, outcomes);
    const finalPdfSha256 = auditEvidence.length ? toHex(await sha256(buf)) : undefined;
    if (!isCurrent()) return;
    document.dispatchEvent(new CustomEvent("freesign:verify-complete", {
      detail: { file, bytes: buf, outcomes, summary, auditEvidence, finalPdfSha256 },
    }));
  } catch (e) {
    if (!isCurrent()) return;
    if (e?.code === "no_signatures") {
      // verify-report.js shows the "No signature found" verdict banner.
      setStatus(null);
      setPanelStatus("No signature found", "NONE");
    } else {
      setStatus("Could not verify: " + e.message, "error");
      setPanelStatus("Could not verify this file", "ERROR");
    }
    fail(e.message, e?.code);
  }
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

els.dropzone.addEventListener("dragover", (e) => {
  e.preventDefault();
  els.dropzone.classList.add("is-drag");
});
els.dropzone.addEventListener("dragleave", () => els.dropzone.classList.remove("is-drag"));
els.dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  els.dropzone.classList.remove("is-drag");
  // Reject empty drops (text, links, folders w/o files) explicitly instead
  // of silently doing nothing. Surfaces a friendly status message instead
  // of leaving the user wondering why the drop didn't react.
  if (!e.dataTransfer || !e.dataTransfer.files || e.dataTransfer.files.length === 0) {
    setStatus("Drop a single PDF file. Folders, links, and text aren't accepted.", "error");
    return;
  }
  if (e.dataTransfer.files.length > 1) {
    setStatus("Drop only one PDF at a time. Verifying the first; ignoring the rest.", "info");
  }
  handleFile(e.dataTransfer.files[0]);
});
els.file.addEventListener("change", (e) => {
  const file = e.target.files[0];
  if (file) handleFile(file);
});
document.addEventListener("freesign:verify-file", (e) => {
  if (e.detail?.file) handleFile(e.detail.file);
});
}  // bindUi
