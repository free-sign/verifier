import { canonicalJson } from "./session.js";

// Browser-side mirror of the server's audit-chain verifier. The /verify page
// uses it to re-derive the audit-chain verdict in-browser from the raw events
// the /api/envelopes/{id}/audit endpoint returns — so a recipient never has to
// trust the server's own `chain.valid`. verifyAuditChain below is a verbatim
// copy of the server's; only buildAuditMaterial / sha256Hex are sourced
// locally — all built on the shared canonicalJson from session.js. The test
// suite feeds this module and the server module the same fixture battery and
// asserts identical verdicts.

const _encoder = new TextEncoder();

async function sha256Hex(value) {
  const bytes = typeof value === "string" ? _encoder.encode(value) : value;
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const HEX64 = /^[a-f0-9]{64}$/;
const ENVELOPE_ID = /^env_[a-f0-9]{32}$/;
/** @typedef {{envelopeId: string, documentSha256: string, payloadHash: string, publicKeyJwk: JsonWebKey}} PdfAuditEvidence */
/** @typedef {{final_payload_json: string, final_signature_base64url: string}} FinalAuditAttestation */

/**
 * Capture the commitments from signed evidence after the caller validates
 * the containing CMS and pins its FreeSign CA.
 * @returns {Promise<PdfAuditEvidence|null>}
 */
export async function auditEvidenceContext(canonicalPayload, publicKeyJwk) {
  if (canonicalPayload?.app !== "free-sign.com"
      || typeof canonicalPayload.envelope_id !== "string"
      || !ENVELOPE_ID.test(canonicalPayload.envelope_id)
      || typeof canonicalPayload.document_sha256 !== "string"
      || !HEX64.test(canonicalPayload.document_sha256)
      || publicKeyJwk?.kty !== "EC" || publicKeyJwk.crv !== "P-256"
      || typeof publicKeyJwk.x !== "string" || typeof publicKeyJwk.y !== "string"
      || !/^[A-Za-z0-9_-]{43}$/.test(publicKeyJwk.x)
      || !/^[A-Za-z0-9_-]{43}$/.test(publicKeyJwk.y)) return null;
  const { kty, crv, x, y } = publicKeyJwk;
  return {
    envelopeId: canonicalPayload.envelope_id,
    documentSha256: canonicalPayload.document_sha256,
    payloadHash: await sha256Hex(canonicalJson(canonicalPayload)),
    publicKeyJwk: { kty, crv, x, y },
  };
}

/**
 * A server-supplied attestation is only authoritative after checking it with
 * a key anchored in the PDF, then binding it to the exact local file bytes.
 * A valid attestation for a different file (e.g. the other seal variant)
 * cannot authenticate this file, but need not indicate a broken signature.
 * @param {{envelopeId: string, finalPdfSha256: string|undefined, evidence: PdfAuditEvidence[], attestation: FinalAuditAttestation|null|undefined}} args
 * @returns {Promise<{state: "verified", head: string}|{state: "unavailable"|"different_file"|"invalid"}>}
 */
export async function verifyFinalAuditAttestation({ envelopeId, finalPdfSha256, evidence, attestation }) {
  const candidates = evidence.filter((entry) => entry.envelopeId === envelopeId);
  if (!candidates.length || !HEX64.test(finalPdfSha256) || !attestation) return { state: "unavailable" };
  const { final_payload_json: payloadJson, final_signature_base64url: signature } = attestation;
  try {
    const payload = JSON.parse(payloadJson);
    if (payload?.app !== "free-sign.com" || canonicalJson(payload) !== payloadJson
        || payload.envelope_id !== envelopeId
        || typeof payload.final_pdf_sha256 !== "string"
        || !HEX64.test(payload.final_pdf_sha256)
        || typeof payload.audit_chain_head_hash !== "string"
        || !HEX64.test(payload.audit_chain_head_hash)
        || typeof signature !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(signature)) {
      return { state: "invalid" };
    }
    const sig = Uint8Array.from(atob(signature.replace(/-/g, "+").replace(/_/g, "/") + "=="), (ch) => ch.charCodeAt(0));
    for (const candidate of candidates) {
      if (payload.document_sha256 !== candidate.documentSha256 || payload.payload_hash !== candidate.payloadHash) continue;
      const key = await crypto.subtle.importKey("jwk", candidate.publicKeyJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      if (await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, _encoder.encode(payloadJson))) {
        if (payload.final_pdf_sha256 !== finalPdfSha256) return { state: "different_file" };
        return { state: "verified", head: payload.audit_chain_head_hash };
      }
    }
  } catch {
    return { state: "invalid" };
  }
  return { state: "invalid" };
}

// Verbatim mirror of the server's buildAuditMaterial — the canonical hash
// input. The eight fields and their order-independent key names ARE the audit
// chain's wire contract; keep byte-identical to the server.
function buildAuditMaterial({ envelopeId, signerId, eventType, eventDataJson, prevEventHash, ipHash, userAgentHash, cfCountry }) {
  return canonicalJson({
    envelope_id: envelopeId,
    signer_id: signerId ?? null,
    event_type: eventType,
    event_data_json: eventDataJson,
    prev_event_hash: prevEventHash ?? null,
    ip_hash: ipHash ?? null,
    user_agent_hash: userAgentHash ?? null,
    cf_country: cfCountry ?? null,
  });
}

// --- verbatim copy of the server's verifyAuditChain ---
// See the server module for the verdict `reason` enum (including
// head_mismatch), the expectedHeadHash cross-check rationale, and the rest
// of the contract.
export async function verifyAuditChain(events, expectedHeadHash = null) {
  const list = Array.isArray(events) ? events : [];
  const checked = [];
  let valid = true;
  let brokenAt = null;
  let reason = null;
  const fail = (seq, r) => {
    if (valid) {
      valid = false;
      brokenAt = seq;
      reason = r;
    }
  };
  let prevHash = null;
  const computedHashes = [];
  for (let i = 0; i < list.length; i += 1) {
    const ev = list[i] || {};
    const expectedSeq = i + 1;
    const seq = Number.isInteger(ev.seq) ? ev.seq : null;

    const material = buildAuditMaterial({
      envelopeId: ev.envelope_id,
      signerId: ev.signer_id ?? null,
      eventType: ev.event_type,
      eventDataJson: ev.event_data_json,
      prevEventHash: ev.prev_event_hash ?? null,
      ipHash: ev.ip_hash ?? null,
      userAgentHash: ev.user_agent_hash ?? null,
      cfCountry: ev.cf_country ?? null,
    });
    const computedHash = await sha256Hex(material);
    computedHashes.push(computedHash);
    const hashOk = computedHash === ev.event_hash;
    const linkOk = (ev.prev_event_hash ?? null) === prevHash;
    const seqOk = seq === expectedSeq;

    checked.push({
      seq,
      id: ev.id ?? null,
      event_type: ev.event_type ?? null,
      created_at: ev.created_at ?? null,
      hash_ok: hashOk,
      link_ok: linkOk,
      seq_ok: seqOk,
    });

    if (!hashOk) {
      fail(seq, "hash_mismatch");
    } else if (!linkOk) {
      fail(seq, "broken_link");
    } else if (!seqOk) {
      if (expectedSeq === 1) fail(seq, "seq_bad_start");
      else if (seq !== null && seq > expectedSeq) fail(seq, "seq_gap");
      else fail(seq, "seq_duplicate");
    }

    prevHash = ev.event_hash ?? null;
  }

  let headChecked = false;
  let headMatch = null;
  if (typeof expectedHeadHash === "string" && expectedHeadHash) {
    headChecked = true;
    headMatch = computedHashes.includes(expectedHeadHash);
    if (valid && !headMatch) fail(null, "head_mismatch");
  }

  return {
    valid,
    event_count: list.length,
    broken_at: brokenAt,
    reason,
    events: checked,
    head_checked: headChecked,
    head_match: headMatch,
  };
}
