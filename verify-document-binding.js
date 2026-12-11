// Document binding for the FreeSign evidence record (security audit FS-3).
//
// The evidence record's canonical_payload names the document the signer
// consented to (`document_sha256`, signed with the signer's own key). The seal
// covers whatever ByteRange digest the browser sent, and the server never sees
// PDF bytes (invariant #8), so only a verifier holding the file can tie the two
// together. FreeSign seals by appending one incremental update to the exact
// bytes it hashed (docs/PDF-MUTATION-MODEL.md §2): the hashed document is
// everything in front of this signature's revision. For a later signer that is
// the previous signer's complete output, which is also exactly what they hashed.
//
// Which bytes are hashed: SHA-256 of pdf[0 : start of this signature's
// revision]. The revision starts where the FreeSign writer put it — one "\n"
// in front of the first object after the last %%EOF that precedes this
// signature's /Contents. When the browser had to convert an xref-stream PDF to
// a classic xref table first and the envelope committed to the unconverted
// file's hash (MCP-created envelopes), the signer additionally signs
// `signing_base_sha256` = SHA-256 of the converted bytes, and that is the value
// compared here.
//
// What a match proves: the signed file begins with the exact bytes the signer's
// evidence names. It does not by itself prove which objects the viewer renders
// from later revisions.

const SHA256_HEX = /^[a-f0-9]{64}$/;

function lastEofBefore(bytes, end) {
  for (let i = Math.min(end, bytes.length) - 5; i >= 0; i -= 1) {
    if (bytes[i] === 0x25 && bytes[i + 1] === 0x25 && bytes[i + 2] === 0x45
      && bytes[i + 3] === 0x4f && bytes[i + 4] === 0x46) return i;
  }
  return -1;
}

// Byte offset where the incremental update holding this signature begins, i.e.
// the length of the document that was hashed. null when it cannot be located.
export function signedBaseLength(pdfBytes, contentsStart) {
  const eof = lastEofBefore(pdfBytes, contentsStart);
  if (eof < 0) return null;
  const tail = new TextDecoder("latin1").decode(pdfBytes.subarray(eof + 5, contentsStart));
  const firstObject = /\d+\s+\d+\s+obj\b/.exec(tail);
  if (!firstObject) return null;
  const objectStart = eof + 5 + firstObject.index;
  return pdfBytes[objectStart - 1] === 0x0a ? objectStart - 1 : null;
}

function hex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

// Compare the bytes in front of this signature with the document the
// evidence names. Returns {state, match, detail}:
//   - "ok" / match "document": they hash to the envelope's document_sha256;
//   - "warn" / match "declared_base": they hash only to the signer-declared
//     signing_base_sha256 (an xref-stream source converted before sealing).
//     Nothing here ties that converted copy to the envelope's document, so it
//     is reported as a weaker state, never as a verified match;
//   - mismatch: "fail" for a record FreeSign's server composed
//     (evidence_source "server"), "warn" for an older browser-composed record.
export async function evaluateDocumentBinding({ pdfBytes, contentsStart, evidence }) {
  const cp = evidence?.canonical_payload || {};
  const documentHash = String(cp.document_sha256 ?? "").toLowerCase();
  const declaredBase = SHA256_HEX.test(String(cp.signing_base_sha256 ?? "").toLowerCase())
    ? String(cp.signing_base_sha256).toLowerCase() : null;
  const serverRecord = evidence?.evidence_source === "server";
  const mismatch = (reason) => ({
    state: serverRecord ? "fail" : "warn",
    match: null,
    detail: serverRecord
      ? `The signed content is not the document this evidence record names: ${reason}.`
      : `The signed content could not be matched to the document this evidence record names: ${reason}. This older record was composed in the browser; documents whose source PDF was converted to a classic cross-reference table before signing also show this.`,
  });
  if (!SHA256_HEX.test(documentHash)) return mismatch("the record carries no valid document hash");
  const length = signedBaseLength(pdfBytes, contentsStart);
  if (length == null) return mismatch("the revision this signature appended could not be located");
  const actual = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", pdfBytes.subarray(0, length))));
  if (actual === documentHash) {
    return {
      state: "ok",
      match: "document",
      detail: `The ${length} bytes in front of this signature's revision hash to the envelope's document_sha256, so the signer's evidence refers to exactly the document this signature was appended to.`,
    };
  }
  if (declaredBase && actual === declaredBase) {
    return {
      state: "warn",
      match: "declared_base",
      detail: `The ${length} bytes in front of this signature's revision match the signing base the signer declared (signing_base_sha256), not the envelope's document_sha256 ${documentHash}. The signer's software reported this as a converted copy of that document; this verifier did not check that the two are the same document.`,
    };
  }
  return mismatch(`SHA-256 of the ${length} bytes before this signature's revision is ${actual}, the record names ${documentHash}${declaredBase ? ` (declared signing base ${declaredBase})` : ""}`);
}
