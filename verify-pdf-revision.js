// Verify the narrow classic-xref DSS append emitted by FreeSign's sealer.
// Unknown layouts deliberately remain unverified. This is not a general PDF
// document-difference engine.
const TAIL_LIMIT = 1024 * 1024;
const XREF_LIMIT = 4 * 1024 * 1024;
const MAX_DSS_OBJECTS = 32;
const MAX_REVISIONS = 64;

const xrefStart = /startxref[\0\t\n\f\r ]+(\d+)[\0\t\n\f\r ]+%%EOF[\0\t\n\f\r ]*$/;
const pdfSpace = /[\0\t\n\f\r ]/;
const pdfSpaceBytes = new Set([0, 9, 10, 12, 13, 32]);
const pdfDelimiters = /[\0\t\n\f\r ()<>\[\]{}/%]/;
const xrefEntry = /(\d{10}) (\d{5}) ([nf]) ?(?:\r\n|\n|\r)/y;
const xrefSection = /(\d+) +(\d+)[ \t]*(?:\r\n|\n|\r)/y;
const appendTrailerKeys = new Set(["Size", "Prev", "Root", "Info", "ID"]);

// Keep one code unit per PDF byte. TextDecoder maps "latin1" to Windows-1252,
// which changes some bytes before literal strings are compared to hex strings.
function byteText(bytes, start, end) {
  const chunkSize = 32 * 1024;
  let text = "";
  for (let at = start; at < end; at += chunkSize) {
    text += String.fromCharCode(...bytes.subarray(at, Math.min(at + chunkSize, end)));
  }
  return text;
}

function skipPdfSpace(text, at) {
  while (at < text.length) {
    if (pdfSpace.test(text[at])) at++;
    else if (text[at] === "%") {
      while (at < text.length && text[at] !== "\r" && text[at] !== "\n") at++;
    } else break;
  }
  return at;
}

// Read the PDF objects needed by trailers and catalogs. Values retain their
// types, so arbitrary token concatenation and whitespace inside strings cannot
// turn a catalog change into formatting.
function readPdfObject(text, offset) {
  let at = offset;
  let budget = 10_000;
  function word() {
    const start = at;
    while (at < text.length && !pdfDelimiters.test(text[at])) at++;
    return text.slice(start, at);
  }
  function read(depth) {
    if (--budget < 0 || depth > 32) throw new Error("PDF object exceeds verification limits");
    at = skipPdfSpace(text, at);
    if (text.startsWith("<<", at)) {
      at = skipPdfSpace(text, at + 2);
      const dict = new Map();
      while (!text.startsWith(">>", at)) {
        const [type, name] = read(depth + 1);
        if (type !== "name" || dict.has(name)) throw new Error("Invalid PDF dictionary key");
        dict.set(name, read(depth + 1));
        at = skipPdfSpace(text, at);
      }
      at += 2;
      return ["dict", dict];
    }
    if (text[at] === "[") {
      const values = [];
      at = skipPdfSpace(text, at + 1);
      while (text[at] !== "]") {
        values.push(read(depth + 1));
        at = skipPdfSpace(text, at);
      }
      at++;
      return ["array", values];
    }
    if (text[at] === "/") {
      at++;
      return ["name", word().replace(/#([\da-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))];
    }
    if (text[at] === "<") {
      const end = text.indexOf(">", ++at);
      if (end < 0) throw new Error("Unterminated PDF hex string");
      const hex = text.slice(at, end).replace(/[\0\t\n\f\r ]/g, "").toLowerCase();
      if (!/^[\da-f]*$/.test(hex)) throw new Error("Invalid PDF hex string");
      at = end + 1;
      return ["string", hex.length % 2 ? hex + "0" : hex];
    }
    if (text[at] === "(") {
      const bytes = [];
      let level = 1;
      at++;
      while (at < text.length) {
        let ch = text[at++];
        if (ch === ")" && --level === 0) {
          return ["string", bytes.map((n) => n.toString(16).padStart(2, "0")).join("")];
        }
        if (ch === "(") level++;
        if (ch === "\\") {
          ch = text[at++];
          if (ch === undefined) break;
          if (ch === "\r" && text[at] === "\n") at++;
          if (ch === "\r" || ch === "\n") continue;
          const octal = /^[0-7]{1,3}/.exec(text.slice(at - 1, at + 2));
          if (octal) {
            bytes.push(parseInt(octal[0], 8) & 255);
            at += octal[0].length - 1;
            continue;
          }
          ch = ({ n: "\n", r: "\r", t: "\t", b: "\b", f: "\f" })[ch] ?? ch;
        } else if (ch === "\r") {
          if (text[at] === "\n") at++;
          ch = "\n";
        }
        bytes.push(ch.charCodeAt(0));
      }
      throw new Error("Unterminated PDF literal string");
    }
    const token = word();
    if (/^[+-]?(?:\d+\.?\d*|\.\d+)$/.test(token)) {
      const afterNumber = at;
      if (/^\d+$/.test(token)) {
        at = skipPdfSpace(text, at);
        const generation = word();
        if (/^\d+$/.test(generation)) {
          at = skipPdfSpace(text, at);
          if (word() === "R" && Number.isSafeInteger(Number(token)) && Number(generation) <= 65535) {
            return ["ref", [Number(token), Number(generation)]];
          }
        }
        at = afterNumber;
      }
      // Canonicalize decimal spellings without rounding large integer tokens.
      const [integral, fractional = ""] = token.replace(/^[+-]/, "").split(".");
      const whole = integral.replace(/^0+/, "") || "0";
      const fraction = fractional.replace(/0+$/, "");
      const sign = token[0] === "-" && (whole !== "0" || fraction) ? "-" : "";
      return ["number", sign + whole + (fraction ? "." + fraction : "")];
    }
    if (token === "true" || token === "false" || token === "null") return [token];
    throw new Error("Unsupported PDF object value");
  }
  try {
    const [type, value] = read(0);
    return { type, value, end: at };
  } catch {
    return null;
  }
}

function trailerFields(dict) {
  const fields = Object.create(null);
  for (const [key, [type, value]] of dict) {
    if (key === "Size" || key === "Prev") {
      if (type !== "number" || !/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))) return null;
      fields[key] = Number(value);
    } else if (key === "Root" || key === "Info") {
      if (type !== "ref") return null;
      fields[key] = value;
    } else if (key === "ID") {
      if (type !== "array" || value.length !== 2 || value.some(([itemType]) => itemType !== "string")) return null;
      fields.ID = value.map(([, bytes]) => bytes);
    }
  }
  return fields.Size > 0 ? fields : null;
}

function parseXref(bytes, offset, end) {
  if (!Number.isSafeInteger(offset) || offset < 0 || offset >= end) return null;
  const region = byteText(bytes, offset, Math.min(end, offset + XREF_LIMIT));
  const start = /^xref[ \t]*(?:\r\n|\n|\r)/.exec(region);
  if (!start) return null;
  let at = start[0].length;
  const entries = new Map();
  const free = new Map();
  let maxId = 0;
  const seen = new Set();
  for (;;) {
    while (at < region.length && /[\0\t\n\f\r ]/.test(region[at])) at++;
    if (region.startsWith("trailer", at)) break;
    xrefSection.lastIndex = at;
    const section = xrefSection.exec(region);
    if (!section) return null;
    at = xrefSection.lastIndex;
    const first = Number(section[1]);
    const count = Number(section[2]);
    if (!Number.isSafeInteger(first + count) || count < 1 || count > 100_000) return null;
    maxId = Math.max(maxId, first + count - 1);
    for (let id = first; id < first + count; id++) {
      xrefEntry.lastIndex = at;
      const m = xrefEntry.exec(region);
      if (!m || seen.has(id)) return null;
      seen.add(id);
      at = xrefEntry.lastIndex;
      const target = Number(m[1]);
      if (m[3] === "f") {
        free.set(id, { offset: target, generation: Number(m[2]) });
        continue;
      }
      if (id === 0 || target >= end) return null;
      entries.set(id, { offset: target, generation: Number(m[2]) });
    }
  }
  const trailer = readPdfObject(region, at + "trailer".length);
  if (trailer?.type !== "dict") return null;
  const fields = trailerFields(trailer.value);
  if (!fields || maxId >= fields.Size) return null;
  return { entries, free, fields, trailer: trailer.value, end: offset + trailer.end };
}

function xrefAtEnd(bytes, end) {
  const suffixStart = Math.max(0, end - 1024);
  const suffix = xrefStart.exec(byteText(bytes, suffixStart, end));
  if (!suffix) return null;
  const offset = Number(suffix[1]);
  const table = parseXref(bytes, offset, end);
  const footerStart = suffixStart + suffix.index;
  if (!table || table.end > footerStart) return null;
  for (let at = table.end; at < footerStart; at++) {
    if (!pdfSpaceBytes.has(bytes[at])) return null;
  }
  return { ...table, offset };
}

function samePair(a, b) {
  return a === b || (!!a && !!b && a[0] === b[0] && a[1] === b[1]);
}

function catalogAt(text, root) {
  const header = /^(\d+)[ \t]+0[ \t]+obj(?=[\0\t\n\f\r <])/.exec(text);
  if (!header || Number(header[1]) !== root) return null;
  const catalog = readPdfObject(text, header[0].length);
  if (catalog?.type !== "dict") return null;
  const end = /^[\0\t\n\f\r ]*endobj(?=[\0\t\n\f\r ]|$)/.exec(text.slice(catalog.end));
  if (!end) return null;
  return { fields: catalog.value, end: catalog.end + end[0].length };
}

function comparableCatalog(fields) {
  return JSON.stringify(fields, (_, value) => value instanceof Map ? [...value].sort(([a], [b]) => a < b ? -1 : a === b ? 0 : 1) : value);
}

export function isFreeSignDssAppend(bytes, signedEnd) {
  if (bytes.length - signedEnd > TAIL_LIMIT) return false;
  const appended = xrefAtEnd(bytes, bytes.length);
  const signed = xrefAtEnd(bytes, signedEnd);
  if (!appended || !signed || signed.trailer.has("Encrypt")
      || appended.offset <= signedEnd || appended.fields.Prev !== signed.offset) return false;
  if ([...appended.trailer.keys()].some((key) => !appendTrailerKeys.has(key))) return false;
  const root = signed.fields.Root;
  if (!root || root[1] !== 0 || !samePair(appended.fields.Root, root)) return false;
  const rootEntry = signed.entries.get(root[0]);
  if (!rootEntry || rootEntry.generation !== 0) return false;

  // The writer carries Info and ID forward, without changing their values.
  let info = signed.fields.Info;
  let id = signed.fields.ID;
  let prev = signed;
  let oldSize = signed.fields.Size;
  const visited = new Set([signed.offset]);
  for (let n = 1; prev.fields.Prev !== undefined; n++) {
    const offset = prev.fields.Prev;
    if (n >= MAX_REVISIONS || offset >= signed.offset || visited.has(offset)) return false;
    visited.add(offset);
    const older = parseXref(bytes, offset, signed.offset);
    if (!older || older.trailer.has("Encrypt")) return false;
    prev = { ...older, offset };
    info ??= older.fields.Info;
    id ??= older.fields.ID;
    oldSize = Math.max(oldSize, older.fields.Size);
  }
  if (!samePair(appended.fields.Info, info) || !samePair(appended.fields.ID, id)) return false;

  const tail = byteText(bytes, signedEnd, appended.offset);
  if (tail[0] !== "\n") return false;
  let at = 1;
  const objects = new Map();
  const stream = /(\d+) 0 obj\n<<\/Length (\d+) \/Filter \/ASCIIHexDecode>>\nstream\n([a-fA-F0-9]+)>\nendstream\nendobj\n/y;
  while (objects.size < MAX_DSS_OBJECTS) {
    stream.lastIndex = at;
    const m = stream.exec(tail);
    if (!m) break;
    const number = Number(m[1]);
    if (number < oldSize || objects.has(number) || m[3].length % 2 !== 0 || Number(m[2]) !== m[3].length + 2) return false;
    objects.set(number, signedEnd + at);
    at = stream.lastIndex;
  }
  if (!objects.size) return false;
  const dss = /(\d+) 0 obj\n<<\/Type \/DSS \/Certs \[((?:\d+ 0 R(?: |(?=\])))*)(?:\] \/CRLs \[((?:\d+ 0 R(?: |(?=\])))*))?\]>>\nendobj\n/y;
  dss.lastIndex = at;
  const match = dss.exec(tail);
  if (!match) return false;
  const dssId = Number(match[1]);
  if (dssId < oldSize || objects.has(dssId)) return false;
  const refs = [...(match[2] + " " + (match[3] || "")).matchAll(/(\d+) 0 R/g)].map((m) => Number(m[1]));
  if (refs.length !== objects.size || new Set(refs).size !== refs.length || refs.some((ref) => !objects.has(ref))) return false;
  objects.set(dssId, signedEnd + at);
  at = dss.lastIndex;

  const previousCatalog = catalogAt(byteText(bytes, rootEntry.offset, Math.min(signed.offset, rootEntry.offset + TAIL_LIMIT)), root[0]);
  const catalog = catalogAt(tail.slice(at), root[0]);
  if (!previousCatalog || !catalog || tail.slice(at + catalog.end) !== "\n") return false;
  const [type, dssRef] = catalog.fields.get("DSS") ?? [];
  if (type !== "ref" || !samePair(dssRef, [dssId, 0])) return false;
  previousCatalog.fields.delete("DSS");
  catalog.fields.delete("DSS");
  if (comparableCatalog(previousCatalog.fields) !== comparableCatalog(catalog.fields)) return false;
  objects.set(root[0], signedEnd + at);
  const freeZero = appended.free.get(0);
  if (appended.entries.size !== objects.size || appended.free.size !== 1
      || freeZero?.offset !== 0 || freeZero.generation !== 65535) return false;
  if (appended.fields.Size !== Math.max(...objects.keys()) + 1) return false;
  for (const [number, expected] of objects) {
    const entry = appended.entries.get(number);
    if (!entry || entry.offset !== expected || entry.generation !== 0) return false;
  }
  return true;
}
