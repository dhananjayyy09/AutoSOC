import { getMetadataBooleanFlag, redactSensitiveText } from "@/lib/api";
import type {
  EventIngestionRequest,
  NormalizedEventMetadata,
  NormalizedIntegrityFlagState,
  NormalizedSecurityEvent,
  ProcessAndIdentityMetadata,
  ProcessHashEntry,
  SecurityEventSource,
  SourceNativeEntry,
  ZeekConnectionDetails,
  ZeekDnsDetails,
} from "@/types";

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256HexFallback(bytes: Uint8Array): string {
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const bitLen = bytes.length * 8;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i += 1) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (hh + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;
      hh = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + hh) >>> 0;
  }

  return Array.from(h)
    .map((word) => word.toString(16).padStart(8, "0"))
    .join("");
}

/** Maximum raw payload size in UTF-8 bytes matching backend MAX_RAW_PAYLOAD_BYTES. */
export const MAX_RAW_PAYLOAD_BYTES = 65_536;

function encodeUtf8(rawText: string): Uint8Array {
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(rawText);
  }
  const utf8 = unescape(encodeURIComponent(rawText));
  const bytes = new Uint8Array(utf8.length);
  for (let i = 0; i < utf8.length; i += 1) {
    bytes[i] = utf8.charCodeAt(i);
  }
  return bytes;
}

/** Returns exact UTF-8 byte length for payload-size checks aligned with the backend. */
export function getUtf8ByteLength(rawText: string): number {
  return encodeUtf8(rawText).length;
}

/** Computes lowercase SHA-256 hex digest of UTF-8 text without Node built-ins. */
export async function computeSha256Hex(rawText: string): Promise<string> {
  const encoded = encodeUtf8(rawText);
  const subtle = globalThis.crypto?.subtle;
  if (subtle && typeof subtle.digest === "function") {
    const bufferCopy = new Uint8Array(encoded).buffer;
    const digest = await subtle.digest("SHA-256", bufferCopy);
    return Array.from(new Uint8Array(digest))
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");
  }
  return sha256HexFallback(encoded);
}

/** Generates an RFC 4122 UUID v4 identifier suitable for backend ingestion_id validation. */
export function generateUuidV4(): string {
  const cryptoObj = globalThis.crypto;
  if (cryptoObj && typeof cryptoObj.randomUUID === "function") {
    return cryptoObj.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (cryptoObj && typeof cryptoObj.getRandomValues === "function") {
    cryptoObj.getRandomValues(bytes);
  } else {
    for (let i = 0; i < 16; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes).map((b) => b.toString(16).padStart(2, "0"));
  return `${hex.slice(0, 4).join("")}-${hex.slice(4, 6).join("")}-${hex.slice(6, 8).join("")}-${hex.slice(8, 10).join("")}-${hex.slice(10, 16).join("")}`;
}

/** Builds a backend-compliant IngestionEnvelope from raw telemetry input. */
export async function buildIngestionEnvelope(
  sourceType: SecurityEventSource,
  sensorId: string,
  rawPayload: string
): Promise<EventIngestionRequest> {
  const shaHex = await computeSha256Hex(rawPayload);
  return {
    ingestion_id: generateUuidV4(),
    source_type: sourceType,
    sensor_id: sensorId.trim(),
    ingest_time: new Date().toISOString(),
    raw_hash: `sha256:${shaHex}`,
    raw_payload: rawPayload,
  };
}

function cleanZeekText(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed === "-" || trimmed === "(empty)") {
    return null;
  }
  const lower = trimmed.toLowerCase();
  if (lower === "null" || lower === "undefined") {
    return null;
  }
  return trimmed;
}

function parseNonNegativeNumber(value: unknown): number | null {
  if (typeof value === "number") {
    return Number.isFinite(value) && value >= 0 ? value : null;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed || trimmed === "-" || trimmed === "(empty)") {
      return null;
    }
    const parsed = Number(trimmed);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
  }
  return null;
}

function parseValidPort(value: unknown): number | null {
  const num = parseNonNegativeNumber(value);
  if (num === null || !Number.isInteger(num) || num > 65535) {
    return null;
  }
  return num;
}

/**
 * Extracts Zeek connection telemetry safely from top-level normalized fields and
 * `metadata.source_fields` / `metadata.source_event_id`, ignoring unset placeholders (`-`, null, undefined).
 */
export function extractZeekConnectionDetails(
  event: NormalizedSecurityEvent
): ZeekConnectionDetails | null {
  const metadata =
    event.metadata && typeof event.metadata === "object"
      ? (event.metadata as Record<string, unknown>)
      : {};
  const sourceFields =
    metadata.source_fields && typeof metadata.source_fields === "object" && !Array.isArray(metadata.source_fields)
      ? (metadata.source_fields as Record<string, unknown>)
      : {};

  const uid = cleanZeekText(metadata.source_event_id) ?? cleanZeekText(sourceFields.uid);
  const origIp = cleanZeekText(event.source_ip) ?? cleanZeekText(sourceFields["id.orig_h"]);
  const origPort = parseValidPort(event.source_port) ?? parseValidPort(sourceFields["id.orig_p"]);
  const respIp = cleanZeekText(event.destination_ip) ?? cleanZeekText(sourceFields["id.resp_h"]);
  const respPort = parseValidPort(event.destination_port) ?? parseValidPort(sourceFields["id.resp_p"]);
  const protocol = cleanZeekText(sourceFields.proto) ?? cleanZeekText(event.protocol);
  const service = cleanZeekText(sourceFields.service);
  const connState = cleanZeekText(sourceFields.conn_state);
  const durationSeconds = parseNonNegativeNumber(sourceFields.duration);
  const origBytes = parseNonNegativeNumber(sourceFields.orig_bytes);
  const respBytes = parseNonNegativeNumber(sourceFields.resp_bytes);
  const origPkts = parseNonNegativeNumber(sourceFields.orig_pkts);
  const respPkts = parseNonNegativeNumber(sourceFields.resp_pkts);

  const isZeekSource = String(event.source).toLowerCase() === "zeek";
  const declaredLogType =
    cleanZeekText(sourceFields.log_type)?.toLowerCase() ??
    cleanZeekText(sourceFields._path)?.toLowerCase();
  const isPureDnsEvent =
    (declaredLogType === "dns" ||
      String(event.event_type ?? "").trim().toLowerCase() === "network.dns") &&
    connState === null &&
    durationSeconds === null &&
    origBytes === null &&
    respBytes === null &&
    origPkts === null &&
    respPkts === null;

  if (isPureDnsEvent) {
    return null;
  }

  const normStatusLower = String(event.normalization_status ?? "").trim().toLowerCase();
  const isUnnormalizedFailure =
    normStatusLower === "failed" ||
    normStatusLower === "unsupported" ||
    normStatusLower === "rejected";

  const hasZeekSpecificFields =
    cleanZeekText(sourceFields.uid) !== null ||
    connState !== null ||
    durationSeconds !== null ||
    origBytes !== null ||
    respBytes !== null ||
    origPkts !== null ||
    respPkts !== null;

  if (isUnnormalizedFailure && !hasZeekSpecificFields) {
    return null;
  }

  if (!isZeekSource && !hasZeekSpecificFields) {
    return null;
  }

  return {
    uid,
    origIp,
    origPort,
    respIp,
    respPort,
    protocol,
    service,
    connState,
    durationSeconds,
    origBytes,
    respBytes,
    origPkts,
    respPkts,
  };
}

function parseZeekInteger(value: unknown): number | null {
  const num = parseNonNegativeNumber(value);
  return num !== null && Number.isInteger(num) ? num : null;
}

function parseZeekBool(value: unknown): boolean | null {
  if (typeof value === "boolean") return value;
  if (typeof value === "string") {
    const trimmed = value.trim().toLowerCase();
    if (trimmed === "t" || trimmed === "true") return true;
    if (trimmed === "f" || trimmed === "false") return false;
  }
  return null;
}

function parseZeekStringList(value: unknown): { items: string[]; present: boolean } {
  if (Array.isArray(value)) {
    const cleaned = value
      .map((entry) => cleanZeekText(typeof entry === "number" ? String(entry) : entry))
      .filter((entry): entry is string => entry !== null);
    return { items: cleaned, present: true };
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed || trimmed === "-") {
      return { items: [], present: false };
    }
    if (trimmed === "(empty)") {
      return { items: [], present: true };
    }
    const cleaned = trimmed
      .split(",")
      .map((entry) => cleanZeekText(entry))
      .filter((entry): entry is string => entry !== null);
    return { items: cleaned, present: cleaned.length > 0 };
  }
  return { items: [], present: false };
}

function parseZeekNumberList(value: unknown): { items: number[]; present: boolean } {
  if (Array.isArray(value)) {
    const cleaned = value
      .map((entry) => parseNonNegativeNumber(entry))
      .filter((entry): entry is number => entry !== null);
    return { items: cleaned, present: true };
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed || trimmed === "-") {
      return { items: [], present: false };
    }
    if (trimmed === "(empty)") {
      return { items: [], present: true };
    }
    const cleaned = trimmed
      .split(",")
      .map((entry) => parseNonNegativeNumber(entry))
      .filter((entry): entry is number => entry !== null);
    return { items: cleaned, present: cleaned.length > 0 };
  }
  return { items: [], present: false };
}

/**
 * Extracts Zeek DNS query and response telemetry safely from top-level normalized
 * fields and `metadata.source_fields` / `metadata.source_event_id`, ignoring unset
 * placeholders (`-`, `(empty)`, null, undefined) without fabricating missing data.
 */
export function extractZeekDnsDetails(
  event: NormalizedSecurityEvent
): ZeekDnsDetails | null {
  const metadata =
    event.metadata && typeof event.metadata === "object"
      ? (event.metadata as Record<string, unknown>)
      : {};
  const sourceFields =
    metadata.source_fields && typeof metadata.source_fields === "object" && !Array.isArray(metadata.source_fields)
      ? (metadata.source_fields as Record<string, unknown>)
      : {};

  const query = cleanZeekText(event.domain) ?? cleanZeekText(sourceFields.query);
  const qtype = parseZeekInteger(sourceFields.qtype);
  const qtypeName = cleanZeekText(sourceFields.qtype_name);
  const qclass = parseZeekInteger(sourceFields.qclass);
  const qclassName = cleanZeekText(sourceFields.qclass_name);
  const rcode = parseZeekInteger(sourceFields.rcode);
  const rcodeName = cleanZeekText(sourceFields.rcode_name);
  const transId = parseZeekInteger(sourceFields.trans_id);
  const rttSeconds = parseNonNegativeNumber(sourceFields.rtt);
  const parsedAnswers = parseZeekStringList(sourceFields.answers);
  const parsedTtls = parseZeekNumberList(sourceFields.TTLs ?? sourceFields.ttls);
  const ttls = parsedTtls.items;

  const queryFlags = {
    aa: parseZeekBool(sourceFields.AA ?? sourceFields.aa),
    tc: parseZeekBool(sourceFields.TC ?? sourceFields.tc),
    rd: parseZeekBool(sourceFields.RD ?? sourceFields.rd),
    ra: parseZeekBool(sourceFields.RA ?? sourceFields.ra),
    z: parseZeekInteger(sourceFields.Z ?? sourceFields.z),
    rejected: parseZeekBool(sourceFields.rejected),
  };
  const hasAnyQueryFlag =
    queryFlags.aa !== null ||
    queryFlags.tc !== null ||
    queryFlags.rd !== null ||
    queryFlags.ra !== null ||
    queryFlags.z !== null ||
    queryFlags.rejected !== null;

  const eventTypeLower = String(event.event_type ?? "").trim().toLowerCase();
  const declaredLogType =
    cleanZeekText(sourceFields.log_type)?.toLowerCase() ??
    cleanZeekText(sourceFields._path)?.toLowerCase();
  const isZeekSource = String(event.source).toLowerCase() === "zeek";

  if (
    declaredLogType === "conn" ||
    declaredLogType === "http" ||
    declaredLogType === "ssl"
  ) {
    return null;
  }

  const normStatusLower = String(event.normalization_status ?? "").trim().toLowerCase();
  const isUnnormalizedFailure =
    normStatusLower === "failed" ||
    normStatusLower === "unsupported" ||
    normStatusLower === "rejected";

  const hasExplicitDnsFields =
    qtype !== null ||
    qtypeName !== null ||
    qclass !== null ||
    qclassName !== null ||
    rcode !== null ||
    rcodeName !== null ||
    transId !== null ||
    rttSeconds !== null ||
    parsedAnswers.present ||
    parsedTtls.present ||
    hasAnyQueryFlag ||
    cleanZeekText(sourceFields.query) !== null;

  if (isUnnormalizedFailure && !hasExplicitDnsFields && cleanZeekText(event.domain) === null) {
    return null;
  }

  const isNonDnsEventType =
    Boolean(eventTypeLower) && eventTypeLower !== "network.dns";

  const isDnsEvent =
    declaredLogType === "dns" ||
    (isZeekSource && eventTypeLower === "network.dns") ||
    (isZeekSource &&
      !isNonDnsEventType &&
      (hasExplicitDnsFields || query !== null));

  if (!isDnsEvent) {
    return null;
  }

  return {
    uid: cleanZeekText(metadata.source_event_id) ?? cleanZeekText(sourceFields.uid),
    query,
    qtype,
    qtypeName,
    qclass,
    qclassName,
    rcode,
    rcodeName,
    origIp: cleanZeekText(event.source_ip) ?? cleanZeekText(sourceFields["id.orig_h"]),
    origPort: parseValidPort(event.source_port) ?? parseValidPort(sourceFields["id.orig_p"]),
    respIp: cleanZeekText(event.destination_ip) ?? cleanZeekText(sourceFields["id.resp_h"]),
    respPort: parseValidPort(event.destination_port) ?? parseValidPort(sourceFields["id.resp_p"]),
    protocol: cleanZeekText(sourceFields.proto) ?? cleanZeekText(event.protocol),
    transId,
    rttSeconds,
    answers: parsedAnswers.items,
    hasAnswersField: parsedAnswers.present,
    ttls,
    hasTtlsField: parsedTtls.present,
    queryFlags,
    hasAnyQueryFlag,
  };
}

const INTEGRITY_FLAG_SPECS: ReadonlyArray<{
  flag: NormalizedIntegrityFlagState["flag"];
  label: string;
  activeDescription: string;
  clearDescription: string;
}> = [
  {
    flag: "possible_duplicate",
    label: "Possible Duplicate",
    activeDescription: "Matching raw_hash observed during ingestion.",
    clearDescription: "No duplicate raw_hash match reported.",
  },
  {
    flag: "raw_truncated",
    label: "Raw Truncated",
    activeDescription: "Raw telemetry exceeded 65,536 bytes and was truncated.",
    clearDescription: "Raw telemetry stored within the 65,536-byte limit.",
  },
  {
    flag: "timestamp_future",
    label: "Future Timestamp",
    activeDescription: "Event timestamp exceeded backend future-skew threshold.",
    clearDescription: "Event timestamp within allowed future clock skew.",
  },
  {
    flag: "timestamp_stale",
    label: "Stale Timestamp",
    activeDescription: "Event timestamp exceeded backend staleness threshold.",
    clearDescription: "Event timestamp within configured retention window.",
  },
];

/**
 * Extracts explicitly present boolean integrity flags from backend metadata
 * without inferring or fabricating absent or malformed values.
 */
export function extractNormalizedIntegrityFlags(
  metadata: NormalizedEventMetadata | Record<string, unknown> | null | undefined
): NormalizedIntegrityFlagState[] {
  const result: NormalizedIntegrityFlagState[] = [];
  for (const spec of INTEGRITY_FLAG_SPECS) {
    const value = getMetadataBooleanFlag(metadata, spec.flag);
    if (value === null) continue;
    result.push({
      flag: spec.flag,
      label: spec.label,
      active: value,
      description: value ? spec.activeDescription : spec.clearDescription,
    });
  }
  return result;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function formatSafeNonObjectScalar(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed ? redactSensitiveText(trimmed) : null;
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? String(value) : null;
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  try {
    const serialized = JSON.stringify(value);
    if (!serialized) return null;
    return redactSensitiveText(serialized);
  } catch {
    return null;
  }
}

function readValidProcessId(value: unknown): number | null {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    return null;
  }
  return value;
}

/**
 * Extracts process and identity fields from backend NormalizedEventMetadata,
 * skipping absent, null, empty, or unsafe values without fabricating defaults.
 */
export function extractProcessAndIdentityMetadata(
  metadata: NormalizedEventMetadata | Record<string, unknown> | null | undefined
): ProcessAndIdentityMetadata | null {
  if (!isPlainRecord(metadata)) {
    return null;
  }

  const pid = readValidProcessId(metadata.pid);
  const parentPid = readValidProcessId(metadata.parent_pid);
  const parentProcess =
    typeof metadata.parent_process === "string" && metadata.parent_process.trim()
      ? redactSensitiveText(metadata.parent_process.trim())
      : null;
  const processPath =
    typeof metadata.process_path === "string" && metadata.process_path.trim()
      ? redactSensitiveText(metadata.process_path.trim())
      : null;
  const userDomain =
    typeof metadata.user_domain === "string" && metadata.user_domain.trim()
      ? redactSensitiveText(metadata.user_domain.trim())
      : null;

  const hashes: ProcessHashEntry[] = [];
  if (isPlainRecord(metadata.hashes)) {
    for (const key of Object.keys(metadata.hashes)) {
      const algo = key.trim();
      if (!algo) continue;
      const safeDigest = formatSafeNonObjectScalar(metadata.hashes[key]);
      if (safeDigest) {
        hashes.push({ algorithm: algo, digest: safeDigest });
      }
    }
  }

  const tags: string[] = [];
  if (Array.isArray(metadata.tags)) {
    for (const item of metadata.tags) {
      const safeTag = formatSafeNonObjectScalar(item);
      if (safeTag) {
        tags.push(safeTag);
      }
    }
  }

  const hasAny =
    pid !== null ||
    parentPid !== null ||
    parentProcess !== null ||
    processPath !== null ||
    userDomain !== null ||
    hashes.length > 0 ||
    tags.length > 0;

  if (!hasAny) {
    return null;
  }

  return {
    pid,
    parentPid,
    parentProcess,
    processPath,
    userDomain,
    hashes,
    tags,
  };
}

const SENSITIVE_SOURCE_KEY_RE =
  /^(?:password|passwd|passphrase|secret|api_?key|apikey|access_?token|refresh_?token|id_?token|bearer_?token|session_?token|client_?secret|private_?key|credential|credentials|authorization|auth_header|set_cookie|cookie|raw_payload|raw_event)$|_(?:password|passwd|passphrase|secret|api_?key|apikey|token|private_?key|credential|credentials)$/i;

/**
 * Identifies metadata.source_fields keys that could carry raw secrets or raw payloads.
 */
export function isSensitiveSourceFieldKey(key: string): boolean {
  return SENSITIVE_SOURCE_KEY_RE.test(key.trim());
}

/**
 * Extracts non-empty top-level metadata.source_fields entries safely.
 */
export function extractSourceNativeEntries(
  metadata: NormalizedEventMetadata | Record<string, unknown> | null | undefined
): SourceNativeEntry[] {
  if (!isPlainRecord(metadata) || !isPlainRecord(metadata.source_fields)) {
    return [];
  }
  const sourceFields = metadata.source_fields;
  return Object.keys(sourceFields).map((key) => ({
    key,
    value: sourceFields[key],
  }));
}
