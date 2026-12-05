import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import * as apiModule from "@/lib/api";
import {
  ApiClient,
  ApiError,
  MAX_DETECTION_ARRAY_ITEMS,
  MAX_DETECTION_JSON_DEPTH,
  MAX_DETECTION_KEY_LENGTH,
  MAX_DETECTION_LIST_ITEMS,
  MAX_DETECTOR_ID_LENGTH,
  MAX_DETECTIONS_RULE_IDS,
  MAX_RULE_ID_LENGTH,
  RULE_ID_PATTERN,
  buildDetectionsQueryString,
  evaluateDetections,
  fetchDetectionRules,
  hasUnsafeControlChars,
  isValidDetectorId,
  isValidRuleId,
  normalizeDetectionEvidenceItem,
  normalizeDetectionResult,
  normalizeEventFeatures,
  queryDetections,
  queryNormalizedEvents,
  sanitizeBoundedDetectionJson,
} from "@/lib/api";
import { DetectionList } from "@/features/detections/detection-list";
import type {
  DetectionResult,
  EventFeatures,
  SigmaExplanationData,
  SigmaRuleCatalogMetadata,
} from "@/types";

// ---------------------------------------------------------------------------
// Day 38 Contract Alignment, Runtime Validators & Identifier Boundary Tests
// Verifies strict alignment with develop (03f6d64) without inventing HTTP
// endpoints for EventFeatures or DetectionResult.
// ---------------------------------------------------------------------------

function makeNestedObject(depth: number): Record<string, unknown> {
  let node: Record<string, unknown> = { leaf: "ok" };
  for (let i = 1; i < depth; i += 1) {
    node = { n: node };
  }
  return node;
}

function makeValidFeatures(): EventFeatures {
  return {
    categorical: {
      event_type: "process.create",
      event_category: "process",
      source: "sysmon",
      protocol: null,
      severity: 4,
      is_internal_src: true,
      is_internal_dst: null,
    },
    network: {
      src_ip_private: true,
      dst_ip_private: false,
      dst_port_well_known: false,
      dst_port_suspicious: true,
      geo_country_src: null,
      geo_country_dst: "DE",
      is_external_to_internal: false,
    },
    process: {
      process_name: "powershell.exe",
      has_encoded_command: true,
      command_line_length: 96,
      parent_child_suspicious: true,
      is_lolbin: true,
    },
    file: {
      has_hash: true,
      hash_known_malware: null,
      file_extension: ".exe",
    },
    dns: {
      domain_length: null,
      subdomain_count: null,
      tld: null,
      domain_entropy: null,
    },
    temporal: {
      hour_of_day: 14,
      day_of_week: 4,
      is_business_hours: true,
    },
  };
}

function makeSigmaExplanation(): SigmaExplanationData {
  return {
    rule_title: "Encoded PowerShell Command Execution",
    matched_fields: ["metadata.process_path", "command_line"],
    indicator_count: 2,
  };
}

function makeSigmaRuleMetadata(): SigmaRuleCatalogMetadata {
  return {
    title: "Encoded PowerShell Command Execution",
    rule_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
    rule_version: "1.0.0",
    rule_hash: "sha256:" + "a".repeat(64),
    status: "experimental",
    level: "high",
    logsource: {
      category: "process_creation",
      product: "windows",
    },
    author: "AutoSOC Detection Team",
    tags: ["attack.execution", "attack.t1059.001"],
    target_event_types: ["process.create"],
  };
}

function makeValidDetectionResult(
  overrides: Partial<DetectionResult> = {}
): DetectionResult {
  return {
    detection_id: "11111111-1111-4111-8111-111111111111",
    created_at: "2026-12-05T10:00:00.000Z",
    source_event_id: "22222222-2222-4222-8222-222222222222",
    source_event_ref: {
      event_id: "22222222-2222-4222-8222-222222222222",
      timestamp: "2026-12-05T09:59:59.000Z",
      host: "wkst-38.corp.local",
      event_type: "process.create",
    },
    detector_type: "rule_sigma",
    detector_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
    detector_version: "1.0.0",
    severity: 4,
    confidence: 1.0,
    matched_indicators: ["command_line=re:-enc"],
    evidence: [
      {
        field: "command_line",
        value: "powershell.exe -EncodedCommand SQBFAFgA",
        indicator: "re:-enc",
      },
    ],
    mitre_tactics: ["TA0002"],
    mitre_techniques: ["T1059.001"],
    explanation: "Sigma rule matched Encoded PowerShell",
    explanation_data: makeSigmaExplanation(),
    rule_metadata: makeSigmaRuleMetadata(),
    raw_score: null,
    feature_snapshot: makeValidFeatures(),
    ...overrides,
  };
}

describe("Day 38 Backend Contract Alignment & Validators", () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it("does not expose speculative HTTP endpoints for unimplemented Week 6 routes", () => {
    const exportedKeys = Object.keys(apiModule);
    expect(exportedKeys).not.toContain("fetchDetectionResults");
    expect(exportedKeys).not.toContain("queryDetectionResults");
    expect(exportedKeys).not.toContain("fetchEventFeatures");
    expect(exportedKeys).not.toContain("DETECTION_RESULTS_ENDPOINT");
    expect(exportedKeys).not.toContain("EVENT_FEATURES_ENDPOINT");
  });

  it("validates and normalizes EventFeatures while stripping deferred/prototype keys", () => {
    const raw = {
      ...makeValidFeatures(),
      behavioral: { event_rate_5m: 99 },
      temporal: {
        hour_of_day: 9,
        day_of_week: 1,
        is_business_hours: true,
        time_since_last_event_from_host: 120,
      },
    };
    const normalized = normalizeEventFeatures(raw);
    expect(normalized).not.toBeNull();
    expect(Object.keys(normalized!).sort()).toEqual([
      "categorical",
      "dns",
      "file",
      "network",
      "process",
      "temporal",
    ]);
    expect("behavioral" in normalized!).toBe(false);
    expect("time_since_last_event_from_host" in normalized!.temporal).toBe(false);

    // Invalid severity / missing namespace / wrong container rejected
    expect(
      normalizeEventFeatures({
        ...makeValidFeatures(),
        categorical: {
          ...makeValidFeatures().categorical,
          severity: 6,
        },
      })
    ).toBeNull();
    expect(normalizeEventFeatures({ categorical: {} })).toBeNull();
    expect(normalizeEventFeatures([])).toBeNull();
  });

  it("validates DetectionResult while preserving separation of explanation_data and rule_metadata", () => {
    const sigmaRaw = makeValidDetectionResult();
    const sigmaParsed = normalizeDetectionResult(sigmaRaw);
    expect(sigmaParsed).not.toBeNull();
    expect(sigmaParsed!.detector_type).toBe("rule_sigma");
    expect(sigmaParsed!.explanation_data).toEqual(makeSigmaExplanation());
    expect(sigmaParsed!.rule_metadata).toEqual(makeSigmaRuleMetadata());
    expect("rule_hash" in (sigmaParsed!.explanation_data ?? {})).toBe(false);
    expect("matched_fields" in (sigmaParsed!.rule_metadata ?? {})).toBe(false);

    // Non-Sigma ML result with SHAP in explanation_data and null/empty rule_metadata
    const mlParsed = normalizeDetectionResult(
      makeValidDetectionResult({
        detector_type: "ml_classification",
        detector_id: "ml-xgb-classifier-v1",
        confidence: 0.91,
        explanation: null,
        explanation_data: { shap_top: [{ feature: "has_encoded_command", value: 0.42 }] },
        rule_metadata: null,
        raw_score: 0.91,
        feature_snapshot: null,
      })
    );
    expect(mlParsed).not.toBeNull();
    expect(mlParsed!.rule_metadata).toBeNull();
    expect(mlParsed!.explanation_data).toEqual({
      shap_top: [{ feature: "has_encoded_command", value: 0.42 }],
    });

    const emptyMetaParsed = normalizeDetectionResult(
      makeValidDetectionResult({ rule_metadata: {} })
    );
    expect(emptyMetaParsed?.rule_metadata).toEqual({});

    // Case-exact DetectorTypeEnum + confidence bounds + evidence validation
    expect(
      normalizeDetectionResult({ ...sigmaRaw, detector_type: "RULE_SIGMA" })
    ).toBeNull();
    expect(normalizeDetectionResult({ ...sigmaRaw, confidence: 1.01 })).toBeNull();
    expect(normalizeDetectionResult({ ...sigmaRaw, confidence: Number.NaN })).toBeNull();
    expect(normalizeDetectionResult({ ...sigmaRaw, severity: 0 })).toBeNull();
    expect(
      normalizeDetectionResult({
        ...sigmaRaw,
        source_event_ref: { event_id: "22222222-2222-4222-8222-222222222222" },
      })
    ).toBeNull();
    expect(
      normalizeDetectionResult({ ...sigmaRaw, evidence: [{ field: "a" }] })
    ).toBeNull();
  });

  it("enforces distinct boundaries for Day 28 rule_id (64 chars) vs Week 6 detector_id (128 chars)", () => {
    expect(MAX_RULE_ID_LENGTH).toBe(64);
    expect(MAX_DETECTOR_ID_LENGTH).toBe(128);
    expect(MAX_DETECTIONS_RULE_IDS).toBe(32);
    expect(RULE_ID_PATTERN.source).toBe("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$");

    // 64-char valid rule ID passes both Day 28 rule_id and Week 6 detector_id
    const id64 = "R" + "a".repeat(63);
    expect(isValidRuleId(id64)).toBe(true);
    expect(isValidDetectorId(id64)).toBe(true);

    // 65..128-char identifier fails Day 28 rule_id (64) but passes Week 6 detector_id (128)
    const id128 = "detector-" + "b".repeat(119);
    expect(id128).toHaveLength(128);
    expect(isValidRuleId(id128)).toBe(false);
    expect(isValidDetectorId(id128)).toBe(true);

    // 129-char identifier fails both
    const id129 = "d".repeat(129);
    expect(isValidRuleId(id129)).toBe(false);
    expect(isValidDetectorId(id129)).toBe(false);

    // Control chars / whitespace / punctuation fail appropriately
    expect(isValidDetectorId("bad id")).toBe(false);
    expect(isValidDetectorId("bad\x00id")).toBe(false);
    expect(hasUnsafeControlChars("ok")).toBe(false);
    expect(hasUnsafeControlChars("bad\u202eid")).toBe(true);

    // Week 6 normalizeDetectionResult accepts valid 128-char detector_id while rejecting 129 chars
    expect(
      normalizeDetectionResult(makeValidDetectionResult({ detector_id: id128 }))
    ).not.toBeNull();
    expect(
      normalizeDetectionResult(makeValidDetectionResult({ detector_id: id129 }))
    ).toBeNull();
  });

  it("rejects invalid nested JSON, cycles, non-finite floats, NUL bytes, and oversized keys/arrays", () => {
    expect(MAX_DETECTION_JSON_DEPTH).toBe(16);
    expect(MAX_DETECTION_LIST_ITEMS).toBe(256);
    expect(MAX_DETECTION_ARRAY_ITEMS).toBe(512);
    expect(MAX_DETECTION_KEY_LENGTH).toBe(128);

    // Exact depth parity with backend results_repository.py: 16 passes, 17 rejects
    expect(sanitizeBoundedDetectionJson(makeNestedObject(16))).not.toBeNull();
    expect(sanitizeBoundedDetectionJson(makeNestedObject(17))).toBeNull();

    // Cycles and non-finite / NUL / oversized keys / arrays reject cleanly
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    expect(sanitizeBoundedDetectionJson(cyclic)).toBeNull();
    expect(sanitizeBoundedDetectionJson({ val: Number.POSITIVE_INFINITY })).toBeNull();
    expect(sanitizeBoundedDetectionJson({ msg: "abc\x00def" })).toBeNull();
    expect(sanitizeBoundedDetectionJson({ ["k".repeat(129)]: "ok" })).toBeNull();
    expect(
      sanitizeBoundedDetectionJson({ arr: new Array(MAX_DETECTION_ARRAY_ITEMS + 1).fill(1) })
    ).toBeNull();

    const withProto = JSON.parse('{"safe":1,"__proto__":{"polluted":true}}');
    expect(sanitizeBoundedDetectionJson(withProto)).toBeNull();

    // DetectionResult rejects invalid nested explanation_data, rule_metadata, evidence, and snapshot
    const deep = makeNestedObject(17);
    expect(
      normalizeDetectionResult(makeValidDetectionResult({ explanation_data: deep }))
    ).toBeNull();
    expect(
      normalizeDetectionResult(makeValidDetectionResult({ rule_metadata: deep }))
    ).toBeNull();
    expect(
      normalizeDetectionResult(makeValidDetectionResult({ feature_snapshot: deep }))
    ).toBeNull();
    expect(
      normalizeDetectionEvidenceItem({ field: "cmd", value: deep })
    ).toBeNull();
  });

  it("enforces control-char filtering and rule ID bounds on existing Day 28 and Week 5 endpoints", async () => {
    const qs = buildDetectionsQueryString({
      rule_id: "bad\u202erule",
      status: "open\x07",
      start_time: "2026-12-01\x07T00:00:00Z",
      end_time: "2026-12-01T23:59:59Z",
    });
    const parsedQs = new URLSearchParams(qs);
    expect(parsedQs.has("rule_id")).toBe(false);
    expect(parsedQs.has("status")).toBe(false);
    expect(parsedQs.has("start_time")).toBe(false);
    expect(parsedQs.get("end_time")).toBe("2026-12-01T23:59:59Z");

    const postSpy = jest.spyOn(ApiClient, "post");
    await expect(
      evaluateDetections({ rule_ids: ["6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001", "-invalid"] })
    ).rejects.toThrow(/Invalid rule_id/i);
    await expect(
      evaluateDetections({ rule_ids: ["R" + "a".repeat(64)] })
    ).rejects.toThrow(/Invalid rule_id/i);
    expect(postSpy).not.toHaveBeenCalled();
  });

  it("handles HTTP error statuses on existing detection/event APIs cleanly via mocked fetch", async () => {
    const originalFetch = global.fetch;
    const fetchMock = jest.fn();
    global.fetch = fetchMock as unknown as typeof fetch;

    try {
      fetchMock.mockResolvedValueOnce({
        ok: false,
        status: 422,
        statusText: "Unprocessable Entity",
        headers: new Headers({ "content-type": "application/json", "x-request-id": "cid-d38-422" }),
        json: async () => ({
          message: "Validation error",
          errors: [{ field: "query -> rule_id", message: "Invalid rule_id" }],
        }),
      } as unknown as Response);

      let captured422: unknown;
      try {
        await queryDetections({ rule_id: "DET-AUTH-001" });
      } catch (err) {
        captured422 = err;
      }
      expect(captured422).toBeInstanceOf(ApiError);
      expect((captured422 as ApiError).correlationId).toBe("cid-d38-422");
      expect((captured422 as ApiError).validationErrors).toEqual([
        { field: "query -> rule_id", message: "Invalid rule_id", type: undefined },
      ]);

      fetchMock.mockResolvedValueOnce({
        ok: true,
        status: 200,
        statusText: "OK",
        headers: new Headers({ "content-type": "text/html" }),
        text: async () => "<html>Bad Proxy</html>",
      } as unknown as Response);
      await expect(queryNormalizedEvents({ limit: 5 })).rejects.toThrow(
        "Unexpected response content type received from backend."
      );

      fetchMock.mockResolvedValueOnce({
        ok: false,
        status: 503,
        statusText: "Service Unavailable",
        headers: new Headers({ "content-type": "application/json" }),
        json: async () => ({ detail: "postgres unavailable" }),
      } as unknown as Response);
      await expect(fetchDetectionRules(true)).rejects.toBeInstanceOf(ApiError);
    } finally {
      global.fetch = originalFetch;
    }
  });

  it("preserves DetectionList UI rule_id filter validation using shared api validator", async () => {
    const getSpy = jest.spyOn(ApiClient, "get").mockResolvedValue({
      items: [],
      count: 0,
      total: 0,
      limit: 20,
      offset: 0,
      has_more: false,
    });

    render(React.createElement(DetectionList));
    await screen.findByText(/No detections found/i);
    expect(getSpy).toHaveBeenCalledTimes(1);

    const ruleInput = screen.getByLabelText("Filter by rule ID");
    fireEvent.change(ruleInput, { target: { value: "bad\x00rule" } });
    fireEvent.click(screen.getByRole("button", { name: /Apply Filters/i }));
    expect(
      await screen.findByText(/Rule ID must start with an alphanumeric character/i)
    ).toBeInTheDocument();
    expect(getSpy).toHaveBeenCalledTimes(1);

    fireEvent.change(ruleInput, { target: { value: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001" } });
    fireEvent.click(screen.getByRole("button", { name: /Apply Filters/i }));
    await waitFor(() => {
      expect(getSpy).toHaveBeenCalledTimes(2);
    });
  });
});
