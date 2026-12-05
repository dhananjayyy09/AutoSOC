import React from "react";
import { render, screen, waitFor } from "@testing-library/react";
import * as apiModule from "@/lib/api";
import {
  ApiError,
  DETECTIONS_ENDPOINT,
  DETECTION_RULES_ENDPOINT,
  EVENTS_NORMALIZED_ENDPOINT,
  MAX_DETECTION_JSON_DEPTH,
  MAX_DETECTIONS_RULE_IDS,
  MAX_DETECTOR_ID_LENGTH,
  MAX_RULE_ID_LENGTH,
  buildDetectionsQueryString,
  evaluateDetections,
  extractSafeExplanationSummary,
  extractSafeFeatureSnapshotGroups,
  extractSafeRuleProvenance,
  fetchDetectionById,
  fetchDetectionRules,
  formatSafeDetectionEvidenceValue,
  isValidDetectorId,
  isValidRuleId,
  normalizeDetectionResult,
  queryDetections,
} from "@/lib/api";
import * as detectionsFeature from "@/features/detections";
import { DetectionList, DetectionRulesPanel } from "@/features/detections";
import type { DetectionResponse, DetectionResult, EventFeatures } from "@/types";

// ---------------------------------------------------------------------------
// Day 39 Frontend Dependency & Safe Domain Adapter Verification
// Confirms zero invented HTTP endpoints while DJ's Day 39 APIs are unfrozen,
// verifies Day 28 live detection endpoints/UI regression, and tests pure Day 39
// provenance, explanation, evidence, and feature-snapshot safety helpers.
// ---------------------------------------------------------------------------

function makeSampleFeatures(): EventFeatures {
  return {
    categorical: {
      event_type: "process_creation",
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
      geo_country_dst: "NL",
      is_external_to_internal: false,
    },
    process: {
      process_name: "powershell.exe",
      has_encoded_command: true,
      command_line_length: 128,
      parent_child_suspicious: true,
      is_lolbin: true,
    },
    file: {
      has_hash: true,
      hash_known_malware: false,
      file_extension: ".ps1",
    },
    dns: {
      domain_length: null,
      subdomain_count: null,
      tld: null,
      domain_entropy: null,
    },
    temporal: {
      hour_of_day: 22,
      day_of_week: 5,
      is_business_hours: false,
    },
  };
}

function makeSampleDetectionResponse(overrides: Partial<DetectionResponse> = {}): DetectionResponse {
  return {
    detection_id: "11111111-1111-4111-8111-111111111111",
    rule_id: "suspicious_powershell_encoded",
    rule_name: "Suspicious Encoded PowerShell",
    severity: 4,
    detection_timestamp: "2026-12-05T10:15:00Z",
    first_observed_timestamp: "2026-12-05T10:14:55Z",
    last_observed_timestamp: "2026-12-05T10:15:00Z",
    matched_event_count: 1,
    source_ip: "10.0.0.25",
    destination_ip: "198.51.100.12",
    destination_port: 443,
    host: "wks-01",
    user: "alice",
    domain: null,
    matched_condition_summary: "command_line contains -EncodedCommand",
    evidence_event_ids: ["22222222-2222-4222-8222-222222222222"],
    evidence_refs: [],
    status: "open",
    status_updated_at: null,
    status_updated_by: null,
    status_reason: null,
    created_at: "2026-12-05T10:15:01Z",
    updated_at: "2026-12-05T10:15:01Z",
    ...overrides,
  };
}

function makeNestedDepthObject(depth: number): Record<string, unknown> {
  let current: Record<string, unknown> = { leaf: "ok" };
  for (let i = 1; i < depth; i += 1) {
    current = { nested: current };
  }
  return current;
}

function mockFetchJsonResponse(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: (header: string) =>
        header.toLowerCase() === "content-type" ? "application/json" : null,
    },
    json: async () => body,
    text: async () => JSON.stringify(body),
  } as unknown as Response;
}

describe("Day 39 Backend Contract Readiness & Anti-Drift Guards", () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
    jest.restoreAllMocks();
  });

  it("exposes verified Day 39 backend endpoints while keeping standalone EventFeatures endpoints deferred", () => {
    expect(DETECTIONS_ENDPOINT).toBe("/api/v1/detections");
    expect(DETECTION_RULES_ENDPOINT).toBe("/api/v1/detections/rules");
    expect(EVENTS_NORMALIZED_ENDPOINT).toBe("/api/v1/events/normalized");

    const record = apiModule as Record<string, unknown>;
    expect(record.DETECTION_RESULTS_ENDPOINT).toBe("/api/v1/detections/results");
    expect(record.SIGMA_RULES_ENDPOINT).toBe("/api/v1/detections/rules/sigma");
    expect(record.SIGMA_STATUS_ENDPOINT).toBe("/api/v1/detections/rules/sigma/status");
    expect(typeof record.queryDetectionResults).toBe("function");
    expect(typeof record.fetchDetectionResultById).toBe("function");
    expect(typeof record.fetchSigmaRules).toBe("function");
    expect(typeof record.fetchSigmaEngineStatus).toBe("function");

    // Standalone EventFeatures HTTP routes remain deferred (snapshot delivered via DetectionResult.feature_snapshot)
    expect(record.fetchEventFeatures).toBeUndefined();
    expect(record.EVENT_FEATURES_ENDPOINT).toBeUndefined();
    expect(record.fetchDetectionResults).toBeUndefined();

    const uiRecord = detectionsFeature as Record<string, unknown>;
    expect(uiRecord.DETECTION_RESULTS_ENDPOINT).toBe("/api/v1/detections/results");
    expect(uiRecord.SIGMA_RULES_ENDPOINT).toBe("/api/v1/detections/rules/sigma");
    expect(uiRecord.SIGMA_STATUS_ENDPOINT).toBe("/api/v1/detections/rules/sigma/status");
  });

  it("preserves frozen Day 28 detection query bounds and rejects invalid evaluation rule IDs", async () => {
    expect(MAX_RULE_ID_LENGTH).toBe(64);
    expect(MAX_DETECTOR_ID_LENGTH).toBe(128);
    expect(MAX_DETECTIONS_RULE_IDS).toBe(32);

    const qs = buildDetectionsQueryString({
      rule_id: "rule\x00bad",
      status: "OPEN",
      severity: 4,
      limit: 5000,
      offset: -5,
    });
    const parsed = new URLSearchParams(qs);
    expect(parsed.get("rule_id")).toBeNull();
    expect(parsed.get("status")).toBe("open");
    expect(parsed.get("severity")).toBe("4");
    expect(parsed.get("limit")).toBe("100");
    expect(parsed.get("offset")).toBeNull();

    const longSigmaDetectorId = `sigma.windows.process_creation.${"a".repeat(70)}`;
    expect(longSigmaDetectorId.length).toBeGreaterThan(64);
    expect(longSigmaDetectorId.length).toBeLessThanOrEqual(128);
    expect(isValidDetectorId(longSigmaDetectorId)).toBe(true);
    expect(isValidRuleId(longSigmaDetectorId)).toBe(false);

    const fetchSpy = jest.fn();
    global.fetch = fetchSpy as unknown as typeof fetch;

    await expect(
      evaluateDetections({ rule_ids: [longSigmaDetectorId] })
    ).rejects.toThrow("Invalid rule_id in evaluation request");

    const tooManyRules = Array.from({ length: 33 }, (_, i) => `rule_${i}`);
    await expect(
      evaluateDetections({ rule_ids: tooManyRules })
    ).rejects.toThrow("At most 32 rule IDs");

    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("handles live Day 28 queryDetections, fetchDetectionRules, and 404/500 ApiError states", async () => {
    const sample = makeSampleDetectionResponse();
    global.fetch = jest
      .fn()
      .mockResolvedValueOnce(
        mockFetchJsonResponse({
          items: [sample],
          count: 1,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
        })
      )
      .mockResolvedValueOnce(
        mockFetchJsonResponse({
          items: [],
          count: 0,
        })
      )
      .mockResolvedValueOnce(
        mockFetchJsonResponse({ detail: "Detection not found" }, 404)
      ) as unknown as typeof fetch;

    const detections = await queryDetections({ limit: 20, offset: 0 });
    expect(detections.items).toHaveLength(1);
    expect(detections.items[0].rule_id).toBe("suspicious_powershell_encoded");

    const emptyRules = await fetchDetectionRules(true);
    expect(emptyRules.items).toEqual([]);
    expect(emptyRules.count).toBe(0);

    await expect(
      fetchDetectionById("11111111-1111-4111-8111-111111111111")
    ).rejects.toThrow(ApiError);
  });
});

describe("Day 39 Safe Provenance, Explanation, Evidence & Snapshot Adapters", () => {
  it("extracts rule provenance while stripping internal source_path and blocking explanation bleed", () => {
    const provenance = extractSafeRuleProvenance({
      title: "Suspicious\u202e PowerShell Bearer tok-12345\nExtra Line",
      rule_id: "sigma_win_powershell_01",
      rule_version: "1.2.0",
      rule_hash: "sha256:abcdef0123456789",
      status: "experimental",
      level: "high",
      logsource: {
        category: "process_creation",
        product: "windows",
        service: "sysmon",
      },
      author: "AutoSOC\u202b Team api_key=sk-secret999999",
      tags: ["attack.execution", "attack.t1059.001", "attack.execution"],
      target_event_types: ["process_creation", "process_creation"],
      source_path: "/opt/autosoc/backend/app/detection/rules_sigma/internal_rule.yml",
      matched_fields: ["process.command_line"],
      indicator_count: 2,
    });

    expect(provenance).not.toBeNull();
    expect(provenance?.title).toBe("Suspicious  PowerShell Bearer [REDACTED]");
    expect(provenance?.rule_id).toBe("sigma_win_powershell_01");
    expect(provenance?.rule_version).toBe("1.2.0");
    expect(provenance?.rule_hash).toBe("sha256:abcdef0123456789");
    expect(provenance?.logsource).toEqual({
      category: "process_creation",
      product: "windows",
      service: "sysmon",
    });
    expect(provenance?.author).toContain("[REDACTED]");
    expect(provenance?.author).not.toContain("sk-secret999999");
    expect(provenance?.author).not.toContain("\u202b");
    expect(provenance?.tags).toEqual(["attack.execution", "attack.t1059.001"]);
    expect(provenance?.target_event_types).toEqual(["process_creation"]);
    expect("source_path" in (provenance as unknown as Record<string, unknown>)).toBe(false);
    expect("matched_fields" in (provenance as unknown as Record<string, unknown>)).toBe(false);
    expect("indicator_count" in (provenance as unknown as Record<string, unknown>)).toBe(false);
  });

  it("rejects malformed, NUL-injected, or over-limit rule provenance cleanly", () => {
    expect(extractSafeRuleProvenance(null)).toBeNull();
    expect(
      extractSafeRuleProvenance({
        title: "Missing rule_id",
      })
    ).toBeNull();
    expect(
      extractSafeRuleProvenance({
        title: "Oversized rule_id",
        rule_id: "r".repeat(MAX_RULE_ID_LENGTH + 1),
      })
    ).toBeNull();
    expect(
      extractSafeRuleProvenance({
        title: "Invalid control char in rule_id",
        rule_id: "rule\x00id",
      })
    ).toBeNull();
    expect(
      extractSafeRuleProvenance({
        title: "Valid Title",
        rule_id: "valid_rule_id",
        author: "AutoSOC\x00Bad",
      })
    ).toBeNull();
  });

  it("extracts explanation summary strictly separate from catalog provenance and redacts secrets", () => {
    const summary = extractSafeExplanationSummary({
      explanation: "Matched password=supersecretvalue on postgresql://admin:pw123@db.internal/soc",
      explanation_data: {
        rule_title: "Encoded PowerShell\u202e with token=abc123",
        matched_fields: ["process.command_line", "process.parent", "process.command_line"],
        indicator_count: 2,
        rule_hash: "should_not_copy",
        source_path: "/secret/internal/path.yml",
        logsource: { product: "windows" },
      },
    });

    expect(summary).not.toBeNull();
    expect(summary?.summary_text).toBe(
      "Matched password=[REDACTED] on postgresql://[REDACTED]@db.internal/soc"
    );
    expect(summary?.rule_title).toBe("Encoded PowerShell  with token=[REDACTED]");
    expect(summary?.matched_fields).toEqual(["process.command_line", "process.parent"]);
    expect(summary?.indicator_count).toBe(2);
    expect("rule_hash" in (summary as unknown as Record<string, unknown>)).toBe(false);
    expect("source_path" in (summary as unknown as Record<string, unknown>)).toBe(false);
    expect("logsource" in (summary as unknown as Record<string, unknown>)).toBe(false);

    const fractional = extractSafeExplanationSummary({
      explanation: null,
      explanation_data: {
        rule_title: "Test",
        matched_fields: [],
        indicator_count: -1,
      },
    });
    expect(fractional?.indicator_count).toBeUndefined();

    expect(
      extractSafeExplanationSummary({
        explanation: "   ",
        explanation_data: null,
      })
    ).toBeNull();
  });

  it("formats detection evidence values safely without [object Object], leaks, or crashes", () => {
    expect(formatSafeDetectionEvidenceValue(null)).toBe("-");
    expect(formatSafeDetectionEvidenceValue(undefined)).toBe("-");
    expect(formatSafeDetectionEvidenceValue(true)).toBe("true");
    expect(formatSafeDetectionEvidenceValue(443)).toBe("443");
    expect(formatSafeDetectionEvidenceValue(Number.NaN)).toBe("[invalid number]");
    expect(formatSafeDetectionEvidenceValue("Authorization: Bearer secret-jwt-token")).toBe(
      "Authorization=[REDACTED]"
    );

    const structured = formatSafeDetectionEvidenceValue({
      cmd: "curl --token my-secret-value https://example.com",
      ports: [80, 443],
    });
    expect(structured).not.toContain("[object Object]");
    expect(structured).not.toContain("my-secret-value");
    expect(structured).toContain("[REDACTED]");

    const cyclic: Record<string, unknown> = { a: 1 };
    cyclic.self = cyclic;
    expect(formatSafeDetectionEvidenceValue(cyclic)).toBe("[unrenderable structured value]");

    const tooDeep = makeNestedDepthObject(MAX_DETECTION_JSON_DEPTH + 1);
    expect(formatSafeDetectionEvidenceValue(tooDeep)).toBe("[unrenderable structured value]");
  });

  it("projects validated feature snapshots across approved namespaces and ignores deferred/malformed inputs", () => {
    const valid = makeSampleFeatures();
    const withDeferred = {
      ...valid,
      behavioral: {
        host_alert_count_1h: 17,
      },
      temporal: {
        ...valid.temporal,
        time_since_last_event_from_host: 99,
      },
      categorical: {
        ...valid.categorical,
        api_key: "sk-leakedkeyvalue123",
      },
    };

    const groups = extractSafeFeatureSnapshotGroups(withDeferred);
    expect(groups.map((g) => g.namespace)).toEqual([
      "categorical",
      "network",
      "process",
      "file",
      "temporal",
    ]);

    const populatedDnsGroups = extractSafeFeatureSnapshotGroups({
      ...withDeferred,
      dns: {
        domain_length: 19,
        subdomain_count: 2,
        tld: "com",
        domain_entropy: 3.4,
      },
    });
    expect(populatedDnsGroups.map((g) => g.namespace)).toEqual([
      "categorical",
      "network",
      "process",
      "file",
      "dns",
      "temporal",
    ]);

    const temporalEntries = groups.find((g) => g.namespace === "temporal")?.entries ?? [];
    expect(temporalEntries.some((e) => e.key === "time_since_last_event_from_host")).toBe(false);
    expect(groups.flatMap((g) => g.entries).some((e) => e.key === "api_key")).toBe(false);

    // Partial snapshot without all namespaces works gracefully without failing UI rendering
    const partial = extractSafeFeatureSnapshotGroups({
      network: {
        dst_port_suspicious: true,
        geo_country_dst: "DE",
      },
    });
    expect(partial).toEqual([
      {
        namespace: "network",
        label: "Network",
        entries: [
          { key: "dst_port_suspicious", value: "true" },
          { key: "geo_country_dst", value: "DE" },
        ],
      },
    ]);

    // Deferred-only, null, cyclic, and >16-depth inputs produce clean empty fallback
    expect(extractSafeFeatureSnapshotGroups({ behavioral: { score: 0.9 } })).toEqual([]);
    expect(extractSafeFeatureSnapshotGroups(null)).toEqual([]);
    expect(extractSafeFeatureSnapshotGroups(undefined)).toEqual([]);

    const cyclicSnap: Record<string, unknown> = { categorical: valid.categorical };
    cyclicSnap.loop = cyclicSnap;
    expect(extractSafeFeatureSnapshotGroups(cyclicSnap)).toEqual([]);
    expect(
      extractSafeFeatureSnapshotGroups({
        categorical: makeNestedDepthObject(MAX_DETECTION_JSON_DEPTH),
      })
    ).toEqual([]);
  });

  it("normalizes Week 6 DetectionResult end-to-end with missing optional fields and Sigma metadata", () => {
    const rawResult = {
      detection_id: "33333333-3333-4333-8333-333333333333",
      created_at: "2026-12-05T10:20:00Z",
      source_event_id: "44444444-4444-4444-8444-444444444444",
      source_event_ref: {
        event_id: "44444444-4444-4444-8444-444444444444",
        timestamp: "2026-12-05T10:19:59Z",
        host: "wks-01",
        event_type: "process_creation",
        source: "sysmon",
      },
      detector_type: "rule_sigma",
      detector_id: `sigma_windows_${"x".repeat(80)}`,
      detector_version: "1.0.0",
      severity: 4,
      confidence: 0.85,
      matched_indicators: ["powershell.exe", "-EncodedCommand"],
      evidence: [
        {
          field: "process.command_line",
          value: { cmd: "powershell.exe Bearer secret123" },
          indicator: "-EncodedCommand",
        },
      ],
      mitre_tactics: ["execution"],
      mitre_techniques: ["T1059.001"],
      rule_metadata: {
        title: "Sigma Encoded PowerShell",
        rule_id: "sigma_ps_01",
        rule_version: "1.0.0",
        rule_hash: "sha256:1234",
        status: "stable",
        level: "high",
        logsource: { category: "process_creation", product: "windows" },
        source_path: "/internal/only.yml",
      },
      explanation_data: {
        rule_title: "Sigma Encoded PowerShell",
        matched_fields: ["process.command_line"],
        indicator_count: 1,
      },
      feature_snapshot: null,
    };

    const normalized: DetectionResult | null = normalizeDetectionResult(rawResult);
    expect(normalized).not.toBeNull();
    expect(normalized?.detector_id.length).toBeGreaterThan(64);
    expect(extractSafeRuleProvenance(normalized?.rule_metadata)?.rule_id).toBe("sigma_ps_01");
    expect(extractSafeExplanationSummary(normalized)?.indicator_count).toBe(1);
    expect(extractSafeFeatureSnapshotGroups(normalized?.feature_snapshot)).toEqual([]);
    expect(formatSafeDetectionEvidenceValue(normalized?.evidence[0]?.value)).toContain(
      "[REDACTED]"
    );
  });
});

describe("Day 39 Existing Detection UI Boundary & Dependency Regression", () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
    jest.restoreAllMocks();
  });

  it("renders DetectionRulesPanel loading, empty, and error states without speculative Sigma tabs", () => {
    const onToggle = jest.fn();
    const onRefresh = jest.fn();

    const { rerender } = render(
      React.createElement(DetectionRulesPanel, {
        rules: [],
        isLoading: true,
        error: null,
        enabledOnly: false,
        onToggleEnabledOnly: onToggle,
        onRefresh,
      })
    );
    expect(screen.getByText(/Deterministic Rule Registry/i)).toBeInTheDocument();

    rerender(
      React.createElement(DetectionRulesPanel, {
        rules: [],
        isLoading: false,
        error: "Backend rules endpoint temporarily unavailable",
        errorCorrelationId: "corr-day39-1",
        enabledOnly: false,
        onToggleEnabledOnly: onToggle,
        onRefresh,
      })
    );
    expect(
      screen.getByText(/Backend rules endpoint temporarily unavailable/i)
    ).toBeInTheDocument();

    rerender(
      React.createElement(DetectionRulesPanel, {
        rules: [],
        isLoading: false,
        error: null,
        enabledOnly: true,
        onToggleEnabledOnly: onToggle,
        onRefresh,
      })
    );
    expect(screen.getByText("No detection rules registered")).toBeInTheDocument();
  });

  it("renders DetectionList empty state cleanly against live Day 28 /api/v1/detections contract", async () => {
    global.fetch = jest.fn().mockResolvedValueOnce(
      mockFetchJsonResponse({
        items: [],
        count: 0,
        total: 0,
        limit: 20,
        offset: 0,
        has_more: false,
      })
    ) as unknown as typeof fetch;

    render(React.createElement(DetectionList, {}));

    await waitFor(() => {
      expect(screen.getByText(/No detections found/i)).toBeInTheDocument();
    });
  });
});
