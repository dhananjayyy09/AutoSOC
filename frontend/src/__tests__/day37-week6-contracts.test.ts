import {
  MAX_DETECTIONS_RULE_IDS,
  MAX_RULE_ID_LENGTH,
  RULE_ID_PATTERN,
  isValidRuleId,
  isValidUuidV4,
  mapNormalizedEventResponse,
} from "@/lib/api";
import type {
  DetectionEvidenceItem,
  DetectionEvidenceRef,
  DetectionResponse,
  DetectionResult,
  DetectionRuleSummary,
  DetectorType,
  EventFeatures,
  NormalizedEventResponse,
  NormalizedSecurityEvent,
} from "@/types";

// ---------------------------------------------------------------------------
// Day 37 Contract Alignment Tests
// Strictly validates confirmed Week 6 EventFeatures + DetectionResult shapes,
// nullability, rule_id validation, and backward compatibility with Week 5 DTOs.
// ---------------------------------------------------------------------------

function buildFullEventFeaturesFixture(): EventFeatures {
  return {
    categorical: {
      event_type: "process.create",
      event_category: "process",
      source: "sysmon",
      protocol: null,
      severity: 4,
      is_internal_src: true,
      is_internal_dst: false,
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
      command_line_length: 84,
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

describe("Day 37 Backend-Confirmed Week 6 Contracts", () => {
  it("models EventFeatures and nullable/optional fields matching backend schemas.EventFeatures", () => {
    const full = buildFullEventFeaturesFixture();
    expect(Object.keys(full).sort()).toEqual([
      "categorical",
      "dns",
      "file",
      "network",
      "process",
      "temporal",
    ]);
    expect(full.categorical.event_type).toBe("process.create");
    expect(full.process.has_encoded_command).toBe(true);
    expect(full.temporal.is_business_hours).toBe(true);
    expect("behavioral" in full).toBe(false);
    expect("time_since_last_event_from_host" in full.temporal).toBe(false);

    // Supports omitted optional sub-fields when backend serializes partial/omitted keys
    const minimal: EventFeatures = {
      categorical: {
        event_type: "network.dns",
        event_category: "network",
        source: "zeek",
        severity: 3,
      },
      network: {},
      process: {},
      file: {},
      dns: {
        domain_length: 58,
        subdomain_count: 3,
        tld: "invalid",
        domain_entropy: 4.12,
      },
      temporal: {},
    };
    expect(minimal.dns.domain_entropy).toBeCloseTo(4.12);
    expect(minimal.categorical.protocol).toBeUndefined();

    // Compile-time checks ensuring deferred Week 7+/ML namespaces remain excluded
    // @ts-expect-error behavioral namespace is explicitly deferred from Week 6 EventFeatures
    const _invalidBehavioral: EventFeatures = { ...full, behavioral: {} };
    // @ts-expect-error time_since_last_event_from_host is excluded from Week 6 TemporalFeatures
    const _invalidInterval: EventFeatures["temporal"] = { time_since_last_event_from_host: 12 };
    expect(_invalidBehavioral).toBeDefined();
    expect(_invalidInterval).toBeDefined();
  });

  it("models DetectionResult, rule_sigma, MITRE arrays, evidence, and nullable fields", () => {
    const features = buildFullEventFeaturesFixture();
    const evidenceRef: DetectionEvidenceRef = {
      event_id: "11111111-1111-4111-8111-111111111111",
      timestamp: "2026-12-04T14:30:00.125Z",
      host: "wkst-01.corp.local",
      event_type: "process.create",
    };
    const evidenceItems: DetectionEvidenceItem[] = [
      {
        field: "command_line",
        value: "powershell.exe -EncodedCommand SQBFAFgA",
        indicator: "frombase64string",
      },
      {
        field: "destination_port",
        value: 4444,
        indicator: null,
      },
    ];

    const sigmaResult: DetectionResult = {
      detection_id: "22222222-2222-4222-8222-222222222222",
      created_at: "2026-12-04T14:30:01.000Z",
      source_event_id: evidenceRef.event_id,
      source_event_ref: evidenceRef,
      detector_type: "rule_sigma",
      detector_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
      detector_version: "2026-12-04",
      severity: 4,
      confidence: 1.0,
      matched_indicators: ["command_line=re:frombase64string"],
      evidence: evidenceItems,
      mitre_tactics: ["TA0002"],
      mitre_techniques: ["T1059.001"],
      explanation: "Sigma rule 'Encoded PowerShell Command Execution' matched process.create",
      explanation_data: {
        rule_title: "Encoded PowerShell Command Execution",
        matched_fields: ["command_line"],
        indicator_count: 1,
      },
      rule_metadata: {
        rule_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        title: "Encoded PowerShell Command Execution",
        rule_version: "1.0.0",
        rule_hash: "sha256:0123456789abcdef",
        status: "experimental",
        level: "high",
        logsource: { product: "windows", category: "process_creation" },
      },
      raw_score: null,
      feature_snapshot: features,
    };

    expect(sigmaResult.detector_type).toBe("rule_sigma");
    expect(sigmaResult.confidence).toBe(1.0);
    expect(sigmaResult.mitre_tactics).toEqual(["TA0002"]);
    expect(sigmaResult.mitre_techniques).toEqual(["T1059.001"]);
    expect(sigmaResult.rule_metadata?.status).toBe("experimental");
    expect(isValidUuidV4(sigmaResult.detection_id)).toBe(true);
    expect(isValidRuleId(sigmaResult.detector_id)).toBe(true);

    // Optional/nullable fields may be omitted or explicitly null
    const minimalResult: DetectionResult = {
      detection_id: "33333333-3333-4333-8333-333333333333",
      created_at: "2026-12-04T14:35:00.000Z",
      source_event_id: evidenceRef.event_id,
      source_event_ref: evidenceRef,
      detector_type: "correlation",
      detector_id: "corr-day37-probe",
      detector_version: "1.0.0",
      severity: 3,
      confidence: 0.75,
      matched_indicators: [],
      evidence: [{ field: "host", value: "wkst-01.corp.local" }],
      mitre_tactics: [],
      mitre_techniques: [],
      explanation: null,
      explanation_data: null,
      rule_metadata: null,
      raw_score: 0.75,
      feature_snapshot: null,
    };
    expect(minimalResult.explanation).toBeNull();
    expect(minimalResult.rule_metadata).toBeNull();
    expect(minimalResult.feature_snapshot).toBeNull();

    const supportedTypes: DetectorType[] = [
      "rule_sigma",
      "ml_classification",
      "ml_anomaly",
      "correlation",
      "threat_intel",
    ];
    expect(supportedTypes).toHaveLength(5);

    // @ts-expect-error unsupported detector_type literals must fail type checking
    const _invalidDetectorType: DetectorType = "llm_agent";
    expect(_invalidDetectorType).toBeDefined();
  });

  it("enforces backend rule_id pattern and length constraints", () => {
    expect(MAX_RULE_ID_LENGTH).toBe(64);
    expect(MAX_DETECTIONS_RULE_IDS).toBe(32);
    expect(RULE_ID_PATTERN.source).toBe("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$");

    // Curated Sigma UUIDs, generated Sigma slug fallback (<= 63 chars), and Day 28 rule IDs pass
    expect(isValidRuleId("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001")).toBe(true);
    expect(isValidRuleId("DET-AUTH-001")).toBe(true);
    expect(isValidRuleId("sigma-encoded-powershell-command-0123abcd")).toBe(true);
    expect(isValidRuleId("R" + "a".repeat(63))).toBe(true);

    // Invalid rule IDs matching backend _RULE_ID_PATTERN rejection rules fail
    expect(isValidRuleId("")).toBe(false);
    expect(isValidRuleId("   ")).toBe(false);
    expect(isValidRuleId(null)).toBe(false);
    expect(isValidRuleId("-starts-with-hyphen")).toBe(false);
    expect(isValidRuleId(".starts-with-dot")).toBe(false);
    expect(isValidRuleId("has whitespace")).toBe(false);
    expect(isValidRuleId("bad!char")).toBe(false);
    expect(isValidRuleId("bad\nnewline")).toBe(false);
    expect(isValidRuleId("R" + "a".repeat(64))).toBe(false);
  });

  it("preserves backward compatibility with NormalizedEventResponse and Day 28 detection contracts", () => {
    const wireNorm: NormalizedEventResponse = {
      event_id: "44444444-4444-4444-8444-444444444444",
      ingestion_id: "55555555-5555-4555-8555-555555555555",
      raw_envelope_id: 12,
      timestamp: "2026-12-04T15:00:00.000Z",
      source_type: "sysmon",
      sensor_id: "sensor-01",
      event_category: "process",
      event_type: "process.create",
      host: "wkst-01.corp.local",
      user: "alice",
      source_ip: null,
      destination_ip: null,
      source_port: null,
      destination_port: null,
      protocol: null,
      process: "powershell.exe",
      file_hash: "sha256:" + "a".repeat(64),
      domain: null,
      command_line: "powershell.exe -NoProfile",
      severity: 2,
      metadata: {
        ingest_time: "2026-12-04T15:00:01.000Z",
        pipeline_version: "0.2.1",
        raw_hash: "sha256:" + "b".repeat(64),
        parent_process: "explorer.exe",
        mitre_techniques: ["T1059.001"],
      },
      normalization_status: "normalized",
      normalization_errors: [],
      normalization_warnings: [],
      enrichment_status: null,
      enrichment: null,
      created_at: "2026-12-04T15:00:01.000Z",
    };

    const mapped: NormalizedSecurityEvent = mapNormalizedEventResponse(wireNorm);
    expect(mapped.event_id).toBe(wireNorm.event_id);
    expect(mapped.metadata.parent_process).toBe("explorer.exe");
    expect(mapped.metadata.mitre_techniques).toEqual(["T1059.001"]);

    const legacyRule: DetectionRuleSummary = {
      rule_id: "DET-AUTH-001",
      rule_name: "Repeated Auth Failures",
      description: "Threshold rule",
      severity: 4,
      enabled: true,
      rule_type: "time_window",
      target_event_types: ["auth.failure"],
      required_fields: ["source_ip"],
      matching_conditions: "count >= 5 in 300s",
      window_seconds: 300,
      threshold: 5,
    };
    const legacyDetection: DetectionResponse = {
      detection_id: "66666666-6666-4666-8666-666666666666",
      rule_id: legacyRule.rule_id,
      rule_name: legacyRule.rule_name,
      severity: legacyRule.severity,
      detection_timestamp: "2026-12-04T15:05:00.000Z",
      first_observed_timestamp: "2026-12-04T15:00:00.000Z",
      last_observed_timestamp: "2026-12-04T15:05:00.000Z",
      matched_event_count: 5,
      source_ip: "203.0.113.10",
      destination_ip: null,
      destination_port: null,
      host: "auth-01",
      user: "alice",
      domain: null,
      matched_condition_summary: "5 failures",
      evidence_event_ids: [wireNorm.event_id!],
      evidence_refs: [
        {
          event_id: wireNorm.event_id!,
          timestamp: "2026-12-04T15:00:00.000Z",
          host: "auth-01",
          event_type: "auth.failure",
        },
      ],
      status: "open",
      status_updated_at: null,
      status_updated_by: null,
      created_at: "2026-12-04T15:05:01.000Z",
      updated_at: "2026-12-04T15:05:01.000Z",
    };
    expect(legacyDetection.status).toBe("open");
  });
});
