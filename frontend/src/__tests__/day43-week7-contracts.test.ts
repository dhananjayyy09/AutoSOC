import { act, renderHook } from "@testing-library/react";
import {
  ALERTS_ENDPOINT,
  ALLOWED_ALERT_TRANSITIONS,
  ALLOWED_INCIDENT_TRANSITIONS,
  ApiClient,
  ApiError,
  DETECTIONS_ENDPOINT,
  EVENTS_NORMALIZED_ENDPOINT,
  INCIDENTS_ENDPOINT,
  MAX_ALERT_STATUS_REASON_LENGTH,
  MAX_ASSIGNEE_LENGTH,
  MAX_NOTES_LENGTH,
  MAX_QUERY_LIMIT,
  MAX_QUERY_OFFSET,
  MAX_SEARCH_LENGTH,
  PIPELINE_STATS_ENDPOINT,
  WEEK7_EVENTS_ENDPOINT,
  buildAlertDetailEndpoint,
  buildAlertStatusEndpoint,
  buildAlertsQueryString,
  buildIncidentDetailEndpoint,
  buildIncidentStatusEndpoint,
  buildIncidentsQueryString,
  buildWeek7EventDetailEndpoint,
  buildWeek7EventsQueryString,
  classifyApiFailure,
  classifyContextualApiFailure,
  fetchAlertByIdProvisional,
  fetchEventByIdV2Provisional,
  fetchIncidentByIdProvisional,
  fetchPipelineStatsProvisional,
  getAllowedAlertTransitions,
  getAllowedIncidentTransitions,
  isValidAlertTransition,
  isValidIncidentTransition,
  VALID_ALERT_SORT_FIELDS,
  VALID_INCIDENT_SORT_FIELDS,
  normalizePipelineStatsResponse,
  normalizeProvisionalAlert,
  normalizeProvisionalAuthUser,
  normalizeProvisionalIncident,
  queryAlertsProvisional,
  queryEventsV2Provisional,
  queryIncidentsProvisional,
  resolveAsyncUiViewState,
  resolveHttpConflictMessage,
  updateAlertStatusProvisional,
} from "@/lib/api";
import { useApiRequest } from "@/hooks/use-api-request";
import type {
  Alert,
  AlertResponse,
  AlertStatus,
  AuthUser,
  Incident,
  IncidentResponse,
  IncidentStatus,
  IncidentStatusUpdateRequest,
  PipelineStatsResponse,
  Week7EventQueryParams,
} from "@/types";

// ---------------------------------------------------------------------------
// Day 43 Frontend Contracts, Query Builders, Error Context & API Foundation Tests
// Verifies strict alignment with agreed/documented snake_case contracts,
// isolated provisional helpers, bounded query/pagination validation, contextual
// HTTP 409/429 handling, and zero fabricated mock API fallbacks.
// ---------------------------------------------------------------------------

function makeSampleAlert(overrides: Partial<Alert> = {}): Alert {
  return {
    alert_id: "11111111-1111-4111-8111-111111111111",
    detector_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
    detector_type: "rule_sigma",
    detector_version: "1.0.0",
    rule_name: "Suspicious Encoded PowerShell Execution",
    rule_family: "sigma:windows.process_creation",
    rule_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
    model_id: null,
    title: "Suspicious Encoded PowerShell Execution",
    description: "Sigma rule matched encoded command execution on wkst-01.",
    severity: 4,
    confidence: 1.0,
    mitre_tactics: ["TA0002"],
    mitre_techniques: ["T1059.001"],
    event_ids: ["22222222-2222-4222-8222-222222222222"],
    detection_result_ids: ["55555555-5555-4555-8555-555555555555"],
    evidence: [
      {
        field: "process.command_line",
        value: "powershell.exe -EncodedCommand ZQBjAGgAbwA=",
        indicator: "EncodedCommand",
      },
    ],
    matched_indicators: ["EncodedCommand"],
    host: "wkst-01.corp.local",
    user: "alice",
    source_ip: "10.0.1.15",
    destination_ip: "198.51.100.42",
    status: "open",
    dedup_hash: "a".repeat(64),
    dedup_window_seconds: 300,
    detection_count: 1,
    first_seen: "2026-12-05T14:00:00.000Z",
    last_seen: "2026-12-05T14:00:00.000Z",
    incident_id: null,
    assigned_to: null,
    notes: null,
    latest_detection_result_id: "55555555-5555-4555-8555-555555555555",
    explanation: "Matched process.command_line encoded flag",
    metadata: { dedup_count: 1 },
    created_at: "2026-12-05T14:00:00.000Z",
    updated_at: "2026-12-05T14:00:00.000Z",
    ...overrides,
  };
}

function makeSampleIncident(overrides: Partial<Incident> = {}): Incident {
  return {
    incident_id: "33333333-3333-4333-8333-333333333333",
    title: "Execution Activity on wkst-01.corp.local",
    description: "Grouped Sigma execution alerts on workstation wkst-01.",
    summary: "Grouped Sigma execution alerts on workstation wkst-01.",
    rule_family: "sigma:windows.process_creation",
    primary_host: "wkst-01.corp.local",
    affected_hosts: ["wkst-01.corp.local"],
    affected_users: ["alice"],
    severity: 4,
    status: "new",
    alert_count: 1,
    alert_ids: ["11111111-1111-4111-8111-111111111111"],
    event_ids: ["22222222-2222-4222-8222-222222222222"],
    mitre_tactics: ["TA0002"],
    mitre_techniques: ["T1059.001"],
    first_seen: "2026-12-05T14:00:00.000Z",
    last_seen: "2026-12-05T14:05:00.000Z",
    grouping_window_seconds: 900,
    assigned_to: null,
    notes: null,
    llm_triage_summary: null,
    llm_recommended_actions: [],
    timeline: [{ timestamp: "2026-12-05T14:05:00.000Z", event: "incident_created" }],
    closed_at: null,
    created_at: "2026-12-05T14:05:00.000Z",
    updated_at: "2026-12-05T14:05:00.000Z",
    ...overrides,
  };
}

function createJsonResponse(
  body: unknown,
  init: { status?: number; statusText?: string; headers?: Record<string, string> } = {}
): Response {
  const status = init.status ?? 200;
  const serialized = JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: init.statusText ?? (status >= 200 && status < 300 ? "OK" : "Error"),
    headers: new Headers({
      "content-type": "application/json",
      ...(init.headers ?? {}),
    }),
    text: async () => serialized,
    json: async () => body,
  } as unknown as Response;
}

describe("Day 43 Canonical & Provisional TypeScript Contracts", () => {
  it("enforces aligned snake_case Alert, Incident, AuthUser, and PipelineStatsResponse types", () => {
    const validAlertStatus: AlertStatus = "acknowledged";
    const alert = makeSampleAlert({ status: validAlertStatus });
    const incidentStatus: IncidentStatus = "investigating";
    const incident = makeSampleIncident({ status: incidentStatus });
    const authUser: AuthUser = {
      user_id: "44444444-4444-4444-8444-444444444444",
      username: "analyst1",
      email: "analyst1@autosoc.local",
      role: "analyst",
      is_active: true,
    };
    const stats: PipelineStatsResponse = {
      raw_events_total: 100,
      normalized_events_total: 98,
      detection_results_total: 12,
      alerts_total: 4,
      open_alerts_total: 3,
      incidents_total: 1,
      open_incidents_total: 1,
      sigma_enabled: false,
      generated_at: "2026-12-05T14:10:00Z",
    };
    const djAlert: AlertResponse = {
      alert_id: "11111111-1111-4111-8111-111111111111",
      detector_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
      detector_type: "rule_sigma",
      rule_name: "Encoded PowerShell Execution",
      rule_family: "powershell_execution",
      severity: 4,
      status: "open",
      host: "wkst-01.corp.local",
      source_ip: "10.0.1.15",
      destination_ip: null,
      user: "alice",
      dedup_hash: "a".repeat(64),
      dedup_window_seconds: 300,
      detection_count: 2,
      first_seen: "2026-12-05T14:00:00Z",
      last_seen: "2026-12-05T14:01:00Z",
      incident_id: "33333333-3333-4333-8333-333333333333",
      assigned_to: null,
      notes: null,
      latest_detection_result_id: "55555555-5555-4555-8555-555555555555",
      created_at: "2026-12-05T14:00:00Z",
      updated_at: "2026-12-05T14:01:00Z",
    };
    const djIncident: IncidentResponse = {
      incident_id: "33333333-3333-4333-8333-333333333333",
      title: "Execution Activity on wkst-01.corp.local",
      description: null,
      rule_family: "powershell_execution",
      primary_host: "wkst-01.corp.local",
      affected_hosts: ["wkst-01.corp.local"],
      severity: 4,
      status: "new",
      alert_count: 2,
      first_seen: "2026-12-05T14:00:00Z",
      last_seen: "2026-12-05T14:01:00Z",
      grouping_window_seconds: 900,
      assigned_to: "analyst1",
      notes: null,
      created_at: "2026-12-05T14:05:00Z",
      updated_at: "2026-12-05T14:05:00Z",
    };
    const incPatch: IncidentStatusUpdateRequest = {
      status: "investigating",
      expected_previous_status: "new",
      reason: "Triaging",
      assigned_to: "analyst1",
    };

    // @ts-expect-error Retired Phase 1 draft AlertStatus "investigating" must not be accepted
    const invalidAlertStatus: AlertStatus = "investigating";
    // @ts-expect-error Retired Phase 1 draft IncidentStatus "triaged" must not be accepted
    const invalidIncidentStatus: IncidentStatus = "triaged";
    // @ts-expect-error Severity must be numeric (not SeverityLevel string)
    const invalidSeverityAlert: Alert = makeSampleAlert({ severity: "HIGH" });

    expect(alert.alert_id).toBeTruthy();
    expect(djAlert.dedup_window_seconds).toBe(300);
    expect(djIncident.grouping_window_seconds).toBe(900);
    expect(incPatch.status).toBe("investigating");
    expect(incident.llm_triage_summary).toBeNull();
    expect(authUser.role).toBe("analyst");
    expect(stats.sigma_enabled).toBe(false);
    expect(stats.alerts_total).toBe(4);
    expect([invalidAlertStatus, invalidIncidentStatus, invalidSeverityAlert]).toHaveLength(3);
  });

  it("validates Alert and Incident FSM transitions strictly in alignment with backend schemas", () => {
    expect(ALLOWED_ALERT_TRANSITIONS.open).toEqual(["acknowledged", "closed", "false_positive"]);
    expect(ALLOWED_ALERT_TRANSITIONS.closed).toEqual([]);
    expect(getAllowedAlertTransitions("OPEN")).toEqual([
      "acknowledged",
      "closed",
      "false_positive",
    ]);
    expect(getAllowedAlertTransitions("false_positive")).toEqual([]);
    expect(isValidAlertTransition("open", "acknowledged")).toBe(true);
    expect(isValidAlertTransition("closed", "open")).toBe(false);

    expect(ALLOWED_INCIDENT_TRANSITIONS.new).toEqual(["investigating"]);
    expect(ALLOWED_INCIDENT_TRANSITIONS.investigating).toEqual([
      "contained",
      "false_positive",
    ]);
    expect(getAllowedIncidentTransitions("investigating")).toEqual([
      "contained",
      "false_positive",
    ]);
    expect(isValidIncidentTransition("new", "closed")).toBe(false);
    expect(isValidIncidentTransition("investigating", "closed")).toBe(false);
    expect(isValidIncidentTransition("investigating", "contained")).toBe(true);
    expect(isValidIncidentTransition("contained", "closed")).toBe(true);
    expect(VALID_ALERT_SORT_FIELDS.has("detection_count")).toBe(true);
    expect(VALID_INCIDENT_SORT_FIELDS.has("alert_count")).toBe(true);
  });
});

describe("Day 43 Bounded Query String & Endpoint Path Builders", () => {
  it("builds bounded Week 7 event search query parameters safely", () => {
    const params: Week7EventQueryParams = {
      limit: 500,
      offset: 25_000,
      host: "  WKST-01.corp.local  ",
      source: "Sysmon",
      event_type: "Process.Create",
      severity: 4,
      domain: "Evil.Example.COM.",
      command_line: "  powershell.exe -EncodedCommand ZQBjAGgAbwA=  ",
      search: "certutil\x00evil",
      start_time: "2026-12-05T00:00:00Z",
      end_time: "2026-12-05T23:59:59Z",
      sort_order: "desc",
    };

    const qs = buildWeek7EventsQueryString(params);
    const parsed = new URLSearchParams(qs);

    expect(parsed.get("limit")).toBe(String(MAX_QUERY_LIMIT));
    expect(parsed.get("offset")).toBe(String(MAX_QUERY_OFFSET));
    expect(parsed.get("host")).toBe("WKST-01.corp.local");
    expect(parsed.get("source")).toBe("sysmon");
    expect(parsed.get("event_type")).toBe("process.create");
    expect(parsed.get("severity")).toBe("4");
    expect(parsed.get("domain")).toBe("evil.example.com");
    expect(parsed.get("command_line")).toBe("powershell.exe -EncodedCommand ZQBjAGgAbwA=");
    // Control chars rejected, never forwarded
    expect(parsed.get("search")).toBeNull();

    // Limit floor bound & command_line max truncation
    const longCmd = "a".repeat(MAX_SEARCH_LENGTH + 40);
    const bounded = new URLSearchParams(
      buildWeek7EventsQueryString({
        limit: 0,
        offset: -5,
        severity: 99,
        command_line: longCmd,
      })
    );
    expect(bounded.get("limit")).toBe("1");
    expect(bounded.get("offset")).toBeNull();
    expect(bounded.get("severity")).toBeNull();
    expect(bounded.get("command_line")).toHaveLength(MAX_SEARCH_LENGTH);
  });

  it("builds safe Alert & Incident query strings and rejects invalid filter values", () => {
    const alertQs = new URLSearchParams(
      buildAlertsQueryString({
        status: "acknowledged",
        severity: 5,
        min_severity: 3,
        host: "dc01.corp.local",
        since: "2026-12-05T14:00:00Z",
        rule_id: "DET-AUTH-001",
        detector_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
        rule_family: "sigma:windows.process_creation",
        incident_id: "33333333-3333-4333-8333-333333333333",
        search: "lsass",
        sort_by: "detection_count",
        limit: 25,
        offset: 20,
        sort_order: "asc",
      })
    );

    expect(alertQs.get("status")).toBe("acknowledged");
    expect(alertQs.get("severity")).toBe("5");
    expect(alertQs.get("min_severity")).toBe("3");
    expect(alertQs.get("host")).toBe("dc01.corp.local");
    expect(alertQs.get("since")).toBe("2026-12-05T14:00:00Z");
    expect(alertQs.get("rule_id")).toBe("DET-AUTH-001");
    expect(alertQs.get("detector_id")).toBe("6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001");
    expect(alertQs.get("rule_family")).toBe("sigma:windows.process_creation");
    expect(alertQs.get("incident_id")).toBe("33333333-3333-4333-8333-333333333333");
    expect(alertQs.get("sort_by")).toBe("detection_count");
    expect(alertQs.get("limit")).toBe("25");
    expect(alertQs.get("offset")).toBe("20");

    const invalidAlertQs = new URLSearchParams(
      buildAlertsQueryString({
        status: "investigating" as AlertStatus,
        rule_id: "../etc/passwd",
        detector_id: "bad\nid",
        rule_family: "bad\nfamily",
        min_severity: 0,
      })
    );
    expect(invalidAlertQs.get("status")).toBeNull();
    expect(invalidAlertQs.get("rule_id")).toBeNull();
    expect(invalidAlertQs.get("detector_id")).toBeNull();
    expect(invalidAlertQs.get("rule_family")).toBeNull();
    expect(invalidAlertQs.get("min_severity")).toBeNull();

    const incidentQs = new URLSearchParams(
      buildIncidentsQueryString({
        status: "contained",
        rule_family: "powershell_execution",
        host: "web-01",
        assigned_to: "alice",
        assigned_analyst: "alice",
        sort_by: "alert_count",
        severity: 4,
      })
    );
    expect(incidentQs.get("status")).toBe("contained");
    expect(incidentQs.get("rule_family")).toBe("powershell_execution");
    expect(incidentQs.get("assigned_to")).toBe("alice");
    expect(incidentQs.get("assigned_analyst")).toBe("alice");
    expect(incidentQs.get("sort_by")).toBe("alert_count");
  });

  it("constructs encoded resource endpoints and rejects unsafe identifiers", () => {
    expect(buildWeek7EventDetailEndpoint("evt-123")).toBe(`${WEEK7_EVENTS_ENDPOINT}/evt-123`);
    expect(buildAlertDetailEndpoint("alt-123")).toBe(`${ALERTS_ENDPOINT}/alt-123`);
    expect(buildAlertStatusEndpoint("alt-123")).toBe(`${ALERTS_ENDPOINT}/alt-123/status`);
    expect(buildIncidentDetailEndpoint("inc-123")).toBe(`${INCIDENTS_ENDPOINT}/inc-123`);
    expect(buildIncidentStatusEndpoint("inc-123")).toBe(`${INCIDENTS_ENDPOINT}/inc-123/status`);

    expect(() => buildAlertDetailEndpoint("")).toThrow(/required/i);
    expect(() => buildAlertDetailEndpoint("bad id")).toThrow(/invalid alert id/i);
    expect(() => buildIncidentDetailEndpoint("inc\x001")).toThrow(/invalid incident id/i);
  });
});

describe("Day 43 Domain Normalizers, Sanitization & Secret Redaction", () => {
  it("normalizes Alerts cleanly, handles nullable fields, redacts secrets, and rejects malformed inputs", () => {
    const normalized = normalizeProvisionalAlert(
      makeSampleAlert({
        title: "Detected Bearer super-secret-jwt-token in cmd",
        explanation: "Found --password MySecretPass! on postgresql://svc:DbPass@db.internal/prod",
        rule_id: null,
        user: null,
        confidence: 0.92,
        evidence: [
          {
            field: "process.command_line",
            value: "curl -H 'Authorization: Bearer top-secret-token'",
            indicator: "Bearer top-secret-token",
          },
        ],
        metadata: {
          dedup_count: 3,
          safe_note: "ok",
        },
      })
    );

    expect(normalized).not.toBeNull();
    expect(normalized?.title).toContain("Bearer [REDACTED]");
    expect(normalized?.title).not.toContain("super-secret-jwt-token");
    expect(normalized?.explanation).toContain("--password [REDACTED]");
    expect(normalized?.explanation).toContain("postgresql://[REDACTED]@");
    expect(normalized?.explanation).not.toContain("DbPass");
    expect(normalized?.evidence?.[0]?.value).not.toContain("top-secret-token");
    expect(normalized?.confidence).toBe(0.92);
    expect(normalized?.rule_family).toBe("sigma:windows.process_creation");
    expect(normalized?.rule_id).toBeNull();
    expect(normalized?.user).toBeNull();

    // Missing required canonical fields, non-finite confidence, invalid hashes, or out-of-range severities reject cleanly
    expect(normalizeProvisionalAlert(null)).toBeNull();
    expect(normalizeProvisionalAlert(makeSampleAlert({ severity: 9 }))).toBeNull();
    expect(normalizeProvisionalAlert(makeSampleAlert({ confidence: Number.NaN }))).toBeNull();
    expect(normalizeProvisionalAlert(makeSampleAlert({ confidence: 1.5 }))).toBeNull();
    expect(normalizeProvisionalAlert(makeSampleAlert({ dedup_hash: "short" }))).toBeNull();
    expect(
      normalizeProvisionalAlert(
        makeSampleAlert({ status: "resolved" as unknown as AlertStatus })
      )
    ).toBeNull();
    expect(normalizeProvisionalAlert({ ...makeSampleAlert(), host: "" })).toBeNull();
  });

  it("normalizes Incidents safely with null llm_triage_summary and rejects prototype keys or Phase 3 leaks", () => {
    const incident = normalizeProvisionalIncident(
      makeSampleIncident({
        summary: "User executed command with api_key=sk-proj-1234567890",
        llm_triage_summary: null,
        llm_recommended_actions: [],
        timeline: [
          { timestamp: "2026-12-05T14:05:00Z", event: "alert_linked", step: 1 },
        ],
      })
    );

    expect(incident).not.toBeNull();
    expect(incident?.summary).toContain("[REDACTED]");
    expect(incident?.summary).not.toContain("sk-proj-1234567890");
    expect(incident?.llm_triage_summary).toBeNull();
    expect(incident?.llm_recommended_actions).toEqual([]);
    expect(incident?.timeline).toHaveLength(1);

    // Enforce inert Phase 2 boundaries strictly
    expect(
      normalizeProvisionalIncident(
        makeSampleIncident({ llm_triage_summary: "AI triage should not exist in Phase 2" })
      )
    ).toBeNull();
    expect(
      normalizeProvisionalIncident(
        makeSampleIncident({ llm_recommended_actions: ["isolate host"] })
      )
    ).toBeNull();

    // Rejects prototype-polluting JSON keys strictly rather than mutating/persisting unsafe objects
    expect(
      normalizeProvisionalIncident(
        makeSampleIncident({
          timeline: [
            JSON.parse('{"event":"alert_linked","__proto__":{"polluted":true}}'),
          ],
        })
      )
    ).toBeNull();

    expect(
      normalizeProvisionalIncident(
        makeSampleIncident({ status: "triaged" as unknown as IncidentStatus })
      )
    ).toBeNull();
  });

  it("normalizes PipelineStatsResponse (both DJ canonical and generic metrics) and AuthUser", () => {
    const canonicalStats = normalizePipelineStatsResponse({
      raw_events_total: 100,
      normalized_events_total: 98,
      detection_results_total: 12,
      alerts_total: 4,
      open_alerts_total: 2,
      incidents_total: 1,
      open_incidents_total: 1,
      sigma_enabled: false,
      generated_at: "2026-12-05T14:20:00Z",
    });
    expect(canonicalStats).toEqual({
      raw_events_total: 100,
      normalized_events_total: 98,
      detection_results_total: 12,
      alerts_total: 4,
      open_alerts_total: 2,
      incidents_total: 1,
      open_incidents_total: 1,
      sigma_enabled: false,
      generated_at: "2026-12-05T14:20:00Z",
      metrics: {
        raw_events_total: 100,
        normalized_events_total: 98,
        detection_results_total: 12,
        alerts_total: 4,
        open_alerts_total: 2,
        incidents_total: 1,
        open_incidents_total: 1,
      },
    });
    expect(
      normalizePipelineStatsResponse({ raw_events_total: true, sigma_enabled: false })
    ).toBeNull();
    expect(normalizePipelineStatsResponse({ sigma_enabled: "no" })).toBeNull();

    const stats = normalizePipelineStatsResponse({
      status: "ok",
      generated_at: "2026-12-05T14:20:00Z",
      metrics: { raw_events: 10, open_alerts: 2, invalid_str: "nope", negative: -1 },
    });
    expect(stats).toEqual({
      status: "ok",
      generated_at: "2026-12-05T14:20:00Z",
      metrics: { raw_events: 10, open_alerts: 2 },
    });
    expect(normalizePipelineStatsResponse({ generated_at: "invalid\x00ts" })).toBeNull();

    const user = normalizeProvisionalAuthUser({
      user_id: "usr-1",
      username: "ops\x07admin",
      email: "ops@autosoc.local",
      role: "Senior_Analyst",
      is_active: true,
    });
    expect(user).toEqual({
      user_id: "usr-1",
      username: "ops admin",
      email: "ops@autosoc.local",
      role: "senior_analyst",
      is_active: true,
    });
    expect(normalizeProvisionalAuthUser({ user_id: "u1", role: "superuser" })).toBeNull();
  });
});

describe("Day 43 Contextual HTTP 409/429 Error Handling & useApiRequest Lifecycle", () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
    jest.restoreAllMocks();
  });

  it("produces domain-accurate HTTP 409 messages across Alert, Incident, Detection, and Ingestion", async () => {
    expect(resolveHttpConflictMessage("ingestion")).toMatch(/duplicate ingestion id/i);
    expect(resolveHttpConflictMessage("alert_lifecycle")).toMatch(/alert status update conflict/i);
    expect(resolveHttpConflictMessage("incident_lifecycle")).toMatch(
      /incident status update conflict/i
    );
    expect(resolveHttpConflictMessage("detection_lifecycle")).toMatch(
      /detection status update conflict/i
    );
    expect(resolveHttpConflictMessage("resource")).toMatch(/resource conflict/i);

    const mockFetch = jest.fn().mockResolvedValue(
      createJsonResponse(
        { message: "Cannot transition from closed to open" },
        { status: 409, statusText: "Conflict", headers: { "x-request-id": "cid-alert-409" } }
      )
    );
    global.fetch = mockFetch;

    await expect(
      updateAlertStatusProvisional("alt-111", { status: "open" })
    ).rejects.toMatchObject({
      name: "ApiError",
      status: 409,
      context: "alert_lifecycle",
      correlationId: "cid-alert-409",
      userMessage: expect.stringMatching(/alert status update conflict/i),
    });

    // Also infers alert_lifecycle and incident_lifecycle for direct PATCH /{id} contracts
    await expect(ApiClient.patch(`${ALERTS_ENDPOINT}/alt-111`, { status: "open" })).rejects.toMatchObject({
      status: 409,
      context: "alert_lifecycle",
    });
    await expect(ApiClient.patch(`${INCIDENTS_ENDPOINT}/inc-111`, { status: "closed" })).rejects.toMatchObject({
      status: 409,
      context: "incident_lifecycle",
    });

    // Legacy classification signature remains compatible while contextual helper preserves context
    const bare409 = new ApiError(409, "Conflict");
    expect(classifyApiFailure(bare409)).toMatchObject({
      category: "http",
      label: "HTTP 409",
      isConflict: true,
    });
    expect(classifyContextualApiFailure(bare409, "incident_lifecycle").userMessage).toMatch(
      /incident status update conflict/i
    );
  });

  it("parses HTTP 429 Retry-After headers and surfaces retryAfterSeconds safely", async () => {
    const mockFetch = jest.fn().mockResolvedValue(
      createJsonResponse(
        { message: "Rate limit exceeded" },
        {
          status: 429,
          statusText: "Too Many Requests",
          headers: { "Retry-After": "45", "x-request-id": "cid-429" },
        }
      )
    );
    global.fetch = mockFetch;

    let caught: unknown;
    try {
      await ApiClient.get(ALERTS_ENDPOINT);
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(ApiError);
    expect(classifyApiFailure(caught)).toMatchObject({
      category: "http",
      label: "Rate Limit Exceeded",
      retryAfterSeconds: 45,
      correlationId: "cid-429",
      userMessage: expect.stringMatching(/45s/i),
    });
  });

  it("cancels superseded/unmounted requests via AbortController and derives loading/empty/ready/error states", async () => {
    const signals: AbortSignal[] = [];
    const deferred: Array<(v: Alert[]) => void> = [];

    const { result, unmount } = renderHook(() =>
      useApiRequest(
        (signal) => {
          if (signal) signals.push(signal);
          return new Promise<Alert[]>((resolve) => {
            deferred.push(resolve);
          });
        },
        { errorContext: "alert_lifecycle" }
      )
    );

    expect(resolveAsyncUiViewState(result.current, (items) => items.length > 0)).toBe("idle");

    act(() => {
      void result.current.execute();
    });
    expect(resolveAsyncUiViewState(result.current, (items) => items.length > 0)).toBe("loading");

    // Second call aborts first in-flight request
    act(() => {
      void result.current.execute();
    });
    expect(signals[0]?.aborted).toBe(true);
    expect(signals[1]?.aborted).toBe(false);

    await act(async () => {
      deferred[1]?.([]);
    });
    expect(resolveAsyncUiViewState(result.current, (items) => items.length > 0)).toBe("empty");

    act(() => {
      void result.current.execute();
    });
    unmount();
    expect(signals[2]?.aborted).toBe(true);
  });
});

describe("Day 43 Isolated Provisional Client Wrappers (No Fake Success Fallback)", () => {
  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
    jest.restoreAllMocks();
  });

  it("sends bounded requests and propagates 404/validation failures cleanly without mock fallbacks", async () => {
    const mockFetch = jest
      .fn()
      .mockResolvedValueOnce(
        createJsonResponse(
          { message: "Not found" },
          { status: 404, statusText: "Not Found" }
        )
      )
      .mockResolvedValueOnce(
        createJsonResponse({
          items: [makeSampleAlert()],
          count: 1,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
        })
      )
      .mockResolvedValueOnce(createJsonResponse(makeSampleIncident()))
      .mockResolvedValueOnce(
        createJsonResponse({ status: "ok", metrics: { ingested_total: 12 } })
      )
      .mockResolvedValueOnce(
        createJsonResponse({
          items: [],
          count: 0,
          total: 0,
          limit: 10,
          offset: 0,
          has_more: false,
        })
      );

    global.fetch = mockFetch;

    // Missing backend endpoint throws real 404 ApiError (zero fabricated data)
    await expect(queryAlertsProvisional({ limit: 10 })).rejects.toMatchObject({
      name: "ApiError",
      status: 404,
    });

    const alertList = await queryAlertsProvisional({ status: "open", limit: 20 });
    expect(alertList.items).toHaveLength(1);

    const incident = await fetchIncidentByIdProvisional("33333333-3333-4333-8333-333333333333");
    expect(incident.status).toBe("new");

    const stats = await fetchPipelineStatsProvisional();
    expect(stats.metrics?.ingested_total).toBe(12);

    const events = await queryEventsV2Provisional({ limit: 10, command_line: "powershell" });
    expect(events.items).toEqual([]);

    // Client-side validation catches inconsistent severity filters and oversized reasons before fetch
    await expect(
      queryAlertsProvisional({ severity: 2, min_severity: 4 })
    ).rejects.toThrow(/min_severity/i);
    await expect(
      queryIncidentsProvisional({ severity: 1, min_severity: 5 })
    ).rejects.toThrow(/min_severity/i);
    await expect(
      updateAlertStatusProvisional("alt-1", {
        status: "acknowledged",
        reason: "x".repeat(MAX_ALERT_STATUS_REASON_LENGTH + 1),
      })
    ).rejects.toThrow(/exceed/i);
    await expect(
      updateAlertStatusProvisional("alt-1", {
        status: "acknowledged",
        assigned_to: "x".repeat(MAX_ASSIGNEE_LENGTH + 1),
      })
    ).rejects.toThrow(/exceed/i);
    await expect(
      updateAlertStatusProvisional("alt-1", {
        status: "acknowledged",
        notes: "line1\x00line2",
      })
    ).rejects.toThrow(/control characters/i);
    await expect(
      updateAlertStatusProvisional("alt-1", {
        status: "acknowledged",
        notes: "x".repeat(MAX_NOTES_LENGTH + 1),
      })
    ).rejects.toThrow(/exceed/i);

    mockFetch.mockResolvedValueOnce(
      createJsonResponse({
        alert: makeSampleAlert({ status: "acknowledged", assigned_to: "analyst1" }),
      })
    );
    const updatedAlert = await updateAlertStatusProvisional("11111111-1111-4111-8111-111111111111", {
      status: "acknowledged",
      assigned_to: "  analyst1  ",
      notes: "Line 1\nLine 2\tchecked",
    });
    expect(updatedAlert.status).toBe("acknowledged");
    expect(updatedAlert.assigned_to).toBe("analyst1");
    await expect(fetchAlertByIdProvisional("alt-1")).rejects.toBeDefined();
    await expect(fetchEventByIdV2Provisional("evt-1")).rejects.toBeDefined();
  });

  it("keeps live baseline endpoint constants intact cleanly alongside provisional constants", () => {
    expect(EVENTS_NORMALIZED_ENDPOINT).toBe("/api/v1/events/normalized");
    expect(DETECTIONS_ENDPOINT).toBe("/api/v1/detections");
    expect(WEEK7_EVENTS_ENDPOINT).toBe("/api/v1/events");
    expect(ALERTS_ENDPOINT).toBe("/api/v1/alerts");
    expect(INCIDENTS_ENDPOINT).toBe("/api/v1/incidents");
    expect(PIPELINE_STATS_ENDPOINT).toBe("/api/v1/stats/pipeline");
  });
});
