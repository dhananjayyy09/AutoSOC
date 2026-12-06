import React from "react"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AuthProvider } from "@/features/auth"
import { ThreatIntelDashboard } from "@/features/threat-intelligence"
import { MitreExplorerDashboard } from "@/features/mitre"
import {
  ApiClient,
  ApiError,
  buildMitreTechniquesQueryString,
  buildThreatIntelIocsQueryString,
  buildThreatIntelSourcesQueryString,
  clearAuthAccessToken,
  hasAuthAccessToken,
  normalizeCanonicalIocType,
  normalizeKnowledgeCollectionStatus,
  normalizeMitreTacticQueryParam,
  normalizeMitreTacticRecord,
  normalizeMitreTechniqueIdParam,
  normalizeMitreTechniqueRecord,
  normalizeRagRetrievalResult,
  normalizeThreatIntelIocRecord,
  normalizeThreatIntelSourceRecord,
  queryEventEnrichments,
  queryMitreTacticsProvisional,
  queryMitreTechniquesProvisional,
  queryThreatIntelIocsProvisional,
  queryThreatIntelSourcesProvisional,
  setAuthAccessToken,
  validateMitreTechniqueQueryParams,
  validateThreatIntelIocQueryParams,
  validateThreatIntelSourcesQueryParams,
} from "@/lib/api"

jest.mock("next/navigation", () => ({
  usePathname: () => "/threat-intelligence",
  useSearchParams: () => new URLSearchParams(""),
  useRouter: () => ({ push: jest.fn(), replace: jest.fn() }),
}))

const ANALYST_USER = {
  user_id: "00000000-0000-4000-8000-000000000011",
  username: "analyst.day52",
  email: "analyst52@autosoc.local",
  role: "analyst" as const,
  is_active: true,
}

const VIEWER_USER = {
  user_id: "00000000-0000-4000-8000-000000000012",
  username: "viewer.day53",
  email: "viewer53@autosoc.local",
  role: "read_only" as const,
  is_active: true,
}

describe("Day 52-53 Phase 3 Contract Reconciliation, Query Validation & Degradation (Mocked API)", () => {
  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("enforces canonical IOC types, rejects unknown types, and preserves legacy hash mapping", () => {
    expect(normalizeCanonicalIocType("ip")).toBe("ip")
    expect(normalizeCanonicalIocType("ipv4")).toBe("ip")
    expect(normalizeCanonicalIocType("ipv6")).toBe("ip")
    expect(normalizeCanonicalIocType("domain")).toBe("domain")
    expect(normalizeCanonicalIocType("url")).toBe("url")
    expect(normalizeCanonicalIocType("file_hash")).toBe("file_hash")
    expect(normalizeCanonicalIocType("hash")).toBe("file_hash")
    expect(normalizeCanonicalIocType("cve")).toBe("cve")
    expect(normalizeCanonicalIocType("email")).toBe("email")

    // Must never silently accept arbitrary unknown IOC types or default to ip
    expect(normalizeCanonicalIocType("unknown_type")).toBeNull()
    expect(normalizeCanonicalIocType("asn")).toBeNull()
    expect(normalizeCanonicalIocType("registry_key")).toBeNull()
    expect(normalizeCanonicalIocType(true)).toBeNull()

    expect(
      normalizeThreatIntelIocRecord({
        ioc_id: "ioc_bad_type",
        ioc_type: "asn",
        canonical_value: "AS64500",
        source: "fixture",
      })
    ).toBeNull()

    // Malformed verdicts, boolean/NaN/Inf confidence, and invalid timestamps rejected
    expect(
      normalizeThreatIntelIocRecord({
        ioc_id: "ioc_bad_verdict",
        ioc_type: "ip",
        canonical_value: "198.51.100.10",
        source: "fixture",
        verdict: "critical_evil",
      })
    ).toBeNull()
    expect(
      normalizeThreatIntelIocRecord({
        ioc_id: "ioc_bool_conf",
        ioc_type: "ip",
        canonical_value: "198.51.100.10",
        source: "fixture",
        verdict: "malicious",
        confidence: true,
      })
    ).toBeNull()
    expect(
      normalizeThreatIntelIocRecord({
        ioc_id: "ioc_nan_conf",
        ioc_type: "ip",
        canonical_value: "198.51.100.10",
        source: "fixture",
        verdict: "malicious",
        confidence: Number.NaN,
      })
    ).toBeNull()
    expect(
      normalizeThreatIntelIocRecord({
        ioc_id: "ioc_inf_conf",
        ioc_type: "ip",
        canonical_value: "198.51.100.10",
        source: "fixture",
        verdict: "malicious",
        confidence: Number.POSITIVE_INFINITY,
      })
    ).toBeNull()
    expect(
      normalizeThreatIntelIocRecord({
        ioc_id: "ioc_bad_ts",
        ioc_type: "ip",
        canonical_value: "198.51.100.10",
        source: "fixture",
        first_seen: "not-a-timestamp",
      })
    ).toBeNull()

    // Full canonical IOC record with null confidence, provenance, validation warnings, and expiration
    const fullIoc = normalizeThreatIntelIocRecord({
      ioc_id: "ioc_full_52",
      ioc_type: "hash",
      canonical_value: "sha256:" + "d".repeat(64),
      original_values: ["SHA256:" + "D".repeat(64)],
      source_id: "autosoc_synthetic_ioc_fixture",
      source_ids: ["autosoc_synthetic_ioc_fixture"],
      verdict: "suspicious",
      confidence: null,
      severity: 4,
      classification: "public",
      first_seen: "2026-12-01T00:00:00.000Z",
      last_seen: "2026-12-05T12:00:00.000Z",
      expires_at: "2026-12-10T00:00:00.000Z",
      is_expired: false,
      is_private_or_reserved: false,
      reserved_guard_applied: false,
      is_untrusted_data: true,
      is_synthetic_fixture: true,
      validation_state: "validated_with_warnings",
      validation_warnings: [
        {
          category: "invalid_metadata",
          field: "confidence",
          message: "Source omitted confidence Bearer secret123",
          severity: "warning",
        },
      ],
      provenance: [
        {
          source_id: "autosoc_synthetic_ioc_fixture",
          source_name: "AutoSOC Synthetic TI Fixture",
          source_category: "ioc_feed",
          trust_tier: "high_controlled_fixture",
          feed_batch_id: "batch-52",
          external_record_id: "ext-52",
          reference_url: "https://user:secret@bad.example/ioc",
          ingested_at: "2026-12-06T00:00:00.000Z",
          evidence_hash: "sha256:" + "e".repeat(64),
        },
      ],
    })
    expect(fullIoc).not.toBeNull()
    expect(fullIoc?.ioc_type).toBe("file_hash")
    expect(fullIoc?.confidence).toBeNull()
    expect(fullIoc?.severity).toBe(4)
    expect(fullIoc?.expires_at).toBe("2026-12-10T00:00:00.000Z")
    expect(fullIoc?.validation_state).toBe("validated_with_warnings")
    expect(fullIoc?.validation_warnings[0]?.message).not.toContain("secret123")
    expect(fullIoc?.provenance[0]?.reference_url).toBeNull()
    expect(fullIoc?.provenance[0]?.unsafe_url_blocked).toBe(true)
    expect(fullIoc?.external_references[0]?.unsafe_url_blocked).toBe(true)
  })

  it("aligns TI source provenance, trust tier, supported IOC types, unsafe source URL blocking, and Knowledge contracts", () => {
    const source = normalizeThreatIntelSourceRecord({
      source_id: "mitre_attack_enterprise_stix",
      source_name: "MITRE ATT&CK Enterprise Knowledge Base (STIX 2.1)",
      source_category: "mitre_attack",
      trust_tier: "high_authoritative",
      data_format: "stix_2_1_json",
      operational_status: "ready_fixture",
      configured_by_default: true,
      live_network_required: false,
      expected_ioc_types: ["ip", "hash"],
      provenance: "MITRE Corporation offline curated corpus token=topsecret99",
      source_version: "16.1",
      source_url: "javascript:alert(1)",
      last_ingested_at: null,
      records_ingested: 0,
      records_rejected: 0,
    })
    expect(source).not.toBeNull()
    expect(source?.trust_tier).toBe("high_authoritative")
    expect(source?.data_format).toBe("stix_2_1_json")
    expect(source?.operational_status).toBe("ready_fixture")
    expect(source?.ingestion_status).toBe("healthy")
    expect(source?.supported_ioc_types).toEqual(["ip", "file_hash"])
    expect(source?.provenance).not.toContain("topsecret99")
    expect(source?.provenance).toContain("[REDACTED]")
    expect(source?.source_url).toBeNull()
    expect(source?.unsafe_url_blocked).toBe(true)
    expect(source?.last_successful_ingestion_at).toBeNull()

    expect(
      normalizeThreatIntelSourceRecord({
        source_id: "bad-src",
        source_name: "Bad",
        source_category: "ioc_feed",
        operational_status: "invented_status",
      })
    ).toBeNull()

    // Reconciled Knowledge / Qdrant contracts (feature-flagged / disabled-safe)
    const collStatus = normalizeKnowledgeCollectionStatus({
      collection_name: "autosoc_knowledge_v1",
      exists: true,
      created: false,
      vector_size: 384,
      distance: "cosine",
      points_count: 12,
      collection_version: "1.0.0",
      checked_at: "2026-12-06T00:00:00.000Z",
      knowledge_rag_enabled: false,
      embedding_provider: "unconfigured",
    })
    expect(collStatus?.knowledge_rag_enabled).toBe(false)
    expect(collStatus?.embedding_provider).toBe("unconfigured")

    expect(
      normalizeRagRetrievalResult({
        status: "disabled",
        collection_name: "autosoc_knowledge_v1",
        query_length: 12,
        top_k_requested: 5,
        result_count: 0,
        results: [],
        error_message: "Knowledge RAG retrieval is disabled by configuration",
      })?.status
    ).toBe("disabled")

    // Reject poisoned Qdrant chunk containing raw_payload or NaN score
    expect(
      normalizeRagRetrievalResult({
        status: "success",
        query_length: 10,
        top_k_requested: 5,
        result_count: 1,
        results: [
          {
            chunk_id: "c1",
            document_id: "d1",
            score: Number.NaN,
            text: "Valid text",
            source_id: "s1",
            title: "T",
            domain: "mitre_attack",
            chunk_index: 0,
            total_chunks: 1,
            collected_at: "2026-12-06T00:00:00.000Z",
          },
        ],
      })
    ).toBeNull()
  })

  it("validates bounded query allowlists and rejects booleans, floats, NaN/Inf, unknown sort fields, invalid IDs, and unsupported params", () => {
    expect(normalizeMitreTechniqueIdParam("attack.t1059.001")).toBe("T1059.001")
    expect(normalizeMitreTechniqueIdParam("bad-id")).toBeNull()
    expect(normalizeMitreTechniqueIdParam("T1059", { subtechniqueOnly: true })).toBeNull()
    expect(normalizeMitreTacticQueryParam("TA0002")).toBe("TA0002")
    expect(normalizeMitreTacticQueryParam("Initial_Access")).toBe("initial-access")
    expect(normalizeMitreTacticQueryParam("invented-tactic")).toBeNull()

    const validIocCheck = validateThreatIntelIocQueryParams({
      ioc_type: "hash",
      source: "misp_json_feed",
      mitre_technique: "t1059.001",
      sort_by: "confidence",
      sort_order: "asc",
      limit: 25,
      offset: 50,
    })
    expect(validIocCheck.valid).toBe(true)
    expect(validIocCheck.sanitized.ioc_type).toBe("file_hash")
    expect(validIocCheck.sanitized.mitre_technique).toBe("T1059.001")

    const qs = new URLSearchParams(
      buildThreatIntelIocsQueryString({
        ioc_type: "hash",
        source: "misp_json_feed",
        mitre_technique: "t1059.001",
        sort_by: "confidence",
        sort_order: "asc",
        limit: 25,
        offset: 50,
      })
    )
    expect(qs.get("ioc_type")).toBe("file_hash")
    expect(qs.get("mitre_technique")).toBe("T1059.001")
    expect(qs.get("sort_by")).toBe("confidence")
    expect(qs.get("sort_order")).toBe("asc")

    // Invalid params rejected cleanly
    const badIocCheck = validateThreatIntelIocQueryParams({
      limit: true,
      offset: 1.5,
      ioc_type: "unknown_cat",
      mitre_technique: "NOT-A-TECH",
      sort_by: "raw_payload",
      sort_order: "sideways",
      unsupported_extra: "DROP TABLE",
    })
    expect(badIocCheck.valid).toBe(false)
    expect(badIocCheck.errors.length).toBeGreaterThanOrEqual(7)

    // Non-strict builder omits invalid/unsupported params without sending them to backend
    const safeBuilt = new URLSearchParams(
      buildThreatIntelIocsQueryString({
        limit: true as unknown as number,
        offset: 1.5 as unknown as number,
        ioc_type: "unknown_cat",
        mitre_technique: "NOT-A-TECH",
        sort_by: "raw_payload" as unknown as "last_seen",
        sort_order: "sideways" as unknown as "desc",
        ...({ unsupported_extra: "1" } as Record<string, unknown>),
      })
    )
    expect(safeBuilt.get("limit")).toBe("20")
    expect(safeBuilt.has("offset")).toBe(false)
    expect(safeBuilt.has("ioc_type")).toBe(false)
    expect(safeBuilt.has("mitre_technique")).toBe(false)
    expect(safeBuilt.has("sort_by")).toBe(false)
    expect(safeBuilt.has("sort_order")).toBe(false)
    expect(safeBuilt.has("unsupported_extra")).toBe(false)

    // Strict mode throws cleanly
    expect(() =>
      buildThreatIntelIocsQueryString(
        { limit: true as unknown as number },
        { strict: true }
      )
    ).toThrow(/integer/i)

    // MITRE query validation (`include_subtechniques`, `source_version`, `tactic`, `technique_id`)
    const badMitre = validateMitreTechniqueQueryParams({
      include_subtechniques: "true",
      source_version: "16.1;evil",
      tactic: "bogus",
      technique_id: "1234",
      limit: Number.NaN,
      offset: -1,
    })
    expect(badMitre.valid).toBe(false)
    expect(badMitre.errors.length).toBe(6)

    const validMitreQs = new URLSearchParams(
      buildMitreTechniquesQueryString({
        tactic: "TA0002",
        technique_id: "T1059",
        include_subtechniques: false,
        source_version: "16.1",
        limit: 500,
        offset: 0,
      })
    )
    expect(validMitreQs.get("tactic")).toBe("TA0002")
    expect(validMitreQs.get("technique_id")).toBe("T1059")
    expect(validMitreQs.get("include_subtechniques")).toBe("false")
    expect(validMitreQs.get("source_version")).toBe("16.1")
    expect(validMitreQs.get("limit")).toBe("100")

    expect(
      validateThreatIntelSourcesQueryParams({ limit: false, offset: Number.POSITIVE_INFINITY }).valid
    ).toBe(false)
    expect(buildThreatIntelSourcesQueryString({ limit: 50, offset: 10 })).toBe("limit=50&offset=10")
  })

  it("reconciles MITRE technique platforms, revoked/deprecated flags, related_ioc_count, and provenance safely", () => {
    const revokedTech = normalizeMitreTechniqueRecord({
      technique_id: "T1084",
      parent_technique_id: "T1084",
      is_subtechnique: false,
      name: "Windows Management Instrumentation Event Subscription",
      tactics: ["TA0003"],
      tactic_names: ["Persistence"],
      platforms: ["Windows"],
      data_sources: ["WMI: WmiFilter"],
      source_version: "16.1",
      deprecated: true,
      revoked: true,
      related_ioc_count: 2,
      related_ioc_ids: ["ioc_1", "ioc_2"],
      related_ti_references: ["ref-1"],
      source_id: "mitre_attack_enterprise_stix",
      is_untrusted_data: true,
      external_reference: "https://attack.mitre.org/techniques/T1084/",
    })
    expect(revokedTech).not.toBeNull()
    expect(revokedTech?.revoked).toBe(true)
    expect(revokedTech?.deprecated).toBe(true)
    expect(revokedTech?.platforms).toEqual(["Windows"])
    expect(revokedTech?.related_ioc_count).toBe(2)

    expect(
      normalizeMitreTechniqueRecord({
        technique_id: "INVALID-ID",
        name: "Bad Technique",
        tactics: ["TA0001"],
      })
    ).toBeNull()
    expect(
      normalizeMitreTacticRecord({
        tactic_id: "INVALID",
        name: "Bad Tactic",
      })
    ).toBeNull()
  })

  it("handles HTTP 401/403/404/409/422/429/503 and preserves valid session on 403", async () => {
    setAuthAccessToken("valid-readonly-token")

    jest
      .spyOn(ApiClient, "get")
      .mockRejectedValueOnce(new ApiError(404, "Not found"))
      .mockRejectedValueOnce(new ApiError(501, "Not implemented"))
      .mockRejectedValueOnce(new ApiError(403, "Forbidden", undefined, "cid-403"))
      .mockRejectedValueOnce(new ApiError(409, "Conflict", undefined, "cid-409"))
      .mockRejectedValueOnce(new ApiError(422, "Unprocessable Entity", undefined, "cid-422"))
      .mockRejectedValueOnce(new ApiError(429, "Too Many Requests", undefined, "cid-429", "resource", 15))
      .mockRejectedValueOnce(new ApiError(503, "Service Unavailable", undefined, "cid-503"))

    expect((await queryThreatIntelSourcesProvisional()).supported).toBe(false)
    expect((await queryMitreTacticsProvisional()).supported).toBe(false)
    expect(hasAuthAccessToken()).toBe(true)

    await expect(queryThreatIntelIocsProvisional()).rejects.toMatchObject({ status: 403 })
    expect(hasAuthAccessToken()).toBe(true)
    await expect(queryMitreTechniquesProvisional()).rejects.toMatchObject({ status: 409 })
    await expect(queryThreatIntelIocsProvisional()).rejects.toMatchObject({ status: 422 })
    await expect(queryThreatIntelIocsProvisional()).rejects.toMatchObject({
      status: 429,
      retryAfterSeconds: 15,
    })
    await expect(queryEventEnrichments()).rejects.toMatchObject({ status: 503 })

    // Verify real ApiClient.request HTTP handling preserves token on 403 and clears it on 401
    jest.restoreAllMocks()
    setAuthAccessToken("valid-readonly-token")
    const prevFetch = global.fetch
    const jsonHeaders = {
      get: (name: string) => (name.toLowerCase() === "content-type" ? "application/json" : null),
    }
    const fetchMock = jest
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        status: 403,
        statusText: "Forbidden",
        headers: jsonHeaders,
        text: async () => JSON.stringify({ detail: "Insufficient role" }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 401,
        statusText: "Unauthorized",
        headers: jsonHeaders,
        text: async () => JSON.stringify({ detail: "Token expired" }),
      })
    global.fetch = fetchMock as unknown as typeof fetch
    try {
      await expect(queryThreatIntelIocsProvisional()).rejects.toMatchObject({ status: 403 })
      expect(hasAuthAccessToken()).toBe(true)
      await expect(queryThreatIntelSourcesProvisional()).rejects.toMatchObject({ status: 401 })
      expect(hasAuthAccessToken()).toBe(false)
      expect(fetchMock).toHaveBeenCalledTimes(2)
    } finally {
      global.fetch = prevFetch
    }
  })

  it("supports ThreatIntelDashboard partial degradation (429 on IOCs, 404 on detail, live enrichments), filter rejection, timeout UI, and Escape focus restore", async () => {
    const user = userEvent.setup()

    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/events/threat-intelligence/providers")) {
        return {
          ti_enabled: false,
          providers: [
            {
              provider_id: "mock-ti",
              provider_name: "Mock Fixture TI",
              enabled: false,
              status: "disabled",
              is_mock: true,
              is_live: false,
            },
          ],
          generated_at: "2026-12-06T12:00:00Z",
        }
      }
      if (path.startsWith("/api/v1/threat-intelligence/sources")) {
        throw new ApiError(404, "Not found")
      }
      if (path.startsWith("/api/v1/threat-intelligence/iocs/ioc-missing-detail")) {
        throw new ApiError(404, "Not found")
      }
      if (path.startsWith("/api/v1/threat-intelligence/iocs")) {
        if (path.includes("source=rate_limit_me")) {
          throw new ApiError(429, "Too Many Requests", undefined, "cid-ioc-429", "resource", 12)
        }
        return {
          items: [
            {
              ioc_id: "ioc-missing-detail",
              ioc_type: "domain",
              canonical_value: "beacon.example.net",
              source: "fixture_feed",
              verdict: "suspicious",
              confidence: null,
              expires_at: "2026-12-01T00:00:00.000Z",
              is_expired: true,
              reserved_guard_applied: true,
              validation_state: "validated_with_warnings",
              validation_warnings: [
                {
                  category: "invalid_metadata",
                  field: "confidence",
                  message: "Confidence omitted by source feed",
                  severity: "warning",
                },
              ],
              mitre_techniques: ["T1071.001"],
            },
          ],
          count: 1,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
        }
      }
      if (path.startsWith("/api/v1/events/enrichments")) {
        throw new DOMException("The operation timed out.", "AbortError")
      }
      throw new ApiError(404, "Not found")
    })

    render(
      <AuthProvider initialUser={VIEWER_USER} initialStatus="authenticated" skipInitialCheck>
        <ThreatIntelDashboard />
      </AuthProvider>
    )

    // Sources honestly 404 pending, IOC list 200 loaded, enrichments timed out with explicit timeout UI (not swallowed!)
    expect(
      await screen.findByText(/Dedicated Knowledge Source API Not Mounted Yet \(HTTP 404\)/i)
    ).toBeInTheDocument()
    expect(await screen.findByText("beacon.example.net")).toBeInTheDocument()
    expect(screen.getByText("Expired")).toBeInTheDocument()
    expect(
      await screen.findByText(/Unable to load persisted event enrichments/i)
    ).toBeInTheDocument()
    expect(screen.getByText(/Request timed out waiting for the backend service/i)).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /ingest|sync|trigger/i })).toBeNull()

    // Invalid MITRE technique filter rejected client-side without fetching
    const mitreInput = screen.getByLabelText("Filter by MITRE technique ID")
    await user.type(mitreInput, "INVALID-MITRE")
    await user.click(screen.getByRole("button", { name: "Apply" }))
    expect(
      await screen.findByText(/MITRE technique filter must match ATT&CK ID format/i)
    ).toBeInTheDocument()

    // Clear bad filter, inspect IOC whose detail endpoint returns 404
    await user.clear(mitreInput)
    const inspectBtn = screen.getByRole("button", { name: "Inspect" })
    await user.click(inspectBtn)

    const detailRegion = await screen.findByRole("region", { name: /IOC and observable detail view/i })
    expect(detailRegion).toBeInTheDocument()
    expect(await screen.findByText(/Authoritative IOC detail returned HTTP 404/i)).toBeInTheDocument()
    expect(within(detailRegion).getByText("Not supplied")).toBeInTheDocument()
    expect(within(detailRegion).getByText("Private/Reserved IP Guard")).toBeInTheDocument()
    expect(within(detailRegion).getByText(/Confidence omitted by source feed/i)).toBeInTheDocument()

    // Escape closes detail and restores focus back to the Inspect button
    await user.keyboard("{Escape}")
    await waitFor(() => {
      expect(screen.getByText("beacon.example.net")).toBeInTheDocument()
    })
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Inspect" })).toHaveFocus()
    })

    // Trigger 429 on IOC explorer while provider panel stays healthy
    const sourceInput = screen.getByLabelText("Filter by IOC source")
    await user.type(sourceInput, "rate_limit_me")
    await user.click(screen.getByRole("button", { name: "Apply" }))
    expect(
      await screen.findByText(/Rate limit exceeded \(HTTP 429\): please retry after 12s/i)
    ).toBeInTheDocument()
    expect(screen.getByText(/Mock Fixture TI/i)).toBeInTheDocument()
  })

  it("supports MitreExplorerDashboard partial panel failures (503 on tactics while techniques & Sigma load), revoked state, and timeout handling", async () => {
    const user = userEvent.setup()

    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/mitre/tactics")) {
        throw new ApiError(503, "MITRE tactics service down", undefined, "cid-tac-503")
      }
      if (path.startsWith("/api/v1/mitre/techniques")) {
        return {
          items: [
            {
              technique_id: "T1084",
              parent_technique_id: "T1084",
              is_subtechnique: false,
              name: "WMI Event Subscription",
              tactics: ["TA0003"],
              platforms: ["Windows"],
              source_version: "16.1",
              revoked: true,
              deprecated: false,
              related_ioc_count: 1,
              related_iocs: [
                {
                  ioc_id: "ioc-wmi-1",
                  ioc_type: "file_hash",
                  canonical_value: "sha256:" + "f".repeat(64),
                  source: "fixture_feed",
                  confidence: 0.75,
                },
              ],
              external_reference: "https://attack.mitre.org/techniques/T1084/",
            },
          ],
          count: 1,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
          source_version: "16.1",
        }
      }
      if (path.startsWith("/api/v1/detections/rules/sigma")) {
        return {
          items: [
            {
              rule_id: "rule-wmi-1",
              title: "WMI Persistence Filter",
              description: "Detects WMI persistence.",
              status: "experimental",
              level: "high",
              severity: 4,
              logsource: { product: "windows", category: "process_creation" },
              target_event_types: ["process.create"],
              mitre_tactics: ["persistence"],
              mitre_techniques: ["T1084"],
              tags: ["attack.persistence"],
              rule_version: "1.0.0",
              rule_hash: "sha256:" + "b".repeat(64),
            },
          ],
          count: 1,
          total: 1,
          limit: 100,
          offset: 0,
          has_more: false,
          runtime_enabled: false,
          engine_available: false,
          catalog_available: true,
        }
      }
      throw new ApiError(404, "Not found")
    })

    render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <MitreExplorerDashboard initialTechniqueId="T1084" />
      </AuthProvider>
    )

    // Tactics 503 error is shown independently while techniques + Sigma live coverage continue working
    expect(await screen.findByText(/Unable to load MITRE ATT&CK tactics/i)).toBeInTheDocument()
    expect(screen.getByText(/cid-tac-503/)).toBeInTheDocument()
    const techTable = await screen.findByRole("table", { name: /MITRE ATT&CK techniques table/i })
    expect(within(techTable).getByText("T1084")).toBeInTheDocument()
    expect(within(techTable).getByText("Revoked")).toBeInTheDocument()
    expect(within(techTable).getByText(/Platforms: Windows/)).toBeInTheDocument()
    expect(await screen.findByText("WMI Persistence Filter")).toBeInTheDocument()

    // Invalid source_version rejected client-side cleanly
    await user.type(screen.getByLabelText("Filter by MITRE source version"), "bad;ver")
    await user.click(screen.getByRole("button", { name: "Apply" }))
    expect(
      await screen.findByText(/source_version must contain only alphanumeric/i)
    ).toBeInTheDocument()

    // Inspect technique detail shows Revoked + Platforms + Untrusted External Data + Sigma rule
    await user.click(within(techTable).getByRole("button", { name: "Inspect" }))
    const detail = await screen.findByRole("region", { name: /MITRE ATT&CK technique detail/i })
    expect(within(detail).getByText("Revoked")).toBeInTheDocument()
    expect(within(detail).getByText("Windows")).toBeInTheDocument()
    expect(within(detail).getByText("Untrusted External Data")).toBeInTheDocument()
    expect(within(detail).getByText("WMI Persistence Filter")).toBeInTheDocument()

    await user.keyboard("{Escape}")
    await waitFor(() => {
      expect(screen.getByRole("table", { name: /MITRE ATT&CK techniques table/i })).toBeInTheDocument()
    })
    await waitFor(() => {
      const updatedTable = screen.getByRole("table", { name: /MITRE ATT&CK techniques table/i })
      expect(within(updatedTable).getByRole("button", { name: "Inspect" })).toHaveFocus()
    })
  })
})
