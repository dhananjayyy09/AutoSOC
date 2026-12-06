import React from "react"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AuthProvider } from "@/features/auth"
import { Sidebar } from "@/components/layout/sidebar"
import { AlertDetailPanel } from "@/features/alerts"
import { IncidentDetailPanel } from "@/features/incidents"
import { DetectionResultDetailPanel, SigmaCatalogPanel } from "@/features/detections"
import { EnrichmentContextPanel, NormalizedEventView } from "@/features/events"
import {
  KnowledgeExplorerDashboard,
  KnowledgeDocumentDetailPanel,
} from "@/features/knowledge"
import { MitreExplorerDashboard } from "@/features/mitre"
import {
  ProvenanceLifecycleBadges,
  ThreatIntelDashboard,
} from "@/features/threat-intelligence"
import {
  ApiClient,
  ApiError,
  KNOWLEDGE_DOCUMENTS_ENDPOINT,
  KNOWLEDGE_RETRIEVE_ENDPOINT,
  KNOWLEDGE_STATUS_ENDPOINT,
  MITRE_TACTICS_ENDPOINT,
  MITRE_TECHNIQUES_ENDPOINT,
  THREAT_INTEL_IOCS_ENDPOINT,
  THREAT_INTEL_SOURCES_ENDPOINT,
  fetchKnowledgeDocumentByIdProvisional,
  fetchKnowledgeStatusProvisional,
  normalizeKnowledgeDocumentRecord,
  normalizeMitreTacticRecord,
  normalizeThreatIntelIocRecord,
  normalizeThreatIntelSourceRecord,
  queryKnowledgeDocumentsProvisional,
  validateKnowledgeDocumentQueryParams,
} from "@/lib/api"
import {
  buildDetectionsHref,
  buildKnowledgeHref,
  buildMitreHref,
  buildThreatIntelHref,
  extractSafeIocDeepLinkTarget,
  parseDetectionsUrlState,
  parseKnowledgeUrlState,
  parseMitreUrlState,
  parseThreatIntelUrlState,
  validateSafeInternalReturnPath,
  validateSafeRouteResourceId,
} from "@/navigation/phase3-navigation"
import type {
  AlertDetailResponse,
  DetectionResult,
  EventEnrichmentContext,
  IncidentDetailResponse,
  NormalizedSecurityEvent,
} from "@/types"

jest.mock("next/navigation", () => ({
  usePathname: () => "/knowledge",
  useSearchParams: () => new URLSearchParams(""),
  useRouter: () => ({ push: jest.fn(), replace: jest.fn() }),
}))

const ANALYST_USER = {
  user_id: "00000000-0000-4000-8000-000000000054",
  username: "analyst.day54",
  email: "analyst54@autosoc.local",
  role: "analyst" as const,
  is_active: true,
}

describe("Day 54-55 Phase 3 Cross-Route Navigation, Security Hardening, Failure & A11y (Mocked API)", () => {
  afterEach(() => {
    jest.restoreAllMocks()
  })

  it("enforces canonical API paths without /api/v1/threat-intel drift and validates URL state safely", () => {
    expect(THREAT_INTEL_SOURCES_ENDPOINT).toBe("/api/v1/threat-intelligence/sources")
    expect(THREAT_INTEL_IOCS_ENDPOINT).toBe("/api/v1/threat-intelligence/iocs")
    expect(MITRE_TACTICS_ENDPOINT).toBe("/api/v1/mitre/tactics")
    expect(MITRE_TECHNIQUES_ENDPOINT).toBe("/api/v1/mitre/techniques")
    expect(KNOWLEDGE_STATUS_ENDPOINT).toBe("/api/v1/knowledge/status")
    expect(KNOWLEDGE_DOCUMENTS_ENDPOINT).toBe("/api/v1/knowledge/documents")
    expect(KNOWLEDGE_RETRIEVE_ENDPOINT).toBe("/api/v1/knowledge/retrieve")

    // Reject open redirects, secret keys, and raw command lines in URL params
    expect(validateSafeInternalReturnPath("//evil.example.com")).toBeNull()
    expect(validateSafeInternalReturnPath("https://evil.example.com/phish")).toBeNull()
    expect(validateSafeInternalReturnPath("javascript:alert(1)")).toBeNull()
    expect(validateSafeInternalReturnPath("/agents")).toBeNull()
    expect(
      validateSafeInternalReturnPath(
        "/threat-intelligence?source=abusech&token=secret123&raw_payload=abc&returnTo=%2Fmitre"
      )
    ).toBe("/threat-intelligence?source=abusech")

    // Raw command line / spaces / inline secrets cannot become IOC search deep links
    expect(
      extractSafeIocDeepLinkTarget("powershell.exe -EncodedCommand ZQBjAGgAbwA=")
    ).toBeNull()
    expect(extractSafeIocDeepLinkTarget("Bearer secret-token-value")).toBeNull()
    expect(extractSafeIocDeepLinkTarget("<img src=x onerror=alert(1)>")).toBeNull()
    expect(extractSafeIocDeepLinkTarget("198.51.100.42")).toEqual({
      search: "198.51.100.42",
      iocType: "ip",
    })
    expect(extractSafeIocDeepLinkTarget("CVE-2025-1234")).toEqual({
      search: "CVE-2025-1234",
      iocType: "cve",
    })

    // Resource identifier validation blocks path traversal and control chars
    expect(validateSafeRouteResourceId("../etc/passwd")).toBeNull()
    expect(validateSafeRouteResourceId("doc_123\x00evil")).toBeNull()
    expect(validateSafeRouteResourceId("cisa-kev.doc-01")).toBe("cisa-kev.doc-01")

    const tiState = parseThreatIntelUrlState(
      new URLSearchParams(
        "iocId=../bad&sourceId=cisa-kev&ioc_type=ip&verdict=malicious&offset=20&returnTo=https://evil.com"
      )
    )
    expect(tiState.iocId).toBeNull()
    expect(tiState.sourceId).toBe("cisa-kev")
    expect(tiState.ioc_type).toBe("ip")
    expect(tiState.offset).toBe(20)
    expect(tiState.returnTo).toBeNull()
    expect(tiState.invalidParams).toEqual(["iocId", "returnTo"])

    const mitreState = parseMitreUrlState(
      new URLSearchParams("techniqueId=T1059.001&tactic=TA0002&include_subtechniques=invalid")
    )
    expect(mitreState.techniqueId).toBe("T1059.001")
    expect(mitreState.tactic).toBe("TA0002")
    expect(mitreState.invalidParams).toEqual(["include_subtechniques"])

    const knowledgeState = parseKnowledgeUrlState(
      new URLSearchParams(
        "documentId=doc-kb-1&domain=vendor_advisory&exclude_expired=false&limit=notanum"
      )
    )
    expect(knowledgeState.documentId).toBe("doc-kb-1")
    expect(knowledgeState.domain).toBe("vendor_advisory")
    expect(knowledgeState.exclude_expired).toBe(false)
    expect(knowledgeState.invalidParams).toEqual(["limit"])

    const detectionsState = parseDetectionsUrlState(
      new URLSearchParams("tab=sigma&rule_id=sigma-ps-01&returnTo=%2Fmitre%3Ftactic%3DTA0002")
    )
    expect(detectionsState.tab).toBe("sigma")
    expect(detectionsState.rule_id).toBe("sigma-ps-01")
    expect(detectionsState.returnTo).toBe("/mitre?tactic=TA0002")
  })

  it("blocks deeply nested forbidden payload keys, unsafe URLs, and handles curated_source_uri safely", () => {
    // Nested forbidden payload keys must fail normalization across TI/MITRE/Knowledge
    expect(
      normalizeThreatIntelSourceRecord({
        source_id: "feed-1",
        name: "Feed One",
        nested: { process_command_line: "secret" },
      })
    ).toBeNull()
    expect(
      normalizeThreatIntelIocRecord({
        ioc_id: "ioc-1",
        ioc_type: "ip",
        canonical_value: "203.0.113.5",
        details: { raw_event: { line: "payload" } },
      })
    ).toBeNull()
    expect(
      normalizeMitreTacticRecord({
        tactic_id: "TA0002",
        name: "Execution",
        secret_wrap: [{ access_token: "tok-123" }],
      })
    ).toBeNull()
    expect(
      normalizeKnowledgeDocumentRecord({
        document_id: "doc-bad",
        source_id: "src-1",
        title: "Bad Doc",
        domain: "mitre_attack",
        nested_telemetry: { raw_payload: "hidden" },
      })
    ).toBeNull()

    // Curated URI permitted in passive field while external javascript: URL is blocked
    const normalizedDoc = normalizeKnowledgeDocumentRecord({
      document_id: "doc-1",
      source_id: "curated-pack",
      title: "PowerShell Detection Playbook <script>alert(1)</script>",
      domain: "threat_playbook",
      source_uri: "javascript:alert(1)",
      curated_source_uri: "curated://mitre/t1059.001",
      is_expired: true,
      revoked: false,
      is_untrusted_data: false,
      is_operational_eligible: null,
      external_references: [
        { source_name: "Unsafe", reference_url: "data:text/html,<script>1</script>" },
        { source_name: "MITRE", reference_url: "https://attack.mitre.org/techniques/T1059/001/" },
      ],
      chunks: [
        {
          chunk_id: "chk-1",
          document_id: "doc-1",
          score: 0.91,
          text: "<img src=x onerror=alert(1)> Passive chunk text.",
          source_id: "curated-pack",
          title: "Chunk",
          domain: "threat_playbook",
          chunk_index: 0,
          total_chunks: 1,
          curated_source_uri: "curated://mitre/t1059.001",
          collected_at: "2026-12-06T00:00:00Z",
          is_expired: false,
          revoked: false,
          is_untrusted_data: true,
        },
      ],
    })
    expect(normalizedDoc).not.toBeNull()
    expect(normalizedDoc?.source_uri).toBeNull()
    expect(normalizedDoc?.unsafe_url_blocked).toBe(true)
    expect(normalizedDoc?.curated_source_uri).toBe("curated://mitre/t1059.001")
    expect(normalizedDoc?.chunks[0]?.curated_source_uri).toBe("curated://mitre/t1059.001")
    expect(normalizedDoc?.chunks[0]?.is_operational_eligible).toBe(false)
    expect(normalizedDoc?.is_operational_eligible).toBe(false)
    const unknownFlagDoc = normalizeKnowledgeDocumentRecord({
      document_id: "doc-unknown-flags",
      source_id: "src-1",
      title: "Unknown Flags Doc",
      domain: "threat_playbook",
    })
    expect(unknownFlagDoc?.is_expired).toBeNull()
    expect(unknownFlagDoc?.revoked).toBeNull()
    expect(unknownFlagDoc?.is_untrusted_data).toBeNull()
    expect(unknownFlagDoc?.is_operational_eligible).toBe(false)

    // Render Knowledge detail panel and confirm inert rendering + blocked URL warning + separation of Trust/Lifecycle
    render(
      <KnowledgeDocumentDetailPanel
        document={normalizedDoc}
        onBack={jest.fn()}
        returnTo="/mitre?techniqueId=T1059.001"
      />
    )
    expect(document.querySelector("script")).toBeNull()
    expect(document.querySelector("img")).toBeNull()
    expect(screen.getAllByText("[Blocked unsafe reference URL]").length).toBeGreaterThanOrEqual(2)
    expect(screen.getByText(/Curated internal reference \(non-navigable\): curated:\/\/mitre\/t1059\.001/)).toBeInTheDocument()
    // is_untrusted_data=false must NEVER suppress Expired lifecycle or invent Eligible status
    expect(screen.getByText("Trusted Provenance")).toBeInTheDocument()
    expect(screen.getAllByText("Expired").length).toBeGreaterThanOrEqual(1)
    expect(screen.getAllByText("Not Operationally Eligible").length).toBeGreaterThanOrEqual(1)
    expect(screen.getByRole("link", { name: "Back to MITRE ATT&CK" })).toHaveAttribute(
      "href",
      "/mitre?techniqueId=T1059.001"
    )
  })

  it("distinguishes trust, lifecycle, revocation, deprecation, and operational eligibility cleanly", () => {
    const { rerender } = render(
      <ProvenanceLifecycleBadges
        isExpired={true}
        revoked={false}
        isUntrustedData={false}
        isOperationalEligible={null}
        mode="knowledge"
        showEligibility
      />
    )
    expect(screen.getByText("Expired")).toBeInTheDocument()
    expect(screen.getByText("Trusted Provenance")).toBeInTheDocument()
    expect(screen.getByText("Not Operationally Eligible")).toBeInTheDocument()

    rerender(
      <ProvenanceLifecycleBadges
        isExpired={true}
        revoked={true}
        isUntrustedData={true}
        isOperationalEligible={true}
        mode="knowledge"
        showEligibility
      />
    )
    expect(screen.getByText("Revoked")).toBeInTheDocument()
    expect(screen.getByText("Expired")).toBeInTheDocument()
    expect(screen.getByText("Untrusted External Data")).toBeInTheDocument()
    // Lifecycle revoked/expired always overrides eligibility conservatively
    expect(screen.getByText("Not Operationally Eligible")).toBeInTheDocument()

    rerender(
      <ProvenanceLifecycleBadges
        isExpired={null}
        revoked={null}
        deprecated={null}
        isUntrustedData={null}
        isOperationalEligible={null}
        mode="knowledge"
        showEligibility
      />
    )
    expect(screen.getByText("Lifecycle Status Unknown")).toBeInTheDocument()
    expect(screen.getByText("Trust Status Unknown")).toBeInTheDocument()
    expect(screen.getByText("Untrusted External Data")).toBeInTheDocument()
    expect(screen.getByText("Eligibility Unknown")).toBeInTheDocument()
  })

  it("handles 404 unmounted, 401/403/500/timeout/malformed failures, and partial Knowledge panel degradation cleanly", async () => {
    // 1. Timeout + 500 + Malformed validation on provisional Knowledge API functions
    jest.spyOn(ApiClient, "get").mockRejectedValueOnce(new Error("Request timed out after 10000ms"))
    await expect(fetchKnowledgeStatusProvisional()).rejects.toThrow(/timed out/i)

    jest.spyOn(ApiClient, "get").mockResolvedValueOnce({ unexpected: "shape" })
    await expect(queryKnowledgeDocumentsProvisional()).rejects.toThrow(/Malformed response/i)

    jest.spyOn(ApiClient, "get").mockRejectedValueOnce(new ApiError(404, "Not found"))
    expect((await fetchKnowledgeDocumentByIdProvisional("doc-missing")).supported).toBe(false)

    // 2. Partial panel degradation inside KnowledgeExplorerDashboard: status 401 + docs live (then 403/500/empty checks)
    const user = userEvent.setup()
    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/knowledge/status")) {
        throw new ApiError(401, "Auth required", undefined, "cid-kb-401", "resource")
      }
      if (path.startsWith("/api/v1/knowledge/documents/doc-kb-1")) {
        return {
          document_id: "doc-kb-1",
          source_id: "cisa-kev",
          source_name: "CISA KEV",
          title: "Active Exploitation Playbook",
          domain: "vendor_advisory",
          summary: "Verify patching status without executing automated remediation.",
          mitre_tactics: ["TA0002"],
          mitre_techniques: ["T1059.001"],
          ioc_refs: ["203.0.113.44"],
          is_expired: false,
          revoked: false,
          is_untrusted_data: false,
          is_operational_eligible: true,
          collected_at: "2026-12-06T10:00:00Z",
          ingested_at: "2026-12-06T10:05:00Z",
          chunks: [],
          external_references: [],
        }
      }
      if (path.startsWith("/api/v1/knowledge/documents")) {
        return {
          items: [
            {
              document_id: "doc-kb-1",
              source_id: "cisa-kev",
              source_name: "CISA KEV",
              title: "Active Exploitation Playbook",
              domain: "vendor_advisory",
              mitre_tactics: ["TA0002"],
              mitre_techniques: ["T1059.001"],
              ioc_refs: ["203.0.113.44"],
              is_expired: false,
              revoked: false,
              is_untrusted_data: false,
              is_operational_eligible: true,
            },
          ],
          count: 1,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
        }
      }
      throw new ApiError(404, "Not found")
    })

    const syncSpy = jest.fn()
    render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <KnowledgeExplorerDashboard
          initialUrlState={parseKnowledgeUrlState(
            new URLSearchParams("domain=vendor_advisory&returnTo=%2Fthreat-intelligence%3FsourceId%3Dcisa-kev")
          )}
          onUrlPathSync={syncSpy}
        />
      </AuthProvider>
    )

    // Diagnostics panel fails honestly with 401 while documents table still loads!
    expect(
      await screen.findByText(/Authentication required for knowledge store diagnostics/i)
    ).toBeInTheDocument()
    const docsTable = await screen.findByRole("table", { name: /Knowledge documents table/i })
    expect(within(docsTable).getByText("Active Exploitation Playbook")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "Back to Threat Intelligence" })).toHaveAttribute(
      "href",
      "/threat-intelligence?sourceId=cisa-kev"
    )
    expect(screen.getAllByRole("columnheader")[0]).toHaveAttribute("scope", "col")

    // Zero unauthorized mutation / LLM chat controls anywhere
    expect(screen.queryByRole("button", { name: /ingest|delete|approve|ask ai|generate/i })).not.toBeInTheDocument()

    // Inspect Knowledge doc -> Escape closes -> focus restores to Inspect button
    const inspectBtn = within(docsTable).getByRole("button", { name: "Inspect" })
    await user.click(inspectBtn)
    const detailSection = await screen.findByRole("region", { name: /Knowledge document detail/i })
    expect(within(detailSection).getByText("Active Exploitation Playbook")).toBeInTheDocument()
    expect(within(detailSection).getByRole("link", { name: "T1059.001" })).toHaveAttribute(
      "href",
      expect.stringContaining("/mitre?techniqueId=T1059.001")
    )
    expect(within(detailSection).getByRole("link", { name: "Lookup in TI" })).toHaveAttribute(
      "href",
      expect.stringContaining("/threat-intelligence?ioc_type=ip&search=203.0.113.44")
    )
    expect(syncSpy).toHaveBeenCalledWith(expect.stringContaining("documentId=doc-kb-1"))

    await user.keyboard("{Escape}")
    await waitFor(() => {
      const updatedTable = screen.getByRole("table", { name: /Knowledge documents table/i })
      expect(within(updatedTable).getByRole("button", { name: "Inspect" })).toHaveFocus()
    })

    // Query validator rejects bad source_id client-side
    await user.type(screen.getByLabelText("Filter by source identifier"), "bad;id")
    await user.click(screen.getByRole("button", { name: "Apply" }))
    expect(await screen.findByText(/source_id must be a valid safe identifier/i)).toBeInTheDocument()
    const valCheck = validateKnowledgeDocumentQueryParams({ offset: -5 })
    expect(valCheck.valid).toBe(false)
  }, 15000)

  it("renders cross-route deep links and preserves filter/returnTo context across TI, MITRE, and Phase 2 views", async () => {
    const user = userEvent.setup()

    // Mock TI + MITRE + Sigma routes for cross-link inspection
    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/threat-intelligence/providers/status")) {
        return { configured_providers: [], active_providers: [], healthy: true }
      }
      if (path.startsWith("/api/v1/threat-intelligence/sources")) {
        return {
          items: [
            {
              source_id: "src-trusted",
              name: "Trusted Internal TI",
              source_type: "stix_taxii",
              ingestion_status: "healthy",
              is_live: true,
              trust_tier: "high",
              is_untrusted_data: false,
              ioc_count: 14,
              last_successful_ingestion_at: "2026-12-06T09:00:00Z",
            },
          ],
          count: 1,
          total: 1,
          limit: 50,
          offset: 0,
          has_more: false,
        }
      }
      if (path.startsWith("/api/v1/threat-intelligence/iocs/ioc-99")) {
        return {
          ioc_id: "ioc-99",
          ioc_type: "ip",
          canonical_value: "198.51.100.99",
          source: "src-trusted",
          verdict: "malicious",
          confidence: 0.92,
          first_seen: "2026-12-01T00:00:00Z",
          last_seen: "2026-12-06T09:00:00Z",
          expires_at: "2025-01-01T00:00:00Z",
          is_expired: true,
          revoked: false,
          is_untrusted_data: false,
          is_operational_eligible: false,
          operational_status_reason: "Indicator expired per retention policy",
          evidence_summary: "Observed in verified C2 telemetry.",
          mitre_tactics: ["TA0011"],
          mitre_techniques: ["T1071.001"],
          related_knowledge_document_ids: ["doc-c2-guide"],
          external_references: [],
        }
      }
      if (path.startsWith("/api/v1/threat-intelligence/iocs")) {
        return { items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false }
      }
      if (path.startsWith("/api/v1/events/enrichments")) {
        return { items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false }
      }
      if (path.startsWith("/api/v1/mitre/")) {
        throw new ApiError(404, "Not mounted yet")
      }
      if (path.startsWith("/api/v1/detections/rules/sigma")) {
        return {
          items: [
            {
              rule_id: "sigma-ps-001",
              title: "Encoded PowerShell CommandLine",
              description: "Detects base64 command line.",
              level: "high",
              severity: 4,
              status: "stable",
              logsource: { product: "windows", category: "process_creation" },
              mitre_tactics: ["execution"],
              mitre_techniques: ["T1059.001"],
              tags: ["attack.t1059.001"],
              rule_version: "1.0.0",
              rule_hash: "sha256:" + "c".repeat(64),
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

    // 1. ThreatIntelDashboard deep-linked to ?iocId=ioc-99 with returnTo
    const { unmount } = render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <ThreatIntelDashboard
          initialUrlState={parseThreatIntelUrlState(
            new URLSearchParams("iocId=ioc-99&returnTo=%2Falerts%3FalertId%3Da-1")
          )}
        />
      </AuthProvider>
    )
    expect(await screen.findByText("Observed in verified C2 telemetry.")).toBeInTheDocument()
    const iocDetail = screen.getByRole("region", { name: /IOC and observable detail view/i })
    expect(within(iocDetail).getAllByText("198.51.100.99").length).toBeGreaterThanOrEqual(1)
    expect(within(iocDetail).getByText("Observed in verified C2 telemetry.")).toBeInTheDocument()
    expect(within(iocDetail).getAllByText("Expired").length).toBeGreaterThanOrEqual(1)
    expect(within(iocDetail).getByText("Trusted Provenance")).toBeInTheDocument()
    expect(within(iocDetail).getByText("Not Operationally Eligible")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "Back to Alerts" })).toHaveAttribute(
      "href",
      "/alerts?alertId=a-1"
    )
    expect(within(iocDetail).getByRole("link", { name: "T1071.001" })).toHaveAttribute(
      "href",
      expect.stringContaining("/mitre?techniqueId=T1071.001")
    )
    expect(
      within(iocDetail).getByRole("link", { name: "doc-c2-guide" })
    ).toHaveAttribute("href", expect.stringContaining("/knowledge?documentId=doc-c2-guide"))
    // Inspect linked source via Source Details button
    await user.click(within(iocDetail).getByRole("button", { name: "Source Details" }))
    const srcPanel = await screen.findByRole("region", {
      name: /Threat intelligence source detail view/i,
    })
    expect(within(srcPanel).getByText("Trusted Internal TI")).toBeInTheDocument()
    unmount()

    // 2. MitreExplorerDashboard deep-linked to ?techniqueId=T1059.001 while MITRE routes 404
    const mitreMount = render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <MitreExplorerDashboard
          initialUrlState={parseMitreUrlState(
            new URLSearchParams("techniqueId=T1059.001&returnTo=%2Fincidents%3FincidentId%3Dinc-7")
          )}
        />
      </AuthProvider>
    )
    expect(await screen.findByText(/HTTP 404 \(not mounted yet\)/i)).toBeInTheDocument()
    const mitreDetail = screen.getByRole("region", {
      name: /MITRE ATT&CK technique detail/i,
    })
    expect(within(mitreDetail).getByText(/Technique Deep Link: T1059\.001/)).toBeInTheDocument()
    expect(within(mitreDetail).getByRole("link", { name: "View Sigma Rule" })).toHaveAttribute(
      "href",
      expect.stringContaining("/detections?tab=sigma&rule_id=sigma-ps-001")
    )
    expect(within(mitreDetail).getByRole("link", { name: "Back to Incidents" })).toHaveAttribute(
      "href",
      "/incidents?incidentId=inc-7"
    )
    mitreMount.unmount()

    // 3. Phase 2 AlertDetailPanel, IncidentDetailPanel, DetectionResultDetailPanel, NormalizedEventView links
    const alertMock: AlertDetailResponse = {
      alert_id: "11111111-1111-4111-8111-111111111111",
      detector_id: "det-1",
      detector_type: "rule_sigma",
      detector_version: "1.0.0",
      rule_name: "Encoded PowerShell",
      rule_family: "sigma",
      rule_id: "sigma-ps-001",
      model_id: null,
      title: "PowerShell Alert",
      description: null,
      severity: 4,
      confidence: 0.9,
      status: "open",
      host: "wkst-01",
      user: "alice",
      source_ip: "10.0.1.5",
      destination_ip: "198.51.100.42",
      destination_port: 443,
      source_type: "sysmon",
      dedup_hash: "a".repeat(64),
      dedup_window_seconds: 300,
      detection_count: 1,
      first_seen: "2026-12-06T00:00:00Z",
      last_seen: "2026-12-06T00:05:00Z",
      incident_id: null,
      assigned_to: null,
      notes: null,
      latest_detection_result_id: "55555555-5555-4555-8555-555555555555",
      mitre_tactics: ["TA0002"],
      mitre_techniques: ["T1059.001"],
      explanation: null,
      metadata: {},
      created_at: "2026-12-06T00:00:01Z",
      updated_at: "2026-12-06T00:05:01Z",
      evidence_summary: [
        {
          field: "process.command_line",
          value: "powershell -enc SQBFAFgA",
          indicator: "powershell -enc SQBFAFgA",
        },
      ],
      linked_detection_result_ids: ["55555555-5555-4555-8555-555555555555"],
      status_history_count: 0,
    }
    const alertRender = render(
      <AlertDetailPanel alert={alertMock} isLoading={false} error={null} onBack={jest.fn()} />
    )
    expect(screen.getByRole("link", { name: "T1059.001" })).toHaveAttribute(
      "href",
      "/mitre?techniqueId=T1059.001&returnTo=%2Falerts%3FalertId%3D11111111-1111-4111-8111-111111111111"
    )
    expect(screen.getByRole("link", { name: "TI Lookup: 198.51.100.42" })).toHaveAttribute(
      "href",
      expect.stringContaining("/threat-intelligence?ioc_type=ip")
    )
    expect(document.body.innerHTML).not.toContain("EncodedCommand")
    expect(screen.queryByRole("link", { name: /powershell/i })).not.toBeInTheDocument()
    alertRender.unmount()

    // Verify DetectionResultDetailPanel never puts raw command-line matched_indicators in URLs
    const resultMock: DetectionResult = {
      detection_id: "det-res-1",
      created_at: "2026-12-06T00:00:01Z",
      source_event_id: "22222222-2222-4222-8222-222222222222",
      source_event_ref: {
        event_id: "22222222-2222-4222-8222-222222222222",
        timestamp: "2026-12-06T00:00:00Z",
        host: "wkst-01",
        event_type: "process.create",
      },
      detector_type: "rule_sigma",
      detector_id: "sigma-ps-001",
      detector_version: "1.0.0",
      severity: 4,
      confidence: 0.9,
      explanation: "Matched PowerShell rule",
      matched_indicators: ["powershell.exe -EncodedCommand AAAA", "198.51.100.77"],
      evidence: [],
      mitre_tactics: ["TA0002"],
      mitre_techniques: ["T1059.001"],
      rule_metadata: null,
      feature_snapshot: null,
    }
    const detResultRender = render(
      <DetectionResultDetailPanel
        result={resultMock}
        isLoading={false}
        error={null}
        onBack={jest.fn()}
      />
    )
    expect(screen.getByRole("link", { name: "198.51.100.77" })).toHaveAttribute(
      "href",
      "/threat-intelligence?ioc_type=ip&mitre_technique=T1059.001&search=198.51.100.77&returnTo=%2Fdetections%3Ftab%3Dresults%26resultId%3Ddet-res-1"
    )
    expect(
      screen.queryByRole("link", { name: /EncodedCommand/i })
    ).not.toBeInTheDocument()
    detResultRender.unmount()

    // Verify Sidebar contains Knowledge Base link
    render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <Sidebar />
      </AuthProvider>
    )
    expect(screen.getByRole("link", { name: "Knowledge Base" })).toHaveAttribute(
      "href",
      "/knowledge"
    )
  }, 15000)

  it("supports Event enrichment TI links, Incident detail links, and builds validated href helpers", () => {
    const enrichment: EventEnrichmentContext = {
      status: "enriched",
      observables: [{ observable: "203.0.113.88", observable_type: "ip" }],
    }
    const enrichView = render(<EnrichmentContextPanel enrichment={enrichment} enrichmentStatus="enriched" />)
    expect(screen.getByRole("link", { name: "Lookup in TI" })).toHaveAttribute(
      "href",
      "/threat-intelligence?ioc_type=ip&search=203.0.113.88&returnTo=%2Fevents"
    )
    enrichView.unmount()

    const incident: IncidentDetailResponse = {
      incident_id: "33333333-3333-4333-8333-333333333333",
      title: "Incident Title",
      description: null,
      summary: null,
      rule_family: "sigma",
      primary_host: "wkst-01",
      affected_hosts: [],
      affected_users: [],
      severity: 3,
      status: "investigating",
      alert_count: 1,
      alert_ids: [],
      event_ids: [],
      mitre_tactics: ["TA0002"],
      mitre_techniques: ["T1059"],
      first_seen: "2026-12-06T00:00:00Z",
      last_seen: "2026-12-06T00:00:00Z",
      grouping_window_seconds: 900,
      assigned_to: null,
      notes: null,
      llm_triage_summary: null,
      llm_recommended_actions: [],
      timeline: [],
      closed_at: null,
      created_at: "2026-12-06T00:00:00Z",
      updated_at: "2026-12-06T00:00:00Z",
      linked_alert_ids: [],
      alerts: [],
      linked_events: [],
    }
    const incView = render(
      <IncidentDetailPanel incident={incident} isLoading={false} error={null} onBack={jest.fn()} />
    )
    expect(screen.getByRole("link", { name: "T1059" })).toHaveAttribute(
      "href",
      expect.stringContaining("/mitre?techniqueId=T1059")
    )
    expect(screen.getByRole("link", { name: "Related Knowledge Docs" })).toHaveAttribute(
      "href",
      expect.stringContaining("/knowledge?mitre_technique=T1059")
    )
    incView.unmount()

    const normalizedEv: NormalizedSecurityEvent = {
      event_id: "22222222-2222-4222-8222-222222222222",
      ingestion_id: "ing-ev-1",
      timestamp: "2026-12-06T00:00:00Z",
      source: "sysmon",
      event_category: "network",
      event_type: "network.connect",
      host: "wkst-01",
      source_ip: "198.51.100.12",
      metadata: { mitre_techniques: ["T1059.001"] },
    }
    render(<NormalizedEventView normalizedEvent={normalizedEv} />)
    expect(screen.getByRole("link", { name: "TI Lookup: 198.51.100.12" })).toHaveAttribute(
      "href",
      expect.stringContaining("/threat-intelligence?ioc_type=ip&search=198.51.100.12")
    )
    expect(screen.getByRole("link", { name: "MITRE T1059.001" })).toHaveAttribute(
      "href",
      expect.stringContaining("/mitre?techniqueId=T1059.001")
    )

    expect(buildKnowledgeHref({ domain: "vendor_advisory", documentId: "doc-1" })).toBe(
      "/knowledge?documentId=doc-1&domain=vendor_advisory"
    )
    expect(buildMitreHref({ techniqueId: "T1059.001", tactic: "TA0002" })).toBe(
      "/mitre?techniqueId=T1059.001&tactic=TA0002"
    )
    expect(buildDetectionsHref({ tab: "sigma", ruleId: "sigma-ps-001" })).toBe(
      "/detections?tab=sigma&rule_id=sigma-ps-001"
    )
    expect(buildThreatIntelHref({ search: "bad\x00value" })).toBe("/threat-intelligence")
  })

  it("renders Knowledge 403/500/empty states, Qdrant mismatch diagnostics, and Sigma MITRE cross-links", async () => {
    // Healthy Qdrant mismatch overview + empty documents list + Sigma MITRE links
    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/knowledge/status")) {
        return {
          state: "mismatch",
          diagnostic_code: "qdrant_dim_mismatch",
          rag_enabled: true,
          collection_names: ["autosoc_knowledge_v1"],
          collection_count: 1,
          collections: [
            {
              state: "mismatch",
              diagnostic_code: "qdrant_dim_mismatch",
              rag_enabled: true,
              collection_name: "autosoc_knowledge_v1",
              exists: true,
              expected_vector_size: 1536,
              expected_distance: "cosine",
              actual_vector_size: 768,
              actual_distance: "cosine",
              points_count: 120,
              collection_version: "v1",
              message: "Vector dimension mismatch detected.",
            },
          ],
          message: "Qdrant vector configuration mismatch.",
        }
      }
      if (path.startsWith("/api/v1/knowledge/documents")) {
        return { items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false }
      }
      if (path.startsWith("/api/v1/detections/rules/sigma/status")) {
        return {
          status: "ready",
          runtime_enabled: true,
          engine_available: true,
          catalog_available: true,
          loaded_rules: 1,
        }
      }
      if (path.startsWith("/api/v1/detections/rules/sigma")) {
        return {
          items: [
            {
              rule_id: "sigma-ps-001",
              title: "Encoded PowerShell Rule",
              description: "Detects powershell -enc.",
              level: "high",
              severity: 4,
              status: "stable",
              logsource: { product: "windows", category: "process_creation" },
              mitre_tactics: ["execution"],
              mitre_techniques: ["T1059.001"],
              tags: ["attack.execution"],
              rule_version: "1.0.0",
              rule_hash: "sha256:" + "d".repeat(64),
            },
          ],
          count: 1,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
          runtime_enabled: true,
          engine_available: true,
          catalog_available: true,
        }
      }
      throw new ApiError(404, "Not found")
    })

    const kbView = render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <KnowledgeExplorerDashboard />
      </AuthProvider>
    )
    expect(await screen.findByText(/State: mismatch/)).toBeInTheDocument()
    expect(screen.getByText("autosoc_knowledge_v1")).toBeInTheDocument()
    expect(screen.getByText("No knowledge documents matched")).toBeInTheDocument()
    kbView.unmount()

    // 403 access denied & 500 server error isolation
    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/knowledge/status")) {
        throw new ApiError(403, "Forbidden", undefined, "cid-403", "resource")
      }
      if (path.startsWith("/api/v1/knowledge/documents")) {
        throw new ApiError(500, "Server crash", undefined, "cid-500", "resource")
      }
      throw new ApiError(404, "Not found")
    })
    const errView = render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <KnowledgeExplorerDashboard />
      </AuthProvider>
    )
    expect(
      await screen.findByText("Access denied viewing knowledge store diagnostics")
    ).toBeInTheDocument()
    expect(await screen.findByText("Unable to load knowledge documents")).toBeInTheDocument()
    errView.unmount()
  })

  it("renders SigmaCatalogPanel MITRE links and Knowledge Docs cross-link", async () => {
    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/detections/rules/sigma/status")) {
        return {
          status: "ready",
          runtime_enabled: true,
          engine_available: true,
          catalog_available: true,
          loaded_rules: 1,
        }
      }
      if (path.startsWith("/api/v1/detections/rules/sigma")) {
        return {
          items: [
            {
              rule_id: "sigma-ps-001",
              title: "Encoded PowerShell Rule",
              description: "Detects powershell -enc.",
              level: "high",
              severity: 4,
              status: "stable",
              logsource: { product: "windows", category: "process_creation" },
              mitre_tactics: ["execution"],
              mitre_techniques: ["T1059.001"],
              tags: ["attack.execution"],
              rule_version: "1.0.0",
              rule_hash: "sha256:" + "d".repeat(64),
            },
          ],
          count: 1,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
          runtime_enabled: true,
          engine_available: true,
          catalog_available: true,
        }
      }
      throw new ApiError(404, "Not found")
    })

    render(<SigmaCatalogPanel initialRuleId="sigma-ps-001" />)
    expect(await screen.findByRole("link", { name: "T1059.001" })).toHaveAttribute(
      "href",
      "/mitre?techniqueId=T1059.001&returnTo=%2Fdetections%3Ftab%3Dsigma%26rule_id%3Dsigma-ps-001"
    )
    expect(screen.getByRole("link", { name: "Knowledge Docs" })).toHaveAttribute(
      "href",
      expect.stringContaining("/knowledge?mitre_technique=T1059.001")
    )
  })
})
