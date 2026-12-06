import React from "react"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AuthProvider } from "@/features/auth"
import { ThreatIntelDashboard } from "@/features/threat-intelligence"
import { MitreExplorerDashboard } from "@/features/mitre"
import {
  ApiClient,
  ApiError,
  buildEventEnrichmentsQueryString,
  buildMitreTechniquesQueryString,
  buildThreatIntelIocsQueryString,
  clearAuthAccessToken,
  normalizeMitreTacticRecord,
  normalizeMitreTechniqueRecord,
  normalizeThreatIntelIocRecord,
  normalizeThreatIntelSourceRecord,
  queryEventEnrichments,
  queryMitreTacticsProvisional,
  queryMitreTechniquesProvisional,
  queryThreatIntelIocsProvisional,
  queryThreatIntelSourcesProvisional,
  validateSafeExternalHttpUrl,
} from "@/lib/api"

jest.mock("next/navigation", () => ({
  usePathname: () => "/threat-intelligence",
  useSearchParams: () => new URLSearchParams(""),
  useRouter: () => ({ push: jest.fn(), replace: jest.fn() }),
}))

const AUTH_ANALYST = {
  user_id: "00000000-0000-4000-8000-000000000010",
  username: "alice.analyst",
  email: "alice@autosoc.local",
  role: "analyst" as const,
  is_active: true,
}

describe("Day 50-51 Phase 3 Threat Intelligence & MITRE ATT&CK Contracts & UI (Mocked API)", () => {
  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("validates external reference URLs strictly and blocks dangerous schemes", () => {
    expect(validateSafeExternalHttpUrl("https://attack.mitre.org/techniques/T1059/001/")).toBe(
      "https://attack.mitre.org/techniques/T1059/001/"
    )
    expect(validateSafeExternalHttpUrl("http://intel.example.org/ioc/1")).toBe(
      "http://intel.example.org/ioc/1"
    )
    expect(validateSafeExternalHttpUrl("javascript:alert(1)")).toBeNull()
    expect(validateSafeExternalHttpUrl("data:text/html,<script>alert(1)</script>")).toBeNull()
    expect(validateSafeExternalHttpUrl("vbscript:msgbox(1)")).toBeNull()
    expect(validateSafeExternalHttpUrl("file:///etc/passwd")).toBeNull()
    expect(validateSafeExternalHttpUrl("https://user:secret@evil.example/path")).toBeNull()
    expect(validateSafeExternalHttpUrl("https://evil.example/\x00bad")).toBeNull()
  })

  it("enforces safe normalizers without inventing counts, scores, or unsafe URLs", () => {
    const validSource = normalizeThreatIntelSourceRecord({
      source_id: "abusech-urlhaus",
      name: "Abuse.ch URLhaus",
      source_type: "url_feed",
      ingestion_status: "synced",
      is_live: false,
      is_mock: true,
      validation_failure_count: 1,
      validation_errors: ["Skipped malformed row api_key=supersecret123"],
      source_url: "https://urlhaus.abuse.ch/api/",
    })
    expect(validSource).not.toBeNull()
    expect(validSource?.ioc_count).toBeNull()
    expect(validSource?.last_successful_ingestion_at).toBeNull()
    expect(validSource?.validation_errors?.[0]).not.toContain("supersecret123")
    expect(validSource?.validation_errors?.[0]).toContain("[REDACTED]")

    expect(
      normalizeThreatIntelSourceRecord({
        source_id: "bad-bool",
        name: "Bad",
        source_type: "ip",
        ingestion_status: "synced",
        ioc_count: true,
      })
    ).toBeNull()

    const unknownConfidenceStripped = normalizeThreatIntelIocRecord({
      ioc_id: "ioc-1",
      ioc_type: "ip",
      canonical_value: "198.51.100.42",
      source: "otx",
      verdict: "unknown",
      confidence: 0.99,
    })
    expect(unknownConfidenceStripped?.confidence).toBeNull()

    expect(
      normalizeThreatIntelIocRecord({
        ioc_id: "ioc-bad-conf",
        ioc_type: "ip",
        canonical_value: "198.51.100.42",
        source: "otx",
        verdict: "malicious",
        confidence: 1.5,
      })
    ).toBeNull()

    expect(
      normalizeThreatIntelIocRecord({
        ioc_id: "ioc-raw-leak",
        ioc_type: "domain",
        canonical_value: "evil.example",
        source: "otx",
        raw_payload: "<xml/>",
      })
    ).toBeNull()

    const tech = normalizeMitreTechniqueRecord({
      technique_id: "T1059",
      sub_technique_id: "T1059.001",
      name: "PowerShell",
      tactics: ["execution"],
      source_version: "ATT&CK v15.1",
      description: "<script>alert('xss')</script> Adversaries may abuse PowerShell.",
      external_references: [
        { source_name: "mitre-attack", external_id: "T1059.001", url: "https://attack.mitre.org/techniques/T1059/001/" },
        { source_name: "evil-ref", url: "javascript:alert(1)" },
      ],
      related_iocs: [
        { ioc_type: "domain", canonical_value: "c2.example", source: "otx", confidence: 0.9 },
      ],
    })
    expect(tech?.external_references[0]?.url).toBe("https://attack.mitre.org/techniques/T1059/001/")
    expect(tech?.external_references[1]?.url).toBeNull()
    expect(tech?.related_iocs).toHaveLength(1)
    expect(normalizeMitreTacticRecord({ tactic_id: "TA0002", name: "Execution" })).not.toBeNull()
  })

  it("handles 404 pending endpoints, preserves 401/403 errors, and rejects malformed envelopes", async () => {
    expect(
      buildEventEnrichmentsQueryString({ limit: 500, enrichment_status: "enriched", sort_order: "desc" })
    ).toContain("limit=100")
    expect(
      buildThreatIntelIocsQueryString({ ioc_type: "IP", verdict: "malicious", sort_by: "last_seen" })
    ).toContain("ioc_type=ip")
    expect(
      buildMitreTechniquesQueryString({ tactic: "Execution", search: "T1059.001" })
    ).toContain("tactic=execution")

    jest
      .spyOn(ApiClient, "get")
      .mockRejectedValueOnce(new ApiError(404, "Not found"))
      .mockRejectedValueOnce(new ApiError(404, "Not found"))
      .mockRejectedValueOnce(new ApiError(501, "Not implemented"))
      .mockRejectedValueOnce(new ApiError(404, "Not found"))
      .mockRejectedValueOnce(new ApiError(403, "Forbidden", undefined, "req-403-ti"))
      .mockResolvedValueOnce({ items: "not-an-array" })
      .mockResolvedValueOnce({ not_items: [] })

    expect((await queryThreatIntelSourcesProvisional()).supported).toBe(false)
    expect((await queryThreatIntelIocsProvisional()).supported).toBe(false)
    expect((await queryMitreTacticsProvisional()).supported).toBe(false)
    expect((await queryMitreTechniquesProvisional()).supported).toBe(false)

    await expect(queryThreatIntelIocsProvisional()).rejects.toThrow(/Forbidden/)
    await expect(queryThreatIntelSourcesProvisional()).rejects.toThrow(/Malformed response/)
    await expect(queryEventEnrichments()).rejects.toThrow(/Malformed response/)
  })

  it("renders ThreatIntelDashboard with loading/empty/source/IOC list/detail, XSS safety, URL validation, and Escape back nav", async () => {
    const user = userEvent.setup()

    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/events/threat-intelligence/providers")) {
        return {
          ti_enabled: false,
          providers: [
            {
              provider_id: "mock-ti",
              provider_name: "Mock Fixture TI Provider",
              enabled: true,
              status: "healthy",
              is_mock: true,
              is_live: false,
              last_success_at: "2026-12-06T12:00:00Z",
            },
          ],
          generated_at: "2026-12-06T12:05:00Z",
        }
      }
      if (path.startsWith("/api/v1/threat-intelligence/sources")) {
        return {
          items: [
            {
              source_id: "feed-urlhaus",
              name: "URLhaus Community Feed",
              source_type: "csv_feed",
              ingestion_status: "degraded",
              is_live: true,
              validation_failure_count: 2,
              validation_errors: ["Row 4 invalid URL host"],
              source_url: "https://urlhaus.abuse.ch/",
            },
          ],
          count: 1,
          total: 1,
          limit: 50,
          offset: 0,
          has_more: false,
        }
      }
      if (path === "/api/v1/threat-intelligence/iocs/ioc-xss-1") {
        return {
          ioc_id: "ioc-xss-1",
          ioc_type: "domain",
          canonical_value: "c2-malicious.example",
          original_value: "C2-Malicious.Example",
          source: "AlienVault OTX",
          source_provenance: "Pulse #42 <img src=x onerror=alert(1)>",
          verdict: "malicious",
          confidence: 0.92,
          first_seen: "2026-12-05T10:00:00Z",
          last_seen: "2026-12-06T11:30:00Z",
          mitre_tactics: ["TA0011"],
          mitre_techniques: ["T1071.001"],
          tags: ["c2", "phishing"],
          description: "<script>window.__xss=1</script>Observed command-and-control beacon domain.",
          external_references: [
            {
              source_name: "OTX Pulse",
              reference_id: "pulse-42",
              reference_url: "https://otx.alienvault.com/pulse/42",
            },
            {
              source_name: "Evil Script Link",
              reference_id: "bad-1",
              reference_url: "javascript:alert(document.cookie)",
            },
          ],
        }
      }
      if (path.startsWith("/api/v1/threat-intelligence/iocs")) {
        return {
          items: [
            {
              ioc_id: "ioc-xss-1",
              ioc_type: "domain",
              canonical_value: "c2-malicious.example",
              source: "AlienVault OTX",
              verdict: "malicious",
              confidence: 0.92,
              first_seen: "2026-12-05T10:00:00Z",
              last_seen: "2026-12-06T11:30:00Z",
              mitre_techniques: ["T1071.001"],
              description: "<script>window.__xss=1</script>Observed command-and-control beacon domain.",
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
        return {
          items: [
            {
              enrichment_id: "enr-1",
              event_id: "22222222-2222-4222-8222-222222222222",
              ingestion_id: "11111111-1111-4111-8111-111111111111",
              provider: "deterministic_offline",
              provider_version: "1.0.0",
              enrichment_status: "enriched",
              live_lookup_performed: false,
              observable_count: 1,
              observables: [
                {
                  observable_type: "ip",
                  normalized_value: "203.0.113.10",
                  original_value: "203.0.113.10",
                  classification: "public_routable",
                  verdict: "unknown",
                  confidence: null,
                  provenance: {
                    source_event_id: "22222222-2222-4222-8222-222222222222",
                    ingestion_id: "11111111-1111-4111-8111-111111111111",
                    source_fields: ["destination_ip"],
                    provider: "deterministic_offline",
                    provider_version: "1.0.0",
                    method: "ip_classifier",
                    evidence: "Public IPv4 address",
                  },
                },
              ],
              warnings: [],
              errors: [],
              attempt_count: 1,
              created_at: "2026-12-06T09:00:00Z",
              updated_at: "2026-12-06T09:00:00Z",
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

    const { container } = render(
      <AuthProvider initialUser={AUTH_ANALYST} initialStatus="authenticated" skipInitialCheck>
        <ThreatIntelDashboard />
      </AuthProvider>
    )

    expect(await screen.findByText("URLhaus Community Feed")).toBeInTheDocument()
    // Source omitted ioc_count & last_successful_ingestion_at -> never fabricated
    expect(screen.getByText("Not supplied")).toBeInTheDocument()
    expect(screen.getByText("Not reported")).toBeInTheDocument()
    expect(screen.getByText(/Failures: 2/)).toBeInTheDocument()

    // Ensure no unauthorized feed ingestion trigger button exists
    expect(screen.queryByRole("button", { name: /ingest|sync feed/i })).not.toBeInTheDocument()

    // Verify IOC row and persisted observable row both appear cleanly
    expect(screen.getByText("c2-malicious.example")).toBeInTheDocument()
    expect(screen.getByText("203.0.113.10")).toBeInTheDocument()

    const iocTable = screen.getByRole("table", { name: /Threat intelligence IOC list/i })
    await user.click(within(iocTable).getByRole("button", { name: "Inspect" }))

    await waitFor(() => {
      expect(screen.getByRole("region", { name: /IOC and observable detail view/i })).toBeInTheDocument()
    })

    // XSS payload must render as text only (zero <script> or <img> nodes)
    expect(container.querySelector("script")).toBeNull()
    expect(container.querySelector("img")).toBeNull()
    expect(screen.getByText(/<script>window\.__xss=1<\/script>/)).toBeInTheDocument()
    expect(screen.getByText("92%")).toBeInTheDocument()

    // Safe https link rendered, dangerous javascript: link blocked from anchor creation
    const validLink = screen.getByRole("link", { name: /https:\/\/otx\.alienvault\.com\/pulse\/42/i })
    expect(validLink).toHaveAttribute("rel", "noopener noreferrer")
    expect(screen.queryByRole("link", { name: /javascript:/i })).not.toBeInTheDocument()

    // Escape closes detail panel cleanly
    await user.keyboard("{Escape}")
    await waitFor(() => {
      expect(screen.getByRole("table", { name: /Threat intelligence IOC list/i })).toBeInTheDocument()
    })
  })

  it("honestly shows loading, 404 pending states, plus 401 and 403 API errors cleanly on ThreatIntelDashboard", async () => {
    let resolveProviders!: (value: unknown) => void
    jest.spyOn(ApiClient, "get").mockImplementation((path: string) => {
      if (path.startsWith("/api/v1/events/threat-intelligence/providers")) {
        return new Promise((resolve) => {
          resolveProviders = resolve
        })
      }
      if (path.startsWith("/api/v1/threat-intelligence/sources")) {
        return Promise.reject(new ApiError(404, "Not found"))
      }
      if (path.startsWith("/api/v1/threat-intelligence/iocs")) {
        return Promise.reject(new ApiError(403, "Forbidden", undefined, "req-403-iocs"))
      }
      if (path.startsWith("/api/v1/events/enrichments")) {
        return Promise.resolve({ items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false })
      }
      return Promise.reject(new ApiError(404, "Not found"))
    })

    const { unmount } = render(
      <AuthProvider initialUser={AUTH_ANALYST} initialStatus="authenticated" skipInitialCheck>
        <ThreatIntelDashboard />
      </AuthProvider>
    )

    expect(screen.getByText(/Loading knowledge source status/i)).toBeInTheDocument()
    expect(screen.getByText(/Loading IOC repository/i)).toBeInTheDocument()

    expect(
      await screen.findByText(/Dedicated Knowledge Source API Not Mounted Yet \(HTTP 404\)/i)
    ).toBeInTheDocument()
    expect(await screen.findByText(/Access denied viewing IOC repository/i)).toBeInTheDocument()
    expect(screen.getByText(/req-403-iocs/)).toBeInTheDocument()
    expect(await screen.findByText(/No persisted event observables found/i)).toBeInTheDocument()

    resolveProviders({ ti_enabled: false, providers: [], generated_at: "2026-12-06T12:00:00Z" })
    await waitFor(() => {
      expect(screen.queryByText(/Checking threat intelligence/i)).not.toBeInTheDocument()
    })
    unmount()

    jest.restoreAllMocks()
    jest.spyOn(ApiClient, "get").mockRejectedValue(
      new ApiError(401, "Authentication required", undefined, "req-401-ti")
    )

    render(
      <AuthProvider initialStatus="unauthenticated" skipInitialCheck>
        <ThreatIntelDashboard />
      </AuthProvider>
    )

    expect(await screen.findByText(/Authentication required for IOC explorer/i)).toBeInTheDocument()
  })

  it("renders MitreExplorerDashboard tactic navigation, sub-technique detail, safe references, and Sigma pending fallback", async () => {
    const user = userEvent.setup()

    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/mitre/tactics")) {
        return {
          source_version: "v15.1",
          total: 2,
          items: [
            { tactic_id: "TA0002", short_name: "execution", name: "Execution", technique_count: 1 },
            { tactic_id: "TA0011", short_name: "command-and-control", name: "Command and Control", technique_count: 1 },
          ],
        }
      }
      if (path.startsWith("/api/v1/mitre/techniques")) {
        return {
          source_version: "v15.1",
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
          items: [
            {
              technique_id: "T1059",
              sub_technique_id: "T1059.001",
              parent_technique_id: "T1059",
              is_subtechnique: true,
              name: "PowerShell",
              description: "<img src=x onerror=alert(1)>Adversaries may abuse PowerShell commands.",
              tactics: ["execution"],
              source_version: "v15.1",
              external_references: [
                {
                  source_name: "MITRE ATT&CK",
                  external_id: "T1059.001",
                  url: "https://attack.mitre.org/techniques/T1059/001/",
                },
                {
                  source_name: "Blocked Data Link",
                  url: "data:text/html,xss",
                },
              ],
              related_iocs: [
                {
                  ioc_id: "ioc-ps-1",
                  ioc_type: "domain",
                  canonical_value: "ps-dropper.example",
                  source: "ThreatFox",
                  confidence: 0.85,
                },
              ],
            },
          ],
        }
      }
      if (path.startsWith("/api/v1/detections/rules/sigma")) {
        return {
          items: [
            {
              rule_id: "6d4a8e21-8f2c-4a6b-9d1e-0a1b2c3d1001",
              title: "Encoded PowerShell Execution",
              description: "Detects base64 encoded PowerShell.",
              status: "experimental",
              level: "high",
              severity: 4,
              logsource: { product: "windows", category: "process_creation" },
              target_event_types: ["process.create"],
              mitre_tactics: ["execution"],
              mitre_techniques: ["T1059.001"],
              tags: ["attack.execution"],
              rule_version: "1.0.0",
              rule_hash: "sha256:" + "a".repeat(64),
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

    const { container } = render(
      <AuthProvider initialUser={AUTH_ANALYST} initialStatus="authenticated" skipInitialCheck>
        <MitreExplorerDashboard />
      </AuthProvider>
    )

    const tacticGroup = await screen.findByRole("group", { name: /MITRE ATT&CK tactic navigation/i })
    const execButton = within(tacticGroup).getByRole("button", { name: /Execution/i })
    expect(execButton).toHaveAttribute("aria-pressed", "false")
    await user.click(execButton)
    expect(execButton).toHaveAttribute("aria-pressed", "true")

    const techTable = await screen.findByRole("table", { name: /MITRE ATT&CK techniques table/i })
    await user.click(within(techTable).getByRole("button", { name: "Inspect" }))

    const detailRegion = await screen.findByRole("region", { name: /MITRE ATT&CK technique detail/i })
    expect(detailRegion).toBeInTheDocument()
    expect(container.querySelector("img")).toBeNull()
    expect(screen.getByText("Sub-technique: T1059.001")).toBeInTheDocument()
    expect(screen.getByText("Source Version: v15.1")).toBeInTheDocument()
    expect(screen.getByText("ps-dropper.example")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /https:\/\/attack\.mitre\.org\/techniques\/T1059\/001\//i })).toBeInTheDocument()
    expect(screen.getByText(/\[Blocked unsafe reference URL\]/)).toBeInTheDocument()

    await user.keyboard("{Escape}")
    await waitFor(() => {
      expect(screen.getByRole("table", { name: /MITRE ATT&CK techniques table/i })).toBeInTheDocument()
    })
  })

  it("shows honest pending state when /api/v1/mitre/* returns 404 while rendering curated Sigma tags, and surfaces 503 errors", async () => {
    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/mitre/tactics") || path.startsWith("/api/v1/mitre/techniques")) {
        throw new ApiError(404, "Not found")
      }
      if (path.startsWith("/api/v1/detections/rules/sigma")) {
        throw new ApiError(503, "Database unavailable", undefined, "req-503-sigma")
      }
      throw new ApiError(404, "Not found")
    })

    render(
      <AuthProvider initialStatus="unmounted" skipInitialCheck>
        <MitreExplorerDashboard />
      </AuthProvider>
    )

    expect(
      await screen.findByText(/Dedicated MITRE Knowledge API Not Mounted Yet \(HTTP 404\)/i)
    ).toBeInTheDocument()
    expect(await screen.findByText(/Unable to load Sigma ATT&CK coverage/i)).toBeInTheDocument()
    expect(screen.getByText(/req-503-sigma/)).toBeInTheDocument()
  })

  it("reconciles canonical backend DTOs (shortname, subtechnique_id, related_mitre_techniques) and legacy hash -> file_hash mapping", () => {
    // Legacy `"hash"` mapped canonically to `"file_hash"` (SH-04)
    expect(buildThreatIntelIocsQueryString({ ioc_type: "hash", verdict: "malicious" })).toContain(
      "ioc_type=file_hash"
    )

    const backendIoc = normalizeThreatIntelIocRecord({
      ioc_id: "ioc_abc123",
      ioc_type: "hash",
      canonical_value: "sha256:" + "a".repeat(64),
      original_values: ["SHA256:" + "A".repeat(64)],
      source_id: "autosoc_synthetic_ioc_fixture",
      source_ids: ["autosoc_synthetic_ioc_fixture", "misp_json_feed"],
      verdict: "malicious",
      confidence: 0.9,
      severity: 4,
      related_mitre_techniques: ["T1003.001"],
      related_mitre_tactics: ["TA0006"],
      tags: ["lsass_dumper"],
      first_seen: "2026-12-01T00:00:00.000Z",
      last_seen: "2026-12-05T20:00:00.000Z",
      is_expired: false,
      is_private_or_reserved: false,
      reserved_guard_applied: false,
      is_untrusted_data: true,
      provenance: [
        {
          source_id: "autosoc_synthetic_ioc_fixture",
          source_name: "AutoSOC Synthetic TI Fixture",
          reference_url: "https://attack.mitre.org/techniques/T1003/001/",
          ingested_at: "2026-12-06T00:00:00.000Z",
          evidence_hash: "sha256:" + "b".repeat(64),
        },
      ],
    })
    expect(backendIoc).not.toBeNull()
    expect(backendIoc?.ioc_type).toBe("file_hash")
    expect(backendIoc?.source).toBe("autosoc_synthetic_ioc_fixture")
    expect(backendIoc?.mitre_techniques).toEqual(["T1003.001"])
    expect(backendIoc?.mitre_tactics).toEqual(["TA0006"])
    expect(backendIoc?.external_references[0]?.reference_url).toBe(
      "https://attack.mitre.org/techniques/T1003/001/"
    )

    // Backend ThreatIntelSourceStatusDTO aligns seamlessly
    const backendSrc = normalizeThreatIntelSourceRecord({
      source_id: "autosoc_synthetic_ioc_fixture",
      source_name: "AutoSOC Synthetic Threat-Intel IOC Fixture Corpus",
      source_category: "ioc_feed",
      trust_tier: "high_controlled_fixture",
      operational_status: "ready_fixture",
      configured_by_default: true,
      live_network_required: false,
      last_ingested_at: "2026-12-06T00:00:00.000Z",
      records_ingested: 5,
      records_rejected: 0,
    })
    expect(backendSrc?.ingestion_status).toBe("healthy")
    expect(backendSrc?.ioc_count).toBe(5)
    expect(backendSrc?.is_mock).toBe(true)

    // Backend MitreTacticDisplayDTO & MitreTechniqueDisplayDTO (`shortname` & `subtechnique_id`)
    const backendTactic = normalizeMitreTacticRecord({
      tactic_id: "TA0002",
      shortname: "execution",
      name: "Execution",
      technique_count: 7,
      external_reference: "https://attack.mitre.org/tactics/TA0002/",
      source_version: "16.1",
    })
    expect(backendTactic?.short_name).toBe("execution")
    expect(backendTactic?.shortname).toBe("execution")
    expect(backendTactic?.external_references[0]?.url).toBe(
      "https://attack.mitre.org/tactics/TA0002/"
    )

    const backendTech = normalizeMitreTechniqueRecord({
      technique_id: "T1059.001",
      parent_technique_id: "T1059",
      subtechnique_id: "T1059.001",
      is_subtechnique: true,
      name: "PowerShell",
      tactics: ["TA0002"],
      external_reference: "https://attack.mitre.org/techniques/T1059/001/",
      source_version: "16.1",
      related_iocs: [
        { ioc_type: "hash", canonical_value: "sha256:" + "c".repeat(64), confidence: 0.88 },
      ],
    })
    expect(backendTech?.sub_technique_id).toBe("T1059.001")
    expect(backendTech?.subtechnique_id).toBe("T1059.001")
    expect(backendTech?.related_iocs[0]?.ioc_type).toBe("file_hash")
  })
})
