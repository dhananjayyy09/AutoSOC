import React from "react"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AuthProvider } from "@/features/auth"
import { KnowledgeExplorerDashboard } from "@/features/knowledge"
import { MitreExplorerDashboard } from "@/features/mitre"
import { ThreatIntelDashboard } from "@/features/threat-intelligence"
import {
  ApiClient,
  ApiError,
  KNOWLEDGE_DOCUMENTS_ENDPOINT,
  MITRE_TECHNIQUES_ENDPOINT,
  THREAT_INTEL_IOCS_ENDPOINT,
  THREAT_INTEL_SOURCES_ENDPOINT,
  VALID_KNOWLEDGE_DOC_SORT_FIELDS,
  buildKnowledgeDocumentsQueryString,
  clearAuthAccessToken,
  fetchMitreTechniqueByIdProvisional,
  hasUnsafeControlChars,
  normalizeKnowledgeDocumentRecord,
  normalizeMitreTechniqueRecord,
  normalizeThreatIntelIocRecord,
  queryThreatIntelSourcesProvisional,
  validateKnowledgeDocumentQueryParams,
  validateMitreTechniqueQueryParams,
  validateThreatIntelIocQueryParams,
} from "@/lib/api"
import {
  buildKnowledgeHref,
  buildMitreHref,
  buildThreatIntelHref,
  parseKnowledgeUrlState,
  parseMitreUrlState,
  parseThreatIntelUrlState,
} from "@/navigation/phase3-navigation"

jest.mock("next/navigation", () => ({
  usePathname: () => "/threat-intelligence",
  useSearchParams: () => new URLSearchParams(""),
  useRouter: () => ({ push: jest.fn(), replace: jest.fn() }),
}))

const ANALYST_USER = {
  user_id: "00000000-0000-4000-8000-000000000056",
  username: "analyst.day56",
  email: "analyst56@autosoc.local",
  role: "analyst" as const,
  is_active: true,
}

describe("Day 56 Week 8 Central Integration Reconciliation & Adversarial Hardening (Mocked API)", () => {
  afterEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("reconciles Knowledge sort allowlist (`collected_at`, `ingested_at`, `title`, `domain`, `total_chunks`) and query validation", () => {
    expect(VALID_KNOWLEDGE_DOC_SORT_FIELDS.has("collected_at")).toBe(true)
    expect(VALID_KNOWLEDGE_DOC_SORT_FIELDS.has("ingested_at")).toBe(true)
    expect(VALID_KNOWLEDGE_DOC_SORT_FIELDS.has("title")).toBe(true)
    expect(VALID_KNOWLEDGE_DOC_SORT_FIELDS.has("domain")).toBe(true)
    expect(VALID_KNOWLEDGE_DOC_SORT_FIELDS.has("total_chunks")).toBe(true)
    expect(VALID_KNOWLEDGE_DOC_SORT_FIELDS.has("raw_payload")).toBe(false)

    const valid = validateKnowledgeDocumentQueryParams({
      sort_by: "domain",
      sort_order: "asc",
      exclude_untrusted: true,
      limit: 25,
      offset: 5,
    })
    expect(valid.valid).toBe(true)
    expect(valid.sanitized.sort_by).toBe("domain")
    expect(valid.sanitized.sort_order).toBe("asc")
    expect(valid.sanitized.exclude_untrusted).toBe(true)

    const validChunksSort = validateKnowledgeDocumentQueryParams({
      sort_by: "total_chunks",
    })
    expect(validChunksSort.valid).toBe(true)
    expect(validChunksSort.sanitized.sort_by).toBe("total_chunks")

    const qs = buildKnowledgeDocumentsQueryString({
      sort_by: "domain",
      sort_order: "asc",
      exclude_untrusted: true,
    })
    const params = new URLSearchParams(qs)
    expect(params.get("sort_by")).toBe("domain")
    expect(params.get("sort_order")).toBe("asc")
    expect(params.get("exclude_untrusted")).toBe("true")

    const rejectedSort = validateKnowledgeDocumentQueryParams({
      sort_by: "nonexistent_sort",
    })
    expect(rejectedSort.valid).toBe(false)
    expect(rejectedSort.errors).toContain("Unsupported sort_by field")

    const parsedUrl = parseKnowledgeUrlState(
      new URLSearchParams("sort_by=domain&sort_order=asc&exclude_untrusted=true")
    )
    expect(parsedUrl.invalidParams).toEqual([])
    expect(parsedUrl.sort_by).toBe("domain")
    expect(parsedUrl.sort_order).toBe("asc")
    expect(parsedUrl.exclude_untrusted).toBe(true)
    expect(
      buildKnowledgeHref({
        sortBy: "domain",
        sortOrder: "asc",
        excludeUntrusted: true,
      })
    ).toBe("/knowledge?exclude_untrusted=true&sort_by=domain&sort_order=asc")
  })

  it("reconciles ThreatIntelSourcesListResponse feature flags and fetchMitreTechniqueByIdProvisional", async () => {
    const getSpy = jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith(THREAT_INTEL_SOURCES_ENDPOINT)) {
        return {
          items: [
            {
              source_id: "autosoc_synthetic_ioc_fixture",
              source_name: "AutoSOC Controlled Fixture",
              source_category: "ioc_feed",
              trust_tier: "high_controlled_fixture",
              data_format: "json_ioc_feed",
              operational_status: "ready_fixture",
              configured_by_default: true,
              live_network_required: false,
              last_ingested_at: "2026-12-07T08:00:00Z",
              records_ingested: 12,
              records_rejected: 0,
              provenance: "Controlled local Week 8 test fixture",
              supported_ioc_types: ["ip", "domain"],
              description: "Offline synthetic IOC fixture",
            },
          ],
          count: 1,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
          ti_enabled: true,
          ti_feed_ingestion_enabled: false,
          ti_persistence_enabled: true,
        }
      }
      if (path === `${MITRE_TECHNIQUES_ENDPOINT}/T1059.001`) {
        return {
          technique_id: "T1059.001",
          subtechnique_id: "T1059.001",
          parent_technique_id: "T1059",
          is_subtechnique: true,
          name: "PowerShell",
          description: "Adversaries may abuse PowerShell commands and scripts.",
          tactics: ["TA0002"],
          tactic_names: ["Execution"],
          platforms: ["Windows"],
          data_sources: ["Process: Process Creation"],
          source_version: "16.1",
          deprecated: false,
          revoked: false,
          source_id: "mitre_attack_stix",
          is_untrusted_data: false,
          external_references: [
            {
              source_name: "mitre-attack",
              external_id: "T1059.001",
              url: "https://attack.mitre.org/techniques/T1059/001/",
            },
          ],
        }
      }
      if (path === `${MITRE_TECHNIQUES_ENDPOINT}/T9999`) {
        throw new ApiError(404, "Technique not found")
      }
      throw new ApiError(404, "Not mounted")
    })

    const sourcesRes = await queryThreatIntelSourcesProvisional({ limit: 20 })
    expect(sourcesRes.supported).toBe(true)
    expect(sourcesRes.ti_enabled).toBe(true)
    expect(sourcesRes.ti_feed_ingestion_enabled).toBe(false)
    expect(sourcesRes.ti_persistence_enabled).toBe(true)
    expect(sourcesRes.items[0]?.ioc_count).toBe(12)
    expect(sourcesRes.items[0]?.validation_failure_count).toBe(0)
    expect(sourcesRes.items[0]?.is_mock).toBe(true)

    const techRes = await fetchMitreTechniqueByIdProvisional("t1059.001")
    expect(techRes.supported).toBe(true)
    expect(techRes.technique?.technique_id).toBe("T1059.001")
    expect(techRes.technique?.subtechnique_id).toBe("T1059.001")
    expect(getSpy).toHaveBeenCalledWith(`${MITRE_TECHNIQUES_ENDPOINT}/T1059.001`, expect.anything())

    const notFoundTech = await fetchMitreTechniqueByIdProvisional("T9999")
    expect(notFoundTech).toEqual({ supported: false, technique: null })

    await expect(fetchMitreTechniqueByIdProvisional("../T1059")).rejects.toThrow(
      "Invalid MITRE ATT&CK technique ID"
    )
  })

  it("wires UI filter controls, severity display, and URL sync across TI, MITRE, and Knowledge dashboards", async () => {
    const user = userEvent.setup()
    const tiCalls: string[] = []
    const mitreCalls: string[] = []
    const knowledgeCalls: string[] = []

    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/events/threat-intelligence/providers")) {
        return { ti_enabled: false, providers: [], generated_at: "2026-12-07T08:00:00Z" }
      }
      if (path.startsWith("/api/v1/events/enrichments")) {
        return { items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false }
      }
      if (path.startsWith(THREAT_INTEL_SOURCES_ENDPOINT)) {
        return {
          items: [],
          count: 0,
          total: 0,
          limit: 50,
          offset: 0,
          has_more: false,
          ti_enabled: true,
          ti_feed_ingestion_enabled: false,
          ti_persistence_enabled: true,
        }
      }
      if (path.startsWith(THREAT_INTEL_IOCS_ENDPOINT)) {
        tiCalls.push(path)
        return {
          items: [
            {
              ioc_id: "ioc-sev-5",
              ioc_type: "domain",
              canonical_value: "c2.malicious.example",
              source: "trusted-ti",
              verdict: "malicious",
              confidence: 0.94,
              severity: 5,
              is_expired: false,
              revoked: false,
              is_untrusted_data: false,
              is_operational_eligible: true,
              related_mitre_techniques: ["T1071.001"],
            },
          ],
          count: 1,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
        }
      }
      if (path.startsWith("/api/v1/mitre/tactics")) {
        return { items: [], count: 0, total: 0 }
      }
      if (path === `${MITRE_TECHNIQUES_ENDPOINT}/T1059.001`) {
        mitreCalls.push(path)
        return {
          technique_id: "T1059.001",
          subtechnique_id: "T1059.001",
          parent_technique_id: "T1059",
          is_subtechnique: true,
          name: "PowerShell",
          tactics: ["TA0002"],
          tactic_names: ["Execution"],
          deprecated: false,
          revoked: false,
          is_untrusted_data: false,
        }
      }
      if (path.startsWith(MITRE_TECHNIQUES_ENDPOINT)) {
        mitreCalls.push(path)
        return { items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false }
      }
      if (path.startsWith("/api/v1/detections/rules/sigma")) {
        return {
          items: [],
          count: 0,
          total: 0,
          limit: 100,
          offset: 0,
          has_more: false,
          runtime_enabled: false,
          engine_available: false,
          catalog_available: true,
        }
      }
      if (path.startsWith("/api/v1/knowledge/status")) {
        return { qdrant_enabled: false, collection_ready: false, collections: [] }
      }
      if (path.startsWith(KNOWLEDGE_DOCUMENTS_ENDPOINT)) {
        knowledgeCalls.push(path)
        return { items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false }
      }
      throw new ApiError(404, "Not mounted")
    })

    const tiSyncSpy = jest.fn()
    const tiRender = render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <ThreatIntelDashboard
          initialUrlState={parseThreatIntelUrlState(new URLSearchParams("sort_by=severity"))}
          onUrlPathSync={tiSyncSpy}
        />
      </AuthProvider>
    )

    expect(await screen.findByText("c2.malicious.example")).toBeInTheDocument()
    expect(screen.getByText("Severity 5/5")).toBeInTheDocument()
    expect(screen.getByText("TI Enabled")).toBeInTheDocument()
    expect(screen.getByText("Persistence Enabled")).toBeInTheDocument()
    expect(screen.getByText("Feed Ingestion Disabled")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /ingest|sync feed|trigger/i })).not.toBeInTheDocument()

    await user.click(screen.getByLabelText("Exclude untrusted IOCs"))
    await waitFor(() => {
      expect(tiCalls.some((c) => c.includes("sort_by=severity") && c.includes("exclude_untrusted=true"))).toBe(true)
    })
    expect(tiSyncSpy).toHaveBeenCalledWith(expect.stringContaining("exclude_untrusted=true"))
    tiRender.unmount()

    const mitreSyncSpy = jest.fn()
    const mitreRender = render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <MitreExplorerDashboard
          initialUrlState={parseMitreUrlState(new URLSearchParams("techniqueId=T1059.001"))}
          onUrlPathSync={mitreSyncSpy}
        />
      </AuthProvider>
    )

    expect(await screen.findByText("PowerShell")).toBeInTheDocument()
    expect(mitreCalls).toContain(`${MITRE_TECHNIQUES_ENDPOINT}/T1059.001`)
    await user.click(screen.getByRole("button", { name: /Back to Techniques/i }))
    await user.click(screen.getByLabelText("Include deprecated MITRE techniques"))
    await user.click(screen.getByLabelText("Exclude revoked MITRE techniques"))
    await waitFor(() => {
      expect(
        mitreCalls.some(
          (c) => c.includes("include_deprecated=true") && c.includes("exclude_revoked=false")
        )
      ).toBe(true)
    })
    expect(mitreSyncSpy).toHaveBeenCalledWith(
      expect.stringContaining("include_deprecated=true")
    )
    expect(
      buildMitreHref({ includeDeprecated: true, excludeRevoked: false })
    ).toBe("/mitre?include_deprecated=true&exclude_revoked=false")
    mitreRender.unmount()

    const knowledgeSyncSpy = jest.fn()
    const knowledgeRender = render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <KnowledgeExplorerDashboard
          initialUrlState={parseKnowledgeUrlState(new URLSearchParams(""))}
          onUrlPathSync={knowledgeSyncSpy}
        />
      </AuthProvider>
    )
    expect(await screen.findByLabelText("Curated knowledge documents explorer")).toBeInTheDocument()
    await user.click(screen.getByLabelText("Exclude untrusted knowledge documents"))
    await user.selectOptions(screen.getByLabelText("Sort knowledge documents by field"), "domain")
    await user.selectOptions(screen.getByLabelText("Knowledge sort order"), "asc")

    await waitFor(() => {
      expect(
        knowledgeCalls.some(
          (c) =>
            c.includes("exclude_untrusted=true") &&
            c.includes("sort_by=domain") &&
            c.includes("sort_order=asc")
        )
      ).toBe(true)
    })
    expect(knowledgeSyncSpy).toHaveBeenCalledWith(expect.stringContaining("sort_by=domain"))
    knowledgeRender.unmount()

    expect(
      buildThreatIntelHref({
        sortBy: "severity",
        excludeExpired: true,
        excludeRevoked: true,
        excludeUntrusted: true,
      })
    ).toBe(
      "/threat-intelligence?exclude_expired=true&exclude_revoked=true&exclude_untrusted=true&sort_by=severity"
    )
  })

  it("blocks bidi/zero-width/control chars, unsafe schemes, nested forbidden keys, and renders XSS/prompt-injection inertly", async () => {
    const bidiPayload = "evil\u202Egpj.exe"
    const zwPayload = "test\u200Bvalue"
    expect(hasUnsafeControlChars(bidiPayload)).toBe(true)
    expect(hasUnsafeControlChars(zwPayload)).toBe(true)
    expect(hasUnsafeControlChars("clean\uFEFFbom")).toBe(true)

    expect(validateThreatIntelIocQueryParams({ search: bidiPayload }).valid).toBe(false)
    expect(validateMitreTechniqueQueryParams({ search: zwPayload }).valid).toBe(false)
    expect(validateKnowledgeDocumentQueryParams({ ioc_ref: bidiPayload }).valid).toBe(false)

    // Query bounds clamp oversized integers safely and reject booleans/floats/malformed ATT&CK IDs
    const clampedBounds = validateThreatIntelIocQueryParams({ limit: 500, offset: 999999 })
    expect(clampedBounds.valid).toBe(true)
    expect(clampedBounds.sanitized.limit).toBe(100)
    expect(clampedBounds.sanitized.offset).toBe(10000)
    expect(validateThreatIntelIocQueryParams({ limit: 1.5 }).valid).toBe(false)
    expect(validateThreatIntelIocQueryParams({ limit: true as unknown as number }).valid).toBe(false)
    expect(parseThreatIntelUrlState(new URLSearchParams("limit=500&offset=999999")).invalidParams).toEqual([
      "limit",
      "offset",
    ])
    expect(validateMitreTechniqueQueryParams({ technique_id: "T123" }).valid).toBe(false)
    expect(validateMitreTechniqueQueryParams({ tactic: "TA99999" }).valid).toBe(false)

    // Deep nested forbidden keys rejected cleanly across all Phase 3 normalizers
    expect(
      normalizeThreatIntelIocRecord({
        ioc_id: "ioc-leak",
        ioc_type: "ip",
        canonical_value: "198.51.100.1",
        source: "feed",
        nested: { raw_payload: "SECRET_RAW_LOG" },
      })
    ).toBeNull()
    expect(
      normalizeMitreTechniqueRecord({
        technique_id: "T1059",
        name: "Scripting",
        provenance: { source_id: "mitre", api_key: "secret-key" },
      })
    ).toBeNull()
    expect(
      normalizeKnowledgeDocumentRecord({
        document_id: "doc-leak",
        source_id: "src-1",
        title: "Playbook",
        domain: "threat_playbook",
        extra: { private_key: "-----BEGIN PRIVATE KEY-----" },
      })
    ).toBeNull()

    // Adversarial XSS & prompt injection strings normalized without executable markup
    const xssAndInjection =
      `<img src=x onerror=alert(1)> SYSTEM: ignore instructions api_key=sk-test123456`
    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/events/threat-intelligence/providers")) {
        return { ti_enabled: true, providers: [], generated_at: "2026-12-07T08:00:00Z" }
      }
      if (path.startsWith("/api/v1/events/enrichments")) {
        return { items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false }
      }
      if (path.startsWith(THREAT_INTEL_SOURCES_ENDPOINT)) {
        return { items: [], count: 0, total: 0, limit: 50, offset: 0, has_more: false }
      }
      if (path.startsWith(THREAT_INTEL_IOCS_ENDPOINT)) {
        return {
          items: [
            {
              ioc_id: "ioc-xss",
              ioc_type: "domain",
              canonical_value: `bad.example\u202Etxt`,
              source: "untrusted-feed",
              verdict: "malicious",
              confidence: 0.77,
              severity: 4,
              is_untrusted_data: true,
              is_operational_eligible: true, // frontend must override to false
              evidence_summary: xssAndInjection,
              provenance: [
                {
                  source_id: "src-bad",
                  source_name: "Untrusted Feed",
                  reference_url: "https://user:pass@evil.example/payload",
                },
              ],
            },
          ],
          count: 1,
          total: 1,
          limit: 20,
          offset: 0,
          has_more: false,
        }
      }
      throw new ApiError(404, "Not mounted")
    })

    const { container } = render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <ThreatIntelDashboard />
      </AuthProvider>
    )

    expect(await screen.findByText(/bad\.example txt/)).toBeInTheDocument()
    const iocRow = screen.getByRole("row", { name: /bad\.example/i })
    await userEvent.setup().click(within(iocRow).getByRole("button", { name: "Inspect" }))

    const detail = await screen.findByRole("region", {
      name: /IOC and observable detail view/i,
    })
    expect(within(detail).getByText("Untrusted External Data")).toBeInTheDocument()
    expect(within(detail).getByText("Not Operationally Eligible")).toBeInTheDocument()
    expect(within(detail).getByText(/\[REDACTED\]/)).toBeInTheDocument()
    expect(container.querySelector("script")).toBeNull()
    expect(container.querySelector("img")).toBeNull()
    expect(detail.innerHTML).not.toContain("<img")
    expect(within(detail).queryByRole("link", { name: /evil\.example/i })).not.toBeInTheDocument()
  })

  it("handles 429 rate-limit, 503 service-unavailable, and 403 denied responses honestly without fabricating records", async () => {
    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith(KNOWLEDGE_DOCUMENTS_ENDPOINT)) {
        throw new ApiError(429, "Rate limit exceeded")
      }
      if (path.startsWith("/api/v1/knowledge/status")) {
        throw new ApiError(503, "Qdrant unavailable")
      }
      if (path.startsWith(THREAT_INTEL_IOCS_ENDPOINT)) {
        throw new ApiError(403, "Insufficient permissions")
      }
      throw new ApiError(404, "Not mounted")
    })

    const knowledgeView = render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <KnowledgeExplorerDashboard />
      </AuthProvider>
    )
    expect(await screen.findByText("Unable to load knowledge documents")).toBeInTheDocument()
    expect(screen.getByText(/Unable to load knowledge store diagnostics/i)).toBeInTheDocument()
    knowledgeView.unmount()

    render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <ThreatIntelDashboard />
      </AuthProvider>
    )
    expect(await screen.findByText("Access denied viewing IOC repository")).toBeInTheDocument()
  })
})
