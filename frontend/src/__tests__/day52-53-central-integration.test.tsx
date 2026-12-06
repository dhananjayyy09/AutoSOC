import React from "react"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { AuthProvider } from "@/features/auth"
import { MitreExplorerDashboard } from "@/features/mitre"
import {
  ApiClient,
  ApiError,
  normalizeMitreTechniqueRecord,
  normalizeRagRetrievalResult,
  normalizeThreatIntelIocRecord,
} from "@/lib/api"

jest.mock("next/navigation", () => ({
  usePathname: () => "/mitre",
  useSearchParams: () => new URLSearchParams(""),
  useRouter: () => ({ push: jest.fn(), replace: jest.fn() }),
}))

const ANALYST_USER = {
  user_id: "00000000-0000-4000-8000-000000000099",
  username: "central.int.analyst",
  email: "central@autosoc.local",
  role: "analyst" as const,
  is_active: true,
}

describe("Day 52–53 Central Integration: Conservative Metadata & MITRE/RAG Security Alignment (§§6, 9)", () => {
  afterEach(() => {
    jest.restoreAllMocks()
  })

  it("preserves missing deprecated/revoked/is_expired/is_untrusted_data as null and rejects non-bool coercion", () => {
    // Omitted flags remain strictly `null` (never fabricated as false/true)
    const missingFlagsTech = normalizeMitreTechniqueRecord({
      technique_id: "T1059.001",
      parent_technique_id: "T1059",
      sub_technique_id: "T1059.001",
      name: "PowerShell",
      tactics: ["TA0002"],
    })
    expect(missingFlagsTech).not.toBeNull()
    expect(missingFlagsTech?.deprecated).toBeNull()
    expect(missingFlagsTech?.revoked).toBeNull()
    expect(missingFlagsTech?.is_untrusted_data).toBeNull()

    // Malformed non-boolean metadata fails closed (`null`) rather than coercing
    expect(
      normalizeMitreTechniqueRecord({
        technique_id: "T1059.001",
        name: "PowerShell",
        deprecated: "false",
      })
    ).toBeNull()
    expect(
      normalizeMitreTechniqueRecord({
        technique_id: "T1059.001",
        name: "PowerShell",
        revoked: 1,
      })
    ).toBeNull()
    expect(
      normalizeMitreTechniqueRecord({
        technique_id: "T1059.001",
        name: "PowerShell",
        is_untrusted_data: "no",
      })
    ).toBeNull()

    // IOC normalizer preserves null when `is_expired` omitted and rejects non-bool values
    const iocNoExpiry = normalizeThreatIntelIocRecord({
      ioc_id: "ioc-no-exp",
      ioc_type: "domain",
      canonical_value: "beacon.example.invalid",
      source: "misp_json_feed",
    })
    expect(iocNoExpiry).not.toBeNull()
    expect(iocNoExpiry?.is_expired).toBeNull()
    expect(iocNoExpiry?.is_untrusted_data).toBeNull()
    expect(
      normalizeThreatIntelIocRecord({
        ioc_id: "ioc-bad-bool",
        ioc_type: "domain",
        canonical_value: "beacon.example.invalid",
        source: "misp_json_feed",
        is_expired: "false",
      })
    ).toBeNull()

    // RAG chunk missing expiry/revocation/untrusted stays null & computes `is_operational_eligible === false`
    const ragMissingFlags = normalizeRagRetrievalResult({
      status: "success",
      collection_name: "autosoc_knowledge_v1",
      query_length: 14,
      top_k_requested: 5,
      result_count: 1,
      results: [
        {
          chunk_id: "c-legacy-1",
          document_id: "d-legacy-1",
          score: 0.87,
          text: "Legacy un-annotated Qdrant chunk text.",
          source_id: "legacy_feed",
          title: "Legacy Entry",
          domain: "ioc_context",
          chunk_index: 0,
          total_chunks: 1,
          collected_at: "2026-12-06T00:00:00.000Z",
        },
      ],
    })
    expect(ragMissingFlags).not.toBeNull()
    expect(ragMissingFlags?.results[0]?.is_expired).toBeNull()
    expect(ragMissingFlags?.results[0]?.revoked).toBeNull()
    expect(ragMissingFlags?.results[0]?.is_untrusted_data).toBeNull()
    expect(ragMissingFlags?.results[0]?.is_operational_eligible).toBe(false)

    // Non-boolean `is_expired` or nested credential keys fail closed (`null`)
    expect(
      normalizeRagRetrievalResult({
        status: "success",
        query_length: 8,
        top_k_requested: 5,
        result_count: 1,
        results: [
          {
            chunk_id: "c-bad-bool",
            document_id: "d-bad-bool",
            score: 0.8,
            text: "Bad bool type",
            source_id: "s1",
            title: "T",
            domain: "mitre_attack",
            chunk_index: 0,
            total_chunks: 1,
            collected_at: "2026-12-06T00:00:00.000Z",
            is_expired: "false",
          },
        ],
      })
    ).toBeNull()
    expect(
      normalizeRagRetrievalResult({
        status: "success",
        query_length: 8,
        top_k_requested: 5,
        result_count: 1,
        results: [
          {
            chunk_id: "c-secret-nest",
            document_id: "d-secret-nest",
            score: 0.8,
            text: "Nested credential key",
            source_id: "s1",
            title: "T",
            domain: "mitre_attack",
            chunk_index: 0,
            total_chunks: 1,
            collected_at: "2026-12-06T00:00:00.000Z",
            leaked: { authorization: "Bearer SECRET_VALUE" },
          },
        ],
      })
    ).toBeNull()
  })

  it("renders Lifecycle Status Unknown, Untrusted External Data, blocks unsafe URLs, and never executes HTML in MITRE UI", async () => {
    const user = userEvent.setup()

    jest.spyOn(ApiClient, "get").mockImplementation(async (path: string) => {
      if (path.startsWith("/api/v1/mitre/tactics")) {
        return {
          items: [
            {
              tactic_id: "TA0006",
              short_name: "credential-access",
              name: "Credential Access",
              technique_count: 1,
            },
          ],
          count: 1,
          total: 1,
          source_version: "16.1",
        }
      }
      if (path.startsWith("/api/v1/mitre/techniques")) {
        return {
          items: [
            {
              technique_id: "T1003.001",
              parent_technique_id: "T1003",
              sub_technique_id: "T1003.001",
              is_subtechnique: true,
              name: "LSASS Memory <script>window.__xss=1</script>",
              description: "Passive report with <img src=x onerror=alert(1)> untrusted payload.",
              tactics: ["TA0006"],
              platforms: ["Windows"],
              data_sources: ["Process: Process Access"],
              source_version: "16.1",
              external_references: [
                {
                  source_name: "mitre-attack-unsafe",
                  external_id: "T1003.001-unsafe",
                  url: "javascript:alert(document.cookie)",
                },
                {
                  source_name: "mitre-attack",
                  external_id: "T1003.001",
                  url: "https://attack.mitre.org/techniques/T1003/001/",
                },
              ],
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
      throw new ApiError(404, "Not found")
    })

    const { container } = render(
      <AuthProvider initialUser={ANALYST_USER} initialStatus="authenticated" skipInitialCheck>
        <MitreExplorerDashboard />
      </AuthProvider>
    )

    const table = await screen.findByRole("table", { name: /MITRE ATT&CK techniques table/i })
    expect(within(table).getByText("T1003.001")).toBeInTheDocument()
    expect(within(table).getByText("Lifecycle Status Unknown")).toBeInTheDocument()
    expect(within(table).getByText("[Unsafe URL blocked]")).toBeInTheDocument()

    // Open detail panel and confirm unknown lifecycle badge + conservative untrusted badge + inert text rendering
    await user.click(within(table).getByRole("button", { name: "Inspect" }))
    const detail = await screen.findByRole("region", { name: /MITRE ATT&CK technique detail/i })
    expect(within(detail).getByText("Lifecycle Status Unknown")).toBeInTheDocument()
    expect(within(detail).getByText("Untrusted External Data")).toBeInTheDocument()
    expect(within(detail).getByText(/Passive report with/i)).toBeInTheDocument()
    expect(container.querySelector("script")).toBeNull()
    expect(container.querySelector("img")).toBeNull()
  })
})
