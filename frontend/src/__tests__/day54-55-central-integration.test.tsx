import React from "react"
import { render, screen } from "@testing-library/react"
import { KnowledgeDocumentDetailPanel } from "@/features/knowledge"
import { ProvenanceLifecycleBadges } from "@/features/threat-intelligence"
import {
  normalizeKnowledgeCollectionStatus,
  normalizeKnowledgeDocumentRecord,
  normalizeMitreTechniqueRecord,
  normalizeRagRetrievedChunk,
  normalizeThreatIntelIocRecord,
  validateKnowledgeDocumentQueryParams,
  validateMitreTechniqueQueryParams,
  validateThreatIntelIocQueryParams,
} from "@/lib/api"
import {
  buildThreatIntelHref,
  validateSafeInternalReturnPath,
} from "@/navigation/phase3-navigation"

const ALL_13_FORBIDDEN_KEYS = [
  "raw_payload",
  "raw_event",
  "api_key",
  "apikey",
  "secret",
  "secret_key",
  "token",
  "access_token",
  "refresh_token",
  "password",
  "credentials",
  "authorization",
  "private_key",
] as const

describe("Day 54-55 Central Integration: Eligibility Matrix, DTO Parity & Sanitization", () => {
  it.each([
    {
      label: "1. Explicitly active + explicitly trusted -> eligible",
      is_expired: false,
      revoked: false,
      is_untrusted_data: false,
      expires_at: "2027-06-01T00:00:00Z",
      expected: true,
    },
    {
      label: "2. Explicitly expired + explicitly trusted -> ineligible",
      is_expired: true,
      revoked: false,
      is_untrusted_data: false,
      expires_at: "2025-01-01T00:00:00Z",
      expected: false,
    },
    {
      label: "3. Explicitly revoked + explicitly trusted -> ineligible",
      is_expired: false,
      revoked: true,
      is_untrusted_data: false,
      expires_at: "2027-06-01T00:00:00Z",
      expected: false,
    },
    {
      label: "4. Explicitly active + explicitly untrusted -> ineligible",
      is_expired: false,
      revoked: false,
      is_untrusted_data: true,
      expires_at: "2027-06-01T00:00:00Z",
      expected: false,
    },
    {
      label: "5. Explicitly active + unknown trust -> ineligible",
      is_expired: false,
      revoked: false,
      is_untrusted_data: null,
      expires_at: "2027-06-01T00:00:00Z",
      expected: false,
    },
    {
      label: "6. Unknown expiry + explicitly trusted -> ineligible",
      is_expired: null,
      revoked: false,
      is_untrusted_data: false,
      expires_at: null,
      expected: false,
    },
    {
      label: "7. Unknown revocation + explicitly trusted -> ineligible",
      is_expired: false,
      revoked: null,
      is_untrusted_data: false,
      expires_at: "2027-06-01T00:00:00Z",
      expected: false,
    },
    {
      label: "8. Conflicting lifecycle (past expires_at with is_expired=false) -> ineligible",
      is_expired: false,
      revoked: false,
      is_untrusted_data: false,
      expires_at: "2024-01-01T00:00:00Z",
      expected: false,
    },
  ])(
    "evaluates §5.5 operational eligibility matrix row: $label",
    ({ is_expired, revoked, is_untrusted_data, expires_at, expected }) => {
      const ioc = normalizeThreatIntelIocRecord({
        ioc_id: "ioc_111122223333",
        ioc_type: "domain",
        canonical_value: "matrix-check.example.invalid",
        verdict: "malicious",
        source_id: "curated_internal_qa",
        collected_at: "2026-12-06T00:00:00Z",
        first_seen: "2026-12-01T00:00:00Z",
        last_seen: "2026-12-05T00:00:00Z",
        expires_at,
        is_expired,
        revoked,
        is_untrusted_data,
        // Intentionally omit `is_operational_eligible` to exercise client fallback
      })
      expect(ioc?.is_operational_eligible).toBe(expected)

      const doc = normalizeKnowledgeDocumentRecord({
        document_id: "11111111-1111-4111-8111-111111111111",
        source_id: "curated_internal_qa",
        title: "Matrix Doc",
        domain: "threat_playbook",
        collected_at: "2026-12-06T00:00:00Z",
        is_expired,
        revoked,
        is_untrusted_data,
        chunks: [],
        // Only check timestamp conflict on IOC where expires_at exists
      })
      const expectedDoc = expires_at === "2024-01-01T00:00:00Z" ? true : expected
      expect(doc?.is_operational_eligible).toBe(expectedDoc)

      const chunk = normalizeRagRetrievedChunk({
        chunk_id: "chk-matrix-1",
        document_id: "11111111-1111-4111-8111-111111111111",
        score: 0.9,
        text: "Defend endpoints safely.",
        source_id: "curated_internal_qa",
        title: "Matrix Chunk",
        domain: "threat_playbook",
        chunk_index: 0,
        total_chunks: 1,
        collected_at: "2026-12-06T00:00:00Z",
        is_expired,
        revoked,
        is_untrusted_data,
      })
      expect(chunk?.is_operational_eligible).toBe(expectedDoc)

      // Conflicting backend claim (backend claims true while untrusted/null/revoked) still fails closed
      if (!expected) {
        const tampered = normalizeThreatIntelIocRecord({
          ioc_id: "ioc_111122223333",
          ioc_type: "domain",
          canonical_value: "matrix-check.example.invalid",
          verdict: "malicious",
          source_id: "curated_internal_qa",
          collected_at: "2026-12-06T00:00:00Z",
          first_seen: "2026-12-01T00:00:00Z",
          last_seen: "2026-12-05T00:00:00Z",
          expires_at,
          is_expired,
          revoked,
          is_untrusted_data,
          is_operational_eligible: true,
        })
        expect(tampered?.is_operational_eligible).toBe(false)
      }
    }
  )

  it("preserves explicit backend is_operational_eligible=false even when booleans appear active", () => {
    const ioc = normalizeThreatIntelIocRecord({
      ioc_id: "ioc_override_false",
      ioc_type: "domain",
      canonical_value: "override-false.example.invalid",
      verdict: "malicious",
      source_id: "curated_internal_qa",
      collected_at: "2026-12-06T00:00:00Z",
      first_seen: "2026-12-01T00:00:00Z",
      last_seen: "2026-12-05T00:00:00Z",
      expires_at: "2027-06-01T00:00:00Z",
      is_expired: false,
      revoked: false,
      is_untrusted_data: false,
      is_operational_eligible: false,
    })
    expect(ioc?.is_operational_eligible).toBe(false)
  })

  it("renders KnowledgeDocumentReadDTO chunk reconciliation records cleanly without score TypeError", () => {
    const doc = normalizeKnowledgeDocumentRecord({
      document_id: "22222222-2222-4222-8222-222222222222",
      source_id: "curated_internal_qa",
      title: "Reconciliation DTO Playbook",
      domain: "threat_playbook",
      collected_at: "2026-12-06T12:00:00Z",
      is_expired: false,
      revoked: false,
      is_untrusted_data: false,
      is_operational_eligible: true,
      chunks: [
        {
          chunk_id: "33333333-3333-4333-8333-333333333333",
          document_id: "22222222-2222-4222-8222-222222222222",
          chunk_index: 0,
          char_start: 0,
          char_end: 256,
          chunk_sha256: "a".repeat(64),
          qdrant_collection: "autosoc_knowledge_v1",
          collection_version: "1.0.0",
          embedding_provider: "unconfigured",
          embedding_model: "nomic-embed-text",
          vector_size: 768,
          qdrant_sync_status: "pending",
        },
      ],
    })
    expect(doc).not.toBeNull()
    expect(doc?.chunks).toHaveLength(1)
    expect(doc?.chunks[0]?.qdrant_collection).toBe("autosoc_knowledge_v1")
    expect(doc?.chunks[0]?.qdrant_sync_status).toBe("pending")

    render(
      <KnowledgeDocumentDetailPanel
        document={doc}
        onBack={jest.fn()}
      />
    )
    expect(screen.getByText(/autosoc_knowledge_v1/)).toBeInTheDocument()
    expect(screen.getByText(/sync: pending/i)).toBeInTheDocument()
    expect(screen.getByText(/Span 0\.\.256/i)).toBeInTheDocument()
  })

  it("keeps lifecycle, trust, and eligibility badges visually distinct and accurate", () => {
    const { rerender } = render(
      <ProvenanceLifecycleBadges
        isExpired={false}
        revoked={false}
        isUntrustedData={true}
        isOperationalEligible={false}
        showEligibility
        mode="ioc"
      />
    )
    expect(screen.getByText("Active")).toBeInTheDocument()
    expect(screen.getByText("Untrusted External Data")).toBeInTheDocument()
    expect(screen.getByText("Not Operationally Eligible")).toBeInTheDocument()

    // Defense-in-depth: even if caller mistakenly passes isOperationalEligible=true alongside untrusted=true
    rerender(
      <ProvenanceLifecycleBadges
        isExpired={false}
        revoked={false}
        isUntrustedData={true}
        isOperationalEligible={true}
        showEligibility
        mode="knowledge"
      />
    )
    expect(screen.getByText("Active")).toBeInTheDocument()
    expect(screen.getByText("Not Operationally Eligible")).toBeInTheDocument()
  })

  it("blocks all 13 FORBIDDEN_KNOWLEDGE_PAYLOAD_KEYS recursively in nested DTOs & status payloads", () => {
    for (const forbidden of ALL_13_FORBIDDEN_KEYS) {
      expect(
        normalizeThreatIntelIocRecord({
          ioc_id: "ioc_sec_test",
          ioc_type: "domain",
          canonical_value: "safe.example.invalid",
          verdict: "suspicious",
          source_id: "misp_json_feed",
          nested: [{ [`  ${forbidden.toUpperCase()}  `]: "DO_NOT_LEAK" }],
        })
      ).toBeNull()

      expect(
        normalizeMitreTechniqueRecord({
          technique_id: "T1059",
          name: "Command Scripting",
          related_iocs: [
            {
              ioc_id: "ioc_1",
              canonical_value: "203.0.113.10",
              [forbidden]: "LEAK",
            },
          ],
        })
      ).toBeNull()

      expect(
        normalizeKnowledgeCollectionStatus({
          collection_name: "autosoc_knowledge_v1",
          state: "disabled",
          warnings: [{ [forbidden]: "LEAK" }],
        })
      ).toBeNull()
    }
  })

  it("reconciles TI severity sorting, MITRE include_deprecated, and navigation query allowlists", () => {
    const tiParams = validateThreatIntelIocQueryParams({
      sort_by: "severity",
      sort_order: "desc",
      source_id: "misp_json_feed",
      exclude_expired: true,
      exclude_revoked: true,
      exclude_untrusted: true,
    })
    expect(tiParams.valid).toBe(true)
    expect(tiParams.sanitized.sort_by).toBe("severity")
    expect(tiParams.sanitized.source).toBe("misp_json_feed")
    expect(tiParams.sanitized.exclude_untrusted).toBe(true)

    const mitreParams = validateMitreTechniqueQueryParams({
      include_deprecated: false,
      exclude_revoked: true,
      tactic: "TA0002",
    })
    expect(mitreParams.valid).toBe(true)
    expect(mitreParams.sanitized.include_deprecated).toBe(false)
    expect(mitreParams.sanitized.tactic).toBe("TA0002")

    const docParams = validateKnowledgeDocumentQueryParams({
      exclude_expired: true,
      exclude_revoked: true,
      exclude_untrusted: true,
    })
    expect(docParams.valid).toBe(true)
    expect(docParams.sanitized.exclude_untrusted).toBe(true)

    expect(
      validateSafeInternalReturnPath("/mitre?include_deprecated=false&exclude_untrusted=true")
    ).toBe("/mitre?include_deprecated=false&exclude_untrusted=true")
    expect(buildThreatIntelHref({ sourceId: "curated_internal_qa", sortBy: "severity" })).toContain(
      "sort_by=severity"
    )
  })
})
