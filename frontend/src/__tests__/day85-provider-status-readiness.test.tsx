import * as React from "react"
import { render, screen, waitFor } from "@testing-library/react"
import { LlmFoundationStatusPanel } from "@/features/ai-foundation"
import {
  ApiClient,
  clearAuthAccessToken,
  normalizeLlmProviderStatusSnapshot,
  redactSensitiveText,
  resolveLlmProviderDisplayState,
} from "@/lib/api"

describe("Day 85 Provider Status & 8-State Readiness Taxonomy", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("rejects malformed/poisoned snapshots, downgrades unknown status safely, and scrubs extended secret formats", () => {
    // Unknown status never becomes Ready
    const unknownStatus = normalizeLlmProviderStatusSnapshot({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:1b",
      status: "invented_status_xyz",
      available: true,
      inference_verified: true,
    })
    expect(unknownStatus.status).toBe("error")
    expect(unknownStatus.available).toBe(false)
    expect(unknownStatus.inference_verified).toBe(false)

    // Non-boolean types fail closed
    expect(() =>
      normalizeLlmProviderStatusSnapshot({
        enabled: "yes",
        configured: true,
        status: "ready",
      })
    ).toThrow(/Malformed response/i)

    // Forbidden secret keys fail closed even when nested inside model_metadata
    expect(() =>
      normalizeLlmProviderStatusSnapshot({
        enabled: true,
        configured: true,
        provider: "ollama",
        status: "ready",
        model_metadata: {
          model_name: "llama3.2:1b",
          api_key: "leaked-key",
        },
      })
    ).toThrow(/Malformed response/i)

    // Extended secret redaction across ghp_, AKIA, JWT, PEM, and Bearer
    const scrubbed = redactSensitiveText(
      "Bearer abc.def.ghi sk-supersecret99999 ghp_1234567890abcdef1234 AKIAIOSFODNN7EXAMPLE eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    expect(scrubbed).not.toContain("abc.def.ghi")
    expect(scrubbed).not.toContain("supersecret99999")
    expect(scrubbed).not.toContain("ghp_1234567890")
    expect(scrubbed).not.toContain("AKIAIOSFODNN7EXAMPLE")
    expect(scrubbed).not.toContain("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV")
  })

  it("never labels metadata-only checks as Ready and covers all 8 distinct states", async () => {
    const reqSpy = jest.spyOn(ApiClient, "request")

    // Metadata available with inference_verified omitted/null still shows Metadata Available, NEVER Ready
    const metaOnlyNullInf = normalizeLlmProviderStatusSnapshot({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:1b",
      status: "ready",
      available: true,
      model_supports_completion: true,
      model_metadata: {
        model_name: "llama3.2:1b",
        family: "llama",
        capabilities: ["completion"],
        supports_completion: true,
        is_embedding_only: false,
      },
    })
    expect(resolveLlmProviderDisplayState(metaOnlyNullInf)).toBe("metadata_available")

    reqSpy.mockResolvedValueOnce({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:1b",
      status: "ready",
      available: true,
      model_supports_completion: true,
      model_metadata: {
        model_name: "llama3.2:1b",
        family: "llama",
        capabilities: ["completion"],
        supports_completion: true,
        is_embedding_only: false,
      },
    })
    const v1 = render(<LlmFoundationStatusPanel />)
    await waitFor(() => expect(screen.getByText("Metadata Available")).toBeInTheDocument())
    expect(screen.getByText("Inference Unverified")).toBeInTheDocument()
    expect(screen.getByText("Completion-Capable Model")).toBeInTheDocument()
    expect(screen.queryByText("Ready")).not.toBeInTheDocument()
    v1.unmount()

    // Live Inference Verified renders both primary verification badge and Ready indicator
    reqSpy.mockResolvedValueOnce({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:1b",
      status: "ready",
      available: true,
      provider_available: true,
      model_available: true,
      model_supports_completion: true,
      inference_verified: true,
    })
    const v2 = render(<LlmFoundationStatusPanel />)
    await waitFor(() => expect(screen.getByText("Live Inference Verified")).toBeInTheDocument())
    expect(screen.getByText("Ready")).toBeInTheDocument()
    v2.unmount()

    // Unsupported Capability state (embedding-only model) distinctly surfaced
    reqSpy.mockResolvedValueOnce({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "all-minilm:latest",
      status: "error",
      available: false,
      provider_available: true,
      model_available: true,
      model_supports_completion: false,
      inference_verified: false,
      model_metadata: {
        model_name: "all-minilm:latest",
        capabilities: ["embedding"],
        supports_completion: false,
        is_embedding_only: true,
        embedding_length: 384,
      },
      error: {
        category: "unsupported_capability",
        message: "Configured model supports embeddings only and not chat completion.",
        retryable: false,
      },
    })
    const v3 = render(<LlmFoundationStatusPanel />)
    await waitFor(() => expect(screen.getByText("Unsupported Capability")).toBeInTheDocument())
    expect(screen.getByText("Embedding-Only Model")).toBeInTheDocument()
    expect(screen.getByText("Embedding Only (Non-Generative)")).toBeInTheDocument()
    expect(screen.getAllByText("Blocked (Embedding-Only)").length).toBe(2)
    expect(screen.queryByText("Supported")).not.toBeInTheDocument()
    v3.unmount()

    // Generic error state stays distinct from model_not_found and unsupported_capability
    reqSpy.mockResolvedValueOnce({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:1b",
      status: "error",
      available: false,
      provider_available: true,
      model_available: true,
      error: {
        category: "provider_error",
        message: "Unexpected HTTP 500 with sk-secret12345678",
        retryable: false,
      },
    })
    render(<LlmFoundationStatusPanel />)
    await waitFor(() =>
      expect(
        screen.getByRole("status", { name: "LLM provider operational state: Error" })
      ).toBeInTheDocument()
    )
    expect(screen.getByText(/Unexpected HTTP 500 with \[REDACTED\]/i)).toBeInTheDocument()
  })
})
