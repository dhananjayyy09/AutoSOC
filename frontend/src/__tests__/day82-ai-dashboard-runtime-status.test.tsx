import * as React from "react"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { LlmFoundationStatusPanel } from "@/features/ai-foundation"
import {
  ApiClient,
  ApiError,
  clearAuthAccessToken,
  normalizeLlmProviderStatusSnapshot,
  resolveLlmProviderDisplayState,
} from "@/lib/api"

describe("Day 82 AI Foundation Runtime Status & Capability Usability", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("blocks generation-capable representation for embedding-only models fail-closed", () => {
    const normalized = normalizeLlmProviderStatusSnapshot({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "all-minilm:latest",
      status: "ready",
      available: true,
      model_supports_completion: false,
      model_metadata: {
        model_name: "all-minilm:latest",
        family: "bert",
        capabilities: ["embedding"],
        supports_completion: false,
        is_embedding_only: true,
        embedding_length: 384,
      },
      capabilities: {
        supports_chat: true,
        supports_json_mode: true,
        supports_structured_output: true,
        supports_streaming: false,
        supports_system_messages: true,
        supported_response_formats: ["text", "json"],
      },
    })

    expect(normalized.available).toBe(false)
    expect(normalized.status).toBe("error")

    jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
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
        family: "bert",
        capabilities: ["embedding"],
        supports_completion: false,
        is_embedding_only: true,
        embedding_length: 384,
      },
      capabilities: {
        supports_chat: true,
        supports_json_mode: true,
        supports_structured_output: true,
      },
      error: {
        category: "unsupported_capability",
        message: "Embedding-only model cannot execute chat completions.",
        retryable: false,
      },
    })

    render(<LlmFoundationStatusPanel />)
    return waitFor(() => {
      expect(screen.getByText("Embedding-Only Model")).toBeInTheDocument()
      expect(screen.getAllByText("Blocked (Embedding-Only)").length).toBe(2)
      expect(screen.queryByText("Supported")).not.toBeInTheDocument()
      expect(screen.getByText(/capabilities: embedding/i)).toBeInTheDocument()
      expect(screen.getByText(/embedding_length: 384/i)).toBeInTheDocument()
    })
  })

  it("renders model_not_found, unavailable, disabled, ready (unverified vs verified), and error distinctly", async () => {
    const reqSpy = jest.spyOn(ApiClient, "request")

    // 1. model_not_found when provider host answered cleanly without configured model
    const modelNotFoundPayload = {
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "missing-model:latest",
      status: "error",
      available: false,
      provider_available: true,
      model_available: false,
      inference_verified: false,
      error: {
        category: "model_not_found",
        message: "Configured model 'missing-model:latest' is not available on Ollama",
        retryable: false,
      },
    }
    expect(
      resolveLlmProviderDisplayState(normalizeLlmProviderStatusSnapshot(modelNotFoundPayload))
    ).toBe("model_not_found")

    reqSpy.mockResolvedValueOnce(modelNotFoundPayload)
    const view1 = render(<LlmFoundationStatusPanel />)
    await waitFor(() =>
      expect(
        screen.getByRole("status", { name: "LLM provider operational state: Model Not Found" })
      ).toBeInTheDocument()
    )
    expect(screen.getByText("Model Not Found")).toBeInTheDocument()
    expect(screen.getByText("Reachable")).toBeInTheDocument()
    expect(screen.getByText("Missing")).toBeInTheDocument()
    view1.unmount()

    // 2. metadata available with inference_verified=false (never labeled Ready solely from metadata)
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
      inference_verified: false,
    })
    const view2 = render(<LlmFoundationStatusPanel />)
    await waitFor(() =>
      expect(screen.getByText("Metadata Available")).toBeInTheDocument()
    )
    expect(screen.getByText("Inference Unverified")).toBeInTheDocument()
    expect(screen.queryByText("Ready")).not.toBeInTheDocument()
    expect(screen.getByText(/Metadata is available, not verified live inference/i)).toBeInTheDocument()
    expect(screen.getByText("Not Verified")).toBeInTheDocument()
    expect(screen.queryByText("Live Inference Verified")).not.toBeInTheDocument()
    view2.unmount()

    // 3. ready with explicit live inference verification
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
    const view3 = render(<LlmFoundationStatusPanel />)
    await waitFor(() => expect(screen.getByText("Live Inference Verified")).toBeInTheDocument())
    view3.unmount()

    // 4. unavailable (503 JSON snapshot)
    reqSpy.mockRejectedValueOnce(
      new ApiError(503, "Service Unavailable", {
        detail: {
          enabled: true,
          configured: true,
          provider: "ollama",
          model: "llama3.2:1b",
          status: "unavailable",
          available: false,
          provider_available: false,
          inference_verified: false,
          error: {
            category: "unavailable",
            message: "Ollama daemon connection refused",
            retryable: true,
          },
        },
      })
    )
    const view4 = render(<LlmFoundationStatusPanel />)
    await waitFor(() =>
      expect(
        screen.getByRole("status", { name: "LLM provider operational state: Unavailable" })
      ).toBeInTheDocument()
    )
    expect(screen.getByText("Unavailable")).toBeInTheDocument()
    view4.unmount()

    // 5. disabled (missing fields stay Not reported instead of fabricated)
    reqSpy.mockResolvedValueOnce({
      enabled: false,
      configured: false,
      provider: "ollama",
      model: null,
      status: "disabled",
      available: false,
    })
    render(<LlmFoundationStatusPanel />)
    await waitFor(() =>
      expect(
        screen.getByRole("status", { name: "LLM provider operational state: Disabled" })
      ).toBeInTheDocument()
    )
    expect(screen.getByText("Not configured")).toBeInTheDocument()
    expect(screen.getAllByText("Not reported").length).toBeGreaterThanOrEqual(4)
  })

  it("handles HTTP 503 plain errors with bounded retry while omitting retry on HTTP 403/401", async () => {
    const reqSpy = jest.spyOn(ApiClient, "request")
    reqSpy.mockRejectedValueOnce(new ApiError(403, "Forbidden"))

    const view1 = render(<LlmFoundationStatusPanel />)
    await waitFor(() => expect(screen.getByText("Access Denied")).toBeInTheDocument())
    expect(screen.queryByRole("button", { name: /try again/i })).not.toBeInTheDocument()
    view1.unmount()

    reqSpy
      .mockRejectedValueOnce(new ApiError(503, "Service Unavailable"))
      .mockResolvedValueOnce({
        enabled: false,
        configured: false,
        provider: "ollama",
        status: "disabled",
        available: false,
      })

    render(<LlmFoundationStatusPanel />)
    await waitFor(() =>
      expect(screen.getByText("LLM Service Unavailable (HTTP 503)")).toBeInTheDocument()
    )
    fireEvent.click(screen.getByRole("button", { name: /try again/i }))
    await waitFor(() => expect(screen.getByText("Disabled")).toBeInTheDocument())
    expect(reqSpy).toHaveBeenCalledTimes(3)
  })
})
