import * as React from "react"
import { fireEvent, render, screen, waitFor } from "@testing-library/react"
import { LlmFoundationStatusPanel } from "@/features/ai-foundation"
import { ApiClient, ApiError, clearAuthAccessToken } from "@/lib/api"

describe("Day 79 LlmFoundationStatusPanel", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("renders loading state then full backend-confirmed ready snapshot without fabricating values", async () => {
    let resolveReq!: (val: unknown) => void
    jest.spyOn(ApiClient, "request").mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveReq = resolve
        })
    )

    render(<LlmFoundationStatusPanel />)
    expect(screen.getByText("Checking AI foundation provider status...")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /refresh llm provider status/i })).toBeDisabled()

    resolveReq({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:1b",
      base_url: "http://127.0.0.1:11434",
      status: "ready",
      available: true,
      provider_available: true,
      model_available: true,
      model_supports_completion: true,
      inference_verified: true,
      runtime_context_tokens: 4096,
      declared_context_tokens: 131072,
      model_metadata: {
        model_name: "llama3.2:1b",
        family: "llama",
        format: "gguf",
        parameter_size: "1.2B",
        quantization_level: "Q8_0",
        context_length: 131072,
        capabilities: ["completion", "tools"],
        supports_completion: true,
        is_embedding_only: false,
      },
      timeout_seconds: 30,
      max_tokens: 512,
      temperature: 0.1,
      capabilities: {
        supports_chat: true,
        supports_json_mode: true,
        supports_structured_output: true,
        supports_streaming: false,
        supports_system_messages: true,
        supported_response_formats: ["text", "json"],
        max_context_tokens: 131072,
      },
      error: null,
      checked_at: "2026-12-15T11:00:00Z",
    })

    await waitFor(() => {
      expect(screen.getByText("Ready")).toBeInTheDocument()
    })
    expect(screen.getByText("LLM Enabled")).toBeInTheDocument()
    expect(screen.getByText("ollama")).toBeInTheDocument()
    expect(screen.getByText("llama3.2:1b")).toBeInTheDocument()
    expect(screen.getByText("4096 / 131072")).toBeInTheDocument()
    expect(screen.getAllByText("Supported").length).toBeGreaterThanOrEqual(2)
    expect(screen.getByText(/llama · 1.2B · Q8_0 · gguf/i)).toBeInTheDocument()
  })

  it("renders disabled, unconfigured, unavailable (503 + embedding-only), and 404 unmounted states honestly", async () => {
    const reqSpy = jest.spyOn(ApiClient, "request")
    reqSpy.mockResolvedValueOnce({
      enabled: false,
      configured: false,
      provider: "ollama",
      model: null,
      status: "disabled",
      available: false,
    })

    const { unmount } = render(<LlmFoundationStatusPanel />)
    await waitFor(() => expect(screen.getByText("Disabled")).toBeInTheDocument())
    expect(screen.getByText("LLM Disabled")).toBeInTheDocument()
    unmount()

    reqSpy.mockResolvedValueOnce({
      enabled: true,
      configured: false,
      provider: "ollama",
      model: null,
      status: "unconfigured",
      available: false,
    })
    const view2 = render(<LlmFoundationStatusPanel />)
    await waitFor(() =>
      expect(
        screen.getByRole("status", { name: "LLM provider operational state: Unconfigured" })
      ).toBeInTheDocument()
    )
    view2.unmount()

    reqSpy.mockRejectedValueOnce(
      new ApiError(503, "Service Unavailable", {
        detail: {
          enabled: true,
          configured: true,
          provider: "ollama",
          model: "all-minilm:latest",
          status: "error",
          available: false,
          model_supports_completion: false,
          model_metadata: {
            model_name: "all-minilm:latest",
            capabilities: ["embedding"],
            supports_completion: false,
            is_embedding_only: true,
          },
          error: {
            category: "unsupported_capability",
            message: "Embedding-only model cannot run chat completion.",
            retryable: false,
          },
        },
      })
    )
    const view3 = render(<LlmFoundationStatusPanel />)
    await waitFor(() => expect(screen.getByText("Error")).toBeInTheDocument())
    expect(screen.getByText("Embedding-Only Model")).toBeInTheDocument()
    expect(screen.getByText(/Embedding-only model cannot run chat completion/i)).toBeInTheDocument()
    view3.unmount()

    reqSpy.mockRejectedValueOnce(new ApiError(404, "Not Found"))
    render(<LlmFoundationStatusPanel />)
    await waitFor(() =>
      expect(
        screen.getByText(/LLM status endpoint not exposed by backend \(HTTP 404\)/i)
      ).toBeInTheDocument()
    )
  })

  it("handles timeout, invalid JSON, 401/403 unauthorized, and 500 server failures without background polling", async () => {
    jest.useFakeTimers()
    const abortErr = Object.assign(new Error("Request aborted"), { name: "AbortError" })
    const reqSpy = jest.spyOn(ApiClient, "request")
    reqSpy.mockRejectedValueOnce(abortErr)

    const view1 = render(<LlmFoundationStatusPanel />)
    await waitFor(() =>
      expect(screen.getByText("Provider Status Request Timed Out")).toBeInTheDocument()
    )
    jest.advanceTimersByTime(60_000)
    expect(reqSpy).toHaveBeenCalledTimes(1)
    view1.unmount()
    jest.useRealTimers()

    reqSpy.mockResolvedValueOnce({ bad: "payload" })
    const view2 = render(<LlmFoundationStatusPanel />)
    await waitFor(() =>
      expect(screen.getByText("Invalid Provider Status Response")).toBeInTheDocument()
    )
    view2.unmount()

    reqSpy.mockRejectedValueOnce(new ApiError(401, "Unauthorized"))
    const view3 = render(<LlmFoundationStatusPanel />)
    await waitFor(() => expect(screen.getByText("Authentication Required")).toBeInTheDocument())
    expect(screen.getByRole("link", { name: /Sign In to Inspect AI Status/i })).toHaveAttribute(
      "href",
      "/login?next=%2Fai-foundation"
    )
    view3.unmount()

    reqSpy
      .mockRejectedValueOnce(new ApiError(500, "Internal Server Error"))
      .mockResolvedValueOnce({
        enabled: true,
        configured: true,
        provider: "ollama",
        model: "llama3.2:1b",
        status: "ready",
        available: true,
      })
    render(<LlmFoundationStatusPanel />)
    await waitFor(() =>
      expect(screen.getByText("Unable to Check LLM Provider Status")).toBeInTheDocument()
    )
    fireEvent.click(screen.getByRole("button", { name: /try again/i }))
    await waitFor(() => expect(screen.getByText("Ready")).toBeInTheDocument())
    expect(reqSpy).toHaveBeenCalledTimes(5)
  })
})
