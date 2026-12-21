import * as React from "react"
import { render, screen, within } from "@testing-library/react"
import { LlmFoundationStatusPanel } from "@/features/ai-foundation"
import {
  ApiClient,
  clearAuthAccessToken,
  normalizeLlmProviderStatusSnapshot,
  normalizeLlmRuntimeContextTelemetry,
} from "@/lib/api"

describe("Day 92 Context Telemetry & Provider Status UI", () => {
  beforeEach(() => {
    clearAuthAccessToken()
    jest.restoreAllMocks()
  })

  it("renders configured, declared, requested, effective context and separates estimated vs unmeasured consumption honestly", async () => {
    jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:latest",
      base_url: "http://127.0.0.1:11434",
      status: "ready",
      available: true,
      provider_available: true,
      model_available: true,
      model_supports_completion: true,
      inference_verified: false,
      context_telemetry: {
        configured_num_ctx_tokens: 2048,
        declared_model_context_tokens: 131072,
        requested_context_tokens: 1024,
        effective_context_window_tokens: 1024,
        context_window_source: "reconciled",
        max_output_tokens: 512,
        max_response_bytes: 262144,
        rag_default_max_context_chunks: 5,
        rag_default_max_context_chars: 8000,
        timeout_seconds: 30,
        metadata_available: true,
        inference_verified: false,
        estimated_consumption_tokens: 912,
        measured_consumption_tokens: null,
        consumption_measurement_source: "estimated_char_heuristic",
        context_consumption_verified: false,
      },
    })

    render(<LlmFoundationStatusPanel />)

    const telemetry = await screen.findByRole("region", { name: /Context window telemetry/i })
    expect(within(telemetry).getByText("source: reconciled")).toBeInTheDocument()
    expect(within(telemetry).getByText("Consumption: Not Verified")).toBeInTheDocument()
    expect(within(telemetry).getByText("2048 tokens")).toBeInTheDocument()
    expect(within(telemetry).getByText("131072 tokens")).toBeInTheDocument()
    expect(within(telemetry).getAllByText("1024 tokens")).toHaveLength(2)
    expect(within(telemetry).getByText("~912 tokens (Estimate)")).toBeInTheDocument()
    expect(within(telemetry).getByText("Unmeasured")).toBeInTheDocument()
    expect(within(telemetry).getByText(/5 chunks \/ 8000 chars/i)).toBeInTheDocument()
    expect(screen.queryByText("Ready")).not.toBeInTheDocument()
  })

  it("distinguishes provider-reported usage from estimates while keeping consumption verification false", async () => {
    jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
      enabled: true,
      configured: true,
      provider: "ollama",
      model: "llama3.2:latest",
      status: "ready",
      available: true,
      provider_available: true,
      model_available: true,
      model_supports_completion: true,
      inference_verified: true,
      context_telemetry: {
        configured_num_ctx_tokens: 2048,
        declared_model_context_tokens: 131072,
        requested_context_tokens: null,
        effective_context_window_tokens: 2048,
        context_window_source: "reconciled",
        max_output_tokens: 512,
        timeout_seconds: 30,
        metadata_available: true,
        inference_verified: true,
        estimated_consumption_tokens: 1135,
        measured_consumption_tokens: 993,
        consumption_measurement_source: "provider_reported_usage",
        context_consumption_verified: false,
      },
    })

    render(<LlmFoundationStatusPanel />)

    const telemetry = await screen.findByRole("region", { name: /Context window telemetry/i })
    expect(within(telemetry).getByText("~1135 tokens (Estimate)")).toBeInTheDocument()
    expect(
      within(telemetry).getByText("993 tokens (provider_reported_usage)")
    ).toBeInTheDocument()
    expect(within(telemetry).getByText("Not requested")).toBeInTheDocument()
    expect(within(telemetry).getByText("Consumption: Not Verified")).toBeInTheDocument()
  })

  it("renders honest unavailable/not-reported states when telemetry fields or object are absent", async () => {
    jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
      enabled: false,
      configured: false,
      provider: "ollama",
      model: null,
      status: "disabled",
      available: false,
      context_telemetry: {
        configured_num_ctx_tokens: null,
        declared_model_context_tokens: null,
        requested_context_tokens: null,
        effective_context_window_tokens: null,
        context_window_source: "unconfigured",
        context_consumption_verified: false,
      },
    })

    const { rerender } = render(<LlmFoundationStatusPanel />)

    const telemetry = await screen.findByRole("region", { name: /Context window telemetry/i })
    expect(within(telemetry).getByText("source: unconfigured")).toBeInTheDocument()
    expect(within(telemetry).getByText("Not configured")).toBeInTheDocument()
    expect(within(telemetry).getByText("Not reported")).toBeInTheDocument()
    expect(within(telemetry).getByText("Not requested")).toBeInTheDocument()
    expect(within(telemetry).getByText("Unavailable")).toBeInTheDocument()
    expect(within(telemetry).getByText("Not estimated")).toBeInTheDocument()
    expect(within(telemetry).getByText("Unmeasured")).toBeInTheDocument()

    jest.spyOn(ApiClient, "request").mockResolvedValueOnce({
      enabled: false,
      configured: false,
      provider: "ollama",
      model: null,
      status: "disabled",
      available: false,
    })
    rerender(<LlmFoundationStatusPanel endpoint="/api/v1/llm/status?v=2" />)
    expect(
      await screen.findByText(/Detailed context window telemetry: Not reported by backend/i)
    ).toBeInTheDocument()
  })

  it("fails closed on malformed telemetry invariants (verified=true, effective > min bound, unmeasured with measured count, forbidden keys)", () => {
    expect(() =>
      normalizeLlmRuntimeContextTelemetry({
        configured_num_ctx_tokens: 2048,
        context_consumption_verified: true,
      })
    ).toThrow(/context_consumption_verified/i)

    expect(() =>
      normalizeLlmRuntimeContextTelemetry({
        configured_num_ctx_tokens: 2048,
        declared_model_context_tokens: 131072,
        effective_context_window_tokens: 4096,
        context_consumption_verified: false,
      })
    ).toThrow(/exceeds bounds/i)

    expect(() =>
      normalizeLlmRuntimeContextTelemetry({
        consumption_measurement_source: "unmeasured",
        measured_consumption_tokens: 420,
        context_consumption_verified: false,
      })
    ).toThrow(/inconsistent with unmeasured/i)

    expect(() =>
      normalizeLlmProviderStatusSnapshot({
        enabled: true,
        configured: true,
        provider: "ollama",
        model: "llama3.2:latest",
        status: "ready",
        available: true,
        context_telemetry: {
          configured_num_ctx_tokens: -10,
          context_consumption_verified: false,
        },
      })
    ).toThrow(/Malformed response/i)

    expect(() =>
      normalizeLlmRuntimeContextTelemetry({
        configured_num_ctx_tokens: 2048,
        api_key: "sk-leaked",
      })
    ).toThrow(/Malformed response/i)
  })
})
