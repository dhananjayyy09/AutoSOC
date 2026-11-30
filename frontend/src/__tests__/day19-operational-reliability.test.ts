import React from 'react'
import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import {
  ApiClient,
  ApiError,
  classifyApiFailure,
  fetchNormalizedEventEnrichment,
  isAbortError,
  isNetworkError,
  mapNormalizedEventResponse,
} from '@/lib/api'
import { HealthCheck } from '@/components/health-check'
import { EnrichmentContextPanel, ProviderStatusPanel } from '@/features/events'
import type { EventEnrichmentContext, NormalizedEventResponse, ThreatIntelProviderStatus } from '@/types'

const mockFetch = jest.fn()

beforeEach(() => {
  jest.clearAllMocks()
  jest.useRealTimers()
  mockFetch.mockReset()
  global.fetch = mockFetch as unknown as typeof fetch
})

afterEach(() => {
  jest.useRealTimers()
})

// ---------------------------------------------------------------------------
// 1. API client HTTP matrix, empty / 204, invalid JSON, network, & timeout
// ---------------------------------------------------------------------------
describe('Day 19 API client reliability & error matrix', () => {
  it('handles valid JSON 200 responses and empty HTTP 204 responses cleanly', async () => {
    mockFetch
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'X-Request-ID': 'req-ok-200' }),
        json: async () => ({ status: 'ok', count: 3 }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 204,
        headers: new Headers({ 'X-Request-ID': 'req-ok-204' }),
      })

    await expect(ApiClient.get<{ status: string; count: number }>('/api/v1/system/info')).resolves.toEqual({
      status: 'ok',
      count: 3,
    })
    await expect(ApiClient.delete('/api/v1/events/item-1')).resolves.toBeUndefined()
  })

  it('rejects invalid or empty non-204 JSON responses without leaking raw body text', async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers(),
      json: async () => {
        throw new SyntaxError('Unexpected end of JSON input secret_internal_html')
      },
    })

    await expect(ApiClient.get('/api/v1/system/info')).rejects.toThrow(
      'Invalid JSON response received from backend.'
    )
  })

  it.each([
    [400, 'Bad Request', 'http', /HTTP 400/i],
    [401, 'Unauthorized', 'http', /permission/i],
    [403, 'Forbidden', 'http', /permission/i],
    [404, 'Not Found', 'http', /not found/i],
    [422, 'Unprocessable Entity', 'validation', /failed validation/i],
    [429, 'Too Many Requests', 'http', /HTTP 429/i],
    [500, 'Internal Server Error', 'server', /unexpected error/i],
    [503, 'Service Unavailable', 'server', /unavailable/i],
  ])(
    'maps HTTP %i responses into structured ApiError and sanitized category %s',
    async (status, statusText, expectedCategory, expectedMessagePattern) => {
      mockFetch.mockResolvedValueOnce({
        ok: false,
        status,
        statusText,
        headers: new Headers({ 'X-Request-ID': `cid-${status}` }),
        json: async () => ({
          message: `${statusText} INTERNAL_DB_PASSWORD=topsecret`,
          errors:
            status === 422
              ? [{ field: 'body -> sensor_id', message: 'Bearer secret-leak', type: 'value_error' }]
              : undefined,
        }),
      })

      let caught: unknown
      try {
        await ApiClient.post('/api/v1/events/ingest', { sensor_id: '' })
      } catch (err) {
        caught = err
      }

      expect(caught).toBeInstanceOf(ApiError)
      const apiErr = caught as ApiError
      expect(apiErr.status).toBe(status)
      expect(apiErr.correlationId).toBe(`cid-${status}`)
      expect(apiErr.userMessage).toMatch(expectedMessagePattern)
      expect(apiErr.userMessage).not.toContain('INTERNAL_DB_PASSWORD')
      expect(apiErr.userMessage).not.toContain('topsecret')

      if (status === 422) {
        expect(apiErr.validationErrors).toEqual([
          { field: 'body -> sensor_id', message: 'Bearer [REDACTED]', type: 'value_error' },
        ])
      }

      const classified = classifyApiFailure(apiErr)
      expect(classified.category).toBe(expectedCategory)
      expect(classified.userMessage).not.toContain('INTERNAL_DB_PASSWORD')
    }
  )

  it('classifies network errors and AbortController timeouts cleanly', async () => {
    const netErr = new TypeError('Failed to fetch')
    mockFetch.mockRejectedValueOnce(netErr)

    await expect(ApiClient.get('/health')).rejects.toThrow(TypeError)
    expect(isNetworkError(netErr)).toBe(true)
    expect(classifyApiFailure(netErr).category).toBe('network')

    jest.useFakeTimers()
    mockFetch.mockImplementationOnce((_url: string, init?: RequestInit) => {
      return new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(new DOMException('The operation was aborted', 'AbortError'))
        })
      })
    })

    const pending = ApiClient.get('/health', {}, 250)
    jest.advanceTimersByTime(300)

    let timeoutErr: unknown
    try {
      await pending
    } catch (err) {
      timeoutErr = err
    }

    expect(isAbortError(timeoutErr)).toBe(true)
    expect(classifyApiFailure(timeoutErr).category).toBe('timeout')
  })
})

// ---------------------------------------------------------------------------
// 2. Correlation ID regression (backend X-Request-ID / X-Correlation-ID contract)
// ---------------------------------------------------------------------------
describe('Day 19 correlation ID contract regression', () => {
  it('extracts valid X-Request-ID, falls back to X-Correlation-ID when X-Request-ID is absent/blank, and never fabricates missing IDs', async () => {
    mockFetch
      .mockResolvedValueOnce({
        ok: false,
        status: 500,
        statusText: 'Internal Server Error',
        headers: new Headers({ 'X-Request-ID': 'req_2026.11-30_abc' }),
        json: async () => ({ message: 'Internal Server Error' }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 503,
        statusText: 'Service Unavailable',
        headers: new Headers({ 'X-Request-ID': '   ', 'X-Correlation-ID': 'corr-fallback-01' }),
        json: async () => ({ detail: { status: 'degraded' } }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 404,
        statusText: 'Not Found',
        // Missing headers object completely must never crash the client
        json: async () => ({ message: 'Not found' }),
      })

    const errors: ApiError[] = []
    for (const path of ['/a', '/b', '/c']) {
      try {
        await ApiClient.get(path)
      } catch (err) {
        errors.push(err as ApiError)
      }
    }

    expect(errors[0].correlationId).toBe('req_2026.11-30_abc')
    expect(errors[1].correlationId).toBe('corr-fallback-01')
    expect(errors[2].correlationId).toBeUndefined()
  })

  it.each([
    ['has spaces in id'],
    ['bad/path/id'],
    ['x'.repeat(65)],
    ['semi;colon=1'],
  ])('rejects unsafe backend correlation header value %p', async (unsafeHeader) => {
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 500,
      statusText: 'Internal Server Error',
      headers: new Headers({ 'X-Request-ID': unsafeHeader }),
      json: async () => ({ message: 'Internal Server Error' }),
    })

    let caught: unknown
    try {
      await ApiClient.get('/api/v1/system/info')
    } catch (err) {
      caught = err
    }

    expect(caught).toBeInstanceOf(ApiError)
    expect((caught as ApiError).correlationId).toBeUndefined()
  })
})

// ---------------------------------------------------------------------------
// 3. HealthCheck component & hook end-to-end reliability
// ---------------------------------------------------------------------------
describe('Day 19 HealthCheck end-to-end reliability & stale response guards', () => {
  it('supports loading -> degraded -> unavailable -> recovery lifecycle and stale out-of-order protection', async () => {
    const user = userEvent.setup()

    let resolveInitialHealth!: (val: unknown) => void
    let resolveInitialReady!: (val: unknown) => void
    let resolveSecondHealth!: (val: unknown) => void
    let resolveSecondReady!: (val: unknown) => void

    let healthCalls = 0
    let readyCalls = 0

    mockFetch.mockImplementation((input: string) => {
      const url = String(input)
      if (url.endsWith('/health')) {
        healthCalls += 1
        if (healthCalls === 1) {
          return new Promise((r) => {
            resolveInitialHealth = r
          })
        }
        if (healthCalls === 2) {
          return new Promise((r) => {
            resolveSecondHealth = r
          })
        }
        if (healthCalls === 3) {
          return Promise.reject(new TypeError('Failed to fetch'))
        }
        return Promise.resolve({
          ok: true,
          status: 200,
          headers: new Headers({ 'X-Request-ID': 'health-recovered' }),
          json: async () => ({ status: 'ok', service: 'autosoc-backend' }),
        })
      }
      if (url.endsWith('/ready')) {
        readyCalls += 1
        if (readyCalls === 1) {
          return new Promise((r) => {
            resolveInitialReady = r
          })
        }
        if (readyCalls === 2) {
          return new Promise((r) => {
            resolveSecondReady = r
          })
        }
        if (readyCalls === 3) {
          return Promise.resolve({
            ok: false,
            status: 503,
            statusText: 'Service Unavailable',
            headers: new Headers({ 'X-Request-ID': 'ready-degraded-no-deps' }),
            json: async () => ({ detail: { status: 'degraded' } }),
          })
        }
        return Promise.resolve({
          ok: true,
          status: 200,
          headers: new Headers({ 'X-Request-ID': 'ready-recovered' }),
          json: async () => ({
            status: 'ok',
            postgres: true,
            redis: true,
            qdrant: true,
            kafka: true,
          }),
        })
      }
      throw new Error(`Unexpected URL: ${url}`)
    })

    const { unmount } = render(React.createElement(HealthCheck))

    // Initial loading state
    expect(screen.getByText('Checking process...')).toBeInTheDocument()
    expect(screen.getByText('CHECKING...')).toBeInTheDocument()
    expect(screen.getAllByText('Checking...')).toHaveLength(4)

    // Trigger immediate Refresh so initial mount requests become stale
    await user.click(screen.getByRole('button', { name: /refresh system status/i }))
    expect(healthCalls).toBe(2)
    expect(readyCalls).toBe(2)

    // Second (newer) responses resolve first with healthy/degraded mix
    await act(async () => {
      resolveSecondHealth({
        ok: true,
        status: 200,
        json: async () => ({ status: 'ok', service: 'autosoc-backend' }),
      })
      resolveSecondReady({
        ok: false,
        status: 503,
        statusText: 'Service Unavailable',
        json: async () => ({
          detail: {
            status: 'degraded',
            postgres: false,
            redis: true,
            qdrant: true,
            kafka: true,
          },
        }),
      })
    })

    expect(screen.getByText('Backend Connected')).toBeInTheDocument()
    expect(screen.getByText('DEGRADED / NOT READY')).toBeInTheDocument()
    expect(screen.getByText('Not Ready')).toBeInTheDocument()

    // Initial (stale) responses arrive late with failure — must NOT overwrite newer state
    await act(async () => {
      resolveInitialHealth({
        ok: false,
        status: 500,
        statusText: 'Internal Server Error',
        json: async () => ({ message: 'stale' }),
      })
      resolveInitialReady({
        ok: false,
        status: 500,
        statusText: 'Internal Server Error',
        json: async () => ({ message: 'stale' }),
      })
    })

    expect(screen.getByText('Backend Connected')).toBeInTheDocument()
    expect(screen.getByText('DEGRADED / NOT READY')).toBeInTheDocument()

    // Call 3: Refresh -> network failure on health + missing dependency booleans on 503 readiness
    await user.click(screen.getByRole('button', { name: /refresh system status/i }))
    await waitFor(() => {
      expect(screen.getByText('Backend Unavailable')).toBeInTheDocument()
      expect(screen.getByText(/unable to reach the server/i)).toBeInTheDocument()
      expect(screen.getByText('DEGRADED / NOT READY')).toBeInTheDocument()
      expect(screen.getAllByText('Unknown')).toHaveLength(4)
      expect(screen.getByText(/stale — latest check failed/i)).toBeInTheDocument()
    })

    // Call 4: Recovery when dependencies become healthy clears stale marker
    await user.click(screen.getByRole('button', { name: /refresh system status/i }))
    await waitFor(() => {
      expect(screen.getByText('Backend Connected')).toBeInTheDocument()
      expect(screen.getByText('READY')).toBeInTheDocument()
      expect(screen.getAllByText('Ready')).toHaveLength(4)
    })
    expect(screen.queryByText(/stale — latest check failed/i)).not.toBeInTheDocument()

    unmount()
  })

  it('unmounts cleanly while slow health/readiness requests are still pending', async () => {
    mockFetch.mockImplementation(() => new Promise(() => {}))
    const consoleErrorSpy = jest.spyOn(console, 'error').mockImplementation(() => {})

    const { unmount } = render(React.createElement(HealthCheck))
    expect(screen.getByText('Checking process...')).toBeInTheDocument()
    unmount()

    expect(consoleErrorSpy).not.toHaveBeenCalled()
    consoleErrorSpy.mockRestore()
  })
})

// ---------------------------------------------------------------------------
// 4. Provider, Enrichment, UNKNOWN confidence, & Accessibility consistency
// ---------------------------------------------------------------------------
describe('Day 19 Provider & Enrichment UI invariants and accessibility', () => {
  it('never labels status=disabled or unconfigured providers as Live TI and separates empty vs error vs loading semantics', () => {
    const providers: ThreatIntelProviderStatus[] = [
      {
        provider_id: 'virustotal',
        provider_name: 'VirusTotal',
        enabled: true,
        status: 'disabled',
        is_live: true, // contradictory flag when status is disabled
      },
      {
        provider_id: 'abuseipdb',
        provider_name: 'AbuseIPDB',
        enabled: true,
        configured: false,
        status: 'unconfigured',
        is_live: true,
      },
      {
        provider_id: 'autosoc.mock_ti_fixture',
        provider_name: 'Synthetic Fixture TI',
        enabled: true,
        configured: true,
        status: 'healthy',
        is_mock: true,
        is_live: false,
        last_duration_ms: -10,
        retry_count: Number.NaN,
      },
    ]

    const { container, rerender } = render(
      React.createElement(ProviderStatusPanel, {
        providers,
        tiEnabled: true,
        onRetry: jest.fn(),
      })
    )

    expect(screen.queryByText('Live TI')).not.toBeInTheDocument()
    expect(screen.getByText('Mock Fixture')).toBeInTheDocument()
    expect(screen.getByText('Unconfigured')).toBeInTheDocument()
    expect(screen.getAllByText('Disabled').length).toBeGreaterThanOrEqual(1)
    expect(screen.getByRole('group', { name: 'Provider status for VirusTotal' })).toBeInTheDocument()
    expect(screen.queryByText(/-10ms/)).not.toBeInTheDocument()
    expect(screen.queryByText(/NaN/)).not.toBeInTheDocument()

    // Decorative icons inside SVG elements should carry aria-hidden="true"
    const svgs = Array.from(container.querySelectorAll('svg'))
    expect(svgs.length).toBeGreaterThan(0)
    expect(svgs.every((svg) => svg.getAttribute('aria-hidden') === 'true')).toBe(true)

    // Loading state semantics
    rerender(React.createElement(ProviderStatusPanel, { isLoading: true }))
    expect(screen.getByRole('status', { name: /checking ti provider operational status/i })).toBeInTheDocument()

    // Empty state is distinct from error state
    rerender(React.createElement(ProviderStatusPanel, { providers: [], backendSupported: true }))
    expect(screen.getByRole('status', { name: 'No TI providers reported' })).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()

    rerender(
      React.createElement(ProviderStatusPanel, {
        error: 'Backend error',
        errorCategory: 'server',
        onRetry: jest.fn(),
      })
    )
    expect(screen.getByRole('alert')).toHaveTextContent('Backend error loading TI provider status')
    expect(screen.getByRole('button', { name: /try again/i })).toBeInTheDocument()
  })

  it('suppresses UNKNOWN confidence and invalid (>100 / negative / NaN) confidence in normalization and UI', async () => {
    const backendPayload = {
      enrichment_status: 'enriched_partial',
      provider: 'autosoc.ti',
      live_lookup_performed: false,
      observables: [
        {
          observable: 'unknown-conf.example.com',
          observable_type: 'domain',
          verdict: 'unknown',
          confidence: 0.77, // must be suppressed for UNKNOWN verdict
          lookup_status: 'no_data',
          processing_duration_ms: -5,
          retry_count: -1,
        },
        {
          observable: 'invalid-high-conf.example.com',
          observable_type: 'domain',
          verdict: 'suspicious',
          confidence: 150, // > 100 invalid percentage in UI
          lookup_status: 'success',
          evidence_summary: 'Observed in fixture feed',
          processing_duration_ms: 12.5,
          retry_count: 1,
        },
      ],
      warnings: [],
      errors: [],
    }

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers(),
      json: async () => backendPayload,
    })

    const mapped = await fetchNormalizedEventEnrichment('evt-day19-conf')
    expect(mapped.observables?.[0].confidence).toBeNull()
    expect(mapped.observables?.[0].processing_duration_ms).toBeNull()
    expect(mapped.observables?.[0].retry_count).toBeNull()

    // Direct component rendering guard even if raw props carry UNKNOWN + numeric confidence
    const directProps: EventEnrichmentContext = {
      status: 'enriched',
      observables: [
        {
          observable: 'direct-unknown.example.com',
          observable_type: 'domain',
          verdict: 'UNKNOWN',
          confidence: 0.91,
          lookup_status: 'no_result',
        },
        mapped.observables![1],
      ],
    }

    render(React.createElement(EnrichmentContextPanel, { enrichment: directProps }))
    expect(screen.getByText('verdict: UNKNOWN')).toBeInTheDocument()
    expect(screen.queryByText(/Confidence:/i)).not.toBeInTheDocument()
    expect(screen.getByText('Duration: 12.5ms')).toBeInTheDocument()
    expect(screen.getByText('Retries: 1')).toBeInTheDocument()
  })

  it('maps real Day 18 backend NormalizedEventResponse cleanly without fabricating missing fields', () => {
    const wireEvent: NormalizedEventResponse = {
      event_id: null,
      ingestion_id: 'ing-day19-1',
      raw_envelope_id: 42,
      timestamp: null,
      source_type: 'custom',
      sensor_id: 'sensor-a',
      event_category: null,
      event_type: null,
      host: null,
      metadata: {},
      normalization_status: 'failed',
      normalization_errors: ['Missing timestamp'],
      normalization_warnings: [],
      enrichment_status: null,
      enrichment: null,
      created_at: '2026-11-30T00:00:00Z',
    }

    const mapped = mapNormalizedEventResponse(wireEvent)
    expect(mapped.event_id).toBeNull()
    expect(mapped.enrichment).toBeNull()
    expect(mapped.errors).toEqual(['Missing timestamp'])
  })
})
