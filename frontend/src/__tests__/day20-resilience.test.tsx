import React from 'react'
import { act, render, renderHook, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import {
  ApiClient,
  ApiError,
  checkHealth,
  classifyApiFailure,
  fetchNormalizedEventById,
  ingestSecurityEvent,
  isAbortError,
  queryNormalizedEvents,
} from '@/lib/api'
import { ErrorState } from '@/components/ui/error-state'
import { HealthCheck } from '@/components/health-check'
import { EventIngestionForm, ProviderStatusPanel } from '@/features/events'
import { AiProviderStatusPanel } from '@/features/system'
import { useApiRequest } from '@/hooks/use-api-request'
import { useHealthCheck } from '@/hooks/use-health-check'
import { useReadiness } from '@/hooks/use-readiness'

const mockFetch = jest.fn()

beforeEach(() => {
  jest.clearAllMocks()
  mockFetch.mockReset()
  global.fetch = mockFetch as unknown as typeof fetch
})

// ---------------------------------------------------------------------------
// 1. Empty 2xx body, Content-Type validation, HTTP 201/202/204/409/502, & abort
// ---------------------------------------------------------------------------
describe('Day 20 API client empty body, content-type, and abort forwarding', () => {
  it('handles HTTP 200/201/202/204 empty bodies and Content-Length: 0 without JSON parse failure', async () => {
    mockFetch
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => '   ',
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 201,
        headers: new Headers({ 'content-length': '0' }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 202,
        headers: new Headers({ 'content-type': 'text/plain' }),
        text: async () => '',
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 204,
        headers: new Headers(),
      })

    await expect(ApiClient.get('/api/v1/empty-200')).resolves.toBeUndefined()
    await expect(ApiClient.post('/api/v1/created-201', { ok: true })).resolves.toBeUndefined()
    await expect(ApiClient.post('/api/v1/accepted-202', { ok: true })).resolves.toBeUndefined()
    await expect(ApiClient.delete('/api/v1/deleted-204')).resolves.toBeUndefined()
  })

  it('parses valid application/problem+json or text() JSON and rejects unexpected non-JSON content types cleanly', async () => {
    mockFetch
      .mockResolvedValueOnce({
        ok: true,
        status: 201,
        headers: new Headers({ 'content-type': 'application/json; charset=utf-8' }),
        text: async () => '{"ingestion_id":"ing-201","status":"accepted"}',
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'text/html; charset=utf-8' }),
        text: async () => '<html><body>Bad Gateway Proxy Page secret_token=abc</body></html>',
      })

    await expect(
      ingestSecurityEvent({ source_type: 'sysmon', sensor_id: 's1' })
    ).resolves.toMatchObject({ ingestion_id: 'ing-201', status: 'accepted' })

    let unexpectedErr: unknown
    try {
      await ApiClient.get('/health')
    } catch (err) {
      unexpectedErr = err
    }
    expect(unexpectedErr).toBeInstanceOf(Error)
    expect((unexpectedErr as Error).message).toBe(
      'Unexpected response content type received from backend.'
    )
    expect((unexpectedErr as Error).message).not.toContain('secret_token')
  })

  it('forwards manual external AbortSignal abort alongside timeout signal', async () => {
    const manualController = new AbortController()
    mockFetch.mockImplementationOnce((_url: string, init?: RequestInit) => {
      return new Promise((_resolve, reject) => {
        if (init?.signal?.aborted) {
          reject(new DOMException('Manually aborted', 'AbortError'))
          return
        }
        init?.signal?.addEventListener('abort', () => {
          reject(new DOMException('Manually aborted', 'AbortError'))
        })
      })
    })

    const requestPromise = ApiClient.get('/api/v1/system/info', {
      signal: manualController.signal,
    })
    manualController.abort()

    let caught: unknown
    try {
      await requestPromise
    } catch (err) {
      caught = err
    }
    expect(isAbortError(caught)).toBe(true)
    expect(classifyApiFailure(caught).category).toBe('timeout')
  })

  it('validates malformed health, ingestion, event-by-id, and normalized list payloads safely', async () => {
    mockFetch
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => '[{"status":"ok"}]',
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => '{"ingestion_id":"   ","status":"accepted"}',
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => ({ items: [], count: -1, limit: Number.NaN, total: -5 }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => '[{"ingestion_id":"ing-1"}]',
      })

    const healthRes = await checkHealth()
    expect(healthRes.status).toBe('unavailable')

    await expect(ingestSecurityEvent({ a: 1 })).rejects.toThrow(
      /Malformed response from event ingestion endpoint/i
    )

    // Note JSON.parse turns literal NaN into invalid JSON unless mocked via .json(),
    // so verify negative numbers on real JSON parse here:
    const normalizedList = await queryNormalizedEvents({ limit: 10 })
    expect(normalizedList).toMatchObject({
      items: [],
      count: 0,
      limit: 10,
      has_more: false,
    })
    expect(normalizedList.total).toBeUndefined()

    await expect(fetchNormalizedEventById('evt-1')).rejects.toThrow(
      /Malformed response from normalized event endpoint/i
    )
  })

  it('classifies HTTP 409 conflict and HTTP 502 bad gateway with optional correlation ID', async () => {
    mockFetch
      .mockResolvedValueOnce({
        ok: false,
        status: 409,
        statusText: 'Conflict',
        headers: new Headers({ 'X-Request-ID': 'cid-409-dup' }),
        json: async () => ({ message: 'Duplicate ingestion_id' }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 502,
        statusText: 'Bad Gateway',
        headers: new Headers({ 'X-Correlation-ID': 'cid-502-gw' }),
        json: async () => {
          throw new SyntaxError('Not JSON')
        },
      })

    await expect(ApiClient.post('/api/v1/events/ingest', {})).rejects.toMatchObject({
      status: 409,
      correlationId: 'cid-409-dup',
      userMessage: expect.stringMatching(/duplicate ingestion id/i),
    })

    let err502: unknown
    try {
      await ApiClient.get('/ready')
    } catch (err) {
      err502 = err
    }
    expect(err502).toBeInstanceOf(ApiError)
    const classified502 = classifyApiFailure(err502)
    expect(classified502).toMatchObject({
      category: 'server',
      correlationId: 'cid-502-gw',
    })
  })
})

// ---------------------------------------------------------------------------
// 2. Correlation ID propagation in hooks & UI error states
// ---------------------------------------------------------------------------
describe('Day 20 correlation ID propagation & accessible error presentation', () => {
  it('propagates valid correlation ID into useApiRequest, useHealthCheck, and useReadiness and clears it on retry/recovery', async () => {
    const failingFetcher = jest
      .fn()
      .mockRejectedValueOnce(new ApiError(500, 'Internal Server Error', undefined, 'req-hook-500'))
      .mockResolvedValueOnce({ supported: true, providers: [] })

    const { result } = renderHook(() => useApiRequest(failingFetcher))
    await act(async () => {
      await result.current.execute()
    })
    expect(result.current.status).toBe('error')
    expect(result.current.errorCorrelationId).toBe('req-hook-500')

    await act(async () => {
      await result.current.execute()
    })
    expect(result.current.status).toBe('success')
    expect(result.current.errorCorrelationId).toBeNull()

    // checkHealth & checkReadiness real fetch path
    mockFetch
      .mockResolvedValueOnce({
        ok: false,
        status: 500,
        statusText: 'Internal Server Error',
        headers: new Headers({ 'X-Request-ID': 'health-err-500' }),
        json: async () => ({ message: 'Internal Server Error' }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'X-Request-ID': 'health-ok-200' }),
        text: async () => '{"status":"ok","service":"autosoc-backend"}',
      })

    const { result: healthHook } = renderHook(() => useHealthCheck())
    await waitFor(() => expect(healthHook.current.status).toBe('unavailable'))
    expect(healthHook.current.errorCorrelationId).toBe('health-err-500')

    await act(async () => {
      await healthHook.current.retry()
    })
    expect(healthHook.current.status).toBe('connected')
    expect(healthHook.current.errorCorrelationId).toBeNull()

    // Readiness 503 degraded preserves dependency booleans and does NOT show unavailable error
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 503,
      statusText: 'Service Unavailable',
      headers: new Headers({ 'X-Request-ID': 'ready-503-cid' }),
      json: async () => ({
        detail: { status: 'degraded', postgres: false, redis: true, qdrant: true, kafka: true },
      }),
    })
    const { result: readinessHook } = renderHook(() => useReadiness())
    await waitFor(() => expect(readinessHook.current.state).toBe('degraded'))
    expect(readinessHook.current.data?.postgres).toBe(false)
    expect(readinessHook.current.errorCorrelationId).toBeNull()
  })

  it('displays Request ID cleanly in ErrorState, HealthCheck, ProviderStatusPanel, AiProviderStatusPanel, and EventIngestionForm only when available', async () => {
    const user = userEvent.setup()

    const { rerender, unmount: unmountErrorState } = render(
      <ErrorState title="Failure" description="Something failed" correlationId="req-ui-001" />
    )
    expect(screen.getByRole('alert')).toHaveTextContent('Request ID: req-ui-001')

    rerender(<ErrorState title="Failure" description="Network down" correlationId={null} />)
    expect(screen.queryByText(/Request ID:/i)).not.toBeInTheDocument()
    unmountErrorState()

    // ProviderStatusPanel & AiProviderStatusPanel
    const { unmount: unmountTi } = render(
      <ProviderStatusPanel
        error="Backend unavailable"
        errorCategory="server"
        errorCorrelationId="ti-cid-503"
        onRetry={jest.fn()}
      />
    )
    expect(screen.getByText('Request ID: ti-cid-503')).toBeInTheDocument()
    unmountTi()

    const { unmount: unmountAi } = render(
      <AiProviderStatusPanel
        fetcher={async () => {
          throw new ApiError(503, 'Service Unavailable', undefined, 'ai-cid-503')
        }}
      />
    )
    await waitFor(() => {
      expect(screen.getByText('Request ID: ai-cid-503')).toBeInTheDocument()
    })
    unmountAi()

    // HealthCheck exposes correlation IDs on liveness/readiness failure without fabricating for network failures
    mockFetch.mockImplementation((input: string) => {
      const url = String(input)
      if (url.endsWith('/health')) {
        return Promise.resolve({
          ok: false,
          status: 500,
          statusText: 'Internal Server Error',
          headers: new Headers({ 'X-Request-ID': 'liveness-cid-500' }),
          json: async () => ({ message: 'Internal Server Error' }),
        })
      }
      return Promise.reject(new TypeError('Failed to fetch'))
    })

    const { unmount: unmountHealth } = render(<HealthCheck />)
    await waitFor(() => {
      expect(screen.getByText('Request ID: liveness-cid-500')).toBeInTheDocument()
    })
    // Network failure on readiness must NOT fabricate a second Request ID
    expect(screen.getAllByText(/Request ID:/i)).toHaveLength(1)
    unmountHealth()

    // EventIngestionForm displays correlation ID on HTTP 422 / 500 failure
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 422,
      statusText: 'Unprocessable Entity',
      headers: new Headers({ 'X-Correlation-ID': 'ingest-422-cid' }),
      json: async () => ({
        message: 'Validation error',
        errors: [{ field: 'body -> sensor_id', message: 'Field required', type: 'missing' }],
      }),
    })

    render(<EventIngestionForm />)
    const textarea = screen.getByLabelText(/Event Payload/i)
    await user.click(textarea)
    await user.paste('{"source_type":"sysmon"}')
    await user.click(screen.getByRole('button', { name: /submit event/i }))

    await waitFor(() => {
      expect(screen.getByText('Request ID: ingest-422-cid')).toBeInTheDocument()
      expect(screen.getByText('body -> sensor_id:')).toBeInTheDocument()
    })
  })
})
