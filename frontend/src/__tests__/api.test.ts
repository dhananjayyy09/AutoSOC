import {
  ApiClient,
  ApiError,
  buildNormalizedEventsQueryString,
  checkHealth,
  checkReadiness,
  checkSystemInfo,
  classifyApiFailure,
  fetchNormalizedEventById,
  fetchNormalizedEventEnrichment,
  fetchNormalizedEvents,
  fetchRecentEvents,
  fetchThreatIntelProvidersStatus,
  ingestSecurityEvent,
  isAbortError,
  isNetworkError,
  queryNormalizedEvents,
  resolveApiBaseUrl,
  retryNormalizedEventEnrichment,
} from '@/lib/api'
import type { SystemInfoResponse } from '@/types'

// Mock fetch globally
global.fetch = jest.fn()

beforeEach(() => jest.clearAllMocks())

// ---------------------------------------------------------------------------
// ApiError
// ---------------------------------------------------------------------------
describe('ApiError', () => {
  it('should produce a user message for 500', () => {
    const err = new ApiError(500, 'Internal Server Error')
    expect(err.userMessage).toMatch(/unexpected error/i)
  })

  it('should produce a user message for 503', () => {
    const err = new ApiError(503, 'Service Unavailable')
    expect(err.userMessage).toMatch(/unavailable/i)
  })

  it('should produce a user message for 404', () => {
    const err = new ApiError(404, 'Not Found')
    expect(err.userMessage).toMatch(/not found/i)
  })

  it('should produce a user message for 401', () => {
    const err = new ApiError(401, 'Unauthorized')
    expect(err.userMessage).toMatch(/permission/i)
  })

  it('should produce a generic user message for other codes', () => {
    const err = new ApiError(418, "I'm a teapot")
    expect(err.userMessage).toMatch(/HTTP 418/i)
  })
})

// ---------------------------------------------------------------------------
// Error classification helpers
// ---------------------------------------------------------------------------
describe('isAbortError / isNetworkError', () => {
  it('isAbortError returns true for AbortError DOMException', () => {
    const err = new DOMException('The operation was aborted', 'AbortError')
    expect(isAbortError(err)).toBe(true)
    expect(isNetworkError(err)).toBe(true)
  })

  it('isAbortError returns false for generic Error', () => {
    expect(isAbortError(new Error('nope'))).toBe(false)
  })

  it('isNetworkError returns true for TypeError with "fetch" in message', () => {
    expect(isNetworkError(new TypeError('Failed to fetch'))).toBe(true)
  })

  it('isNetworkError returns false for plain Error', () => {
    expect(isNetworkError(new Error('Something else'))).toBe(false)
  })
})

describe('classifyApiFailure', () => {
  it('distinguishes timeout, network, validation, server, HTTP, and generic errors safely', () => {
    const timeoutRes = classifyApiFailure(new DOMException('Aborted', 'AbortError'))
    expect(timeoutRes.category).toBe('timeout')
    expect(timeoutRes.label).toBe('Request Timed Out')
    expect(timeoutRes.userMessage).toMatch(/timed out/i)

    const networkRes = classifyApiFailure(new TypeError('Failed to fetch'))
    expect(networkRes.category).toBe('network')
    expect(networkRes.label).toBe('Network Error')
    expect(networkRes.userMessage).toMatch(/unable to reach/i)

    const validationRes = classifyApiFailure(new ApiError(422, 'Unprocessable Entity'))
    expect(validationRes.category).toBe('validation')

    const serverRes = classifyApiFailure(new ApiError(503, 'Service Unavailable'))
    expect(serverRes.category).toBe('server')
    expect(serverRes.label).toBe('Service Unavailable')

    const genericRes = classifyApiFailure(new Error('SECRET_DB_STACK_TRACE'))
    expect(genericRes.category).toBe('unknown')
    expect(genericRes.userMessage).not.toContain('SECRET_DB_STACK_TRACE')
  })
})

// ---------------------------------------------------------------------------
// ApiClient.get
// ---------------------------------------------------------------------------
describe('ApiClient.get', () => {
  it('should make a successful GET request', async () => {
    const mockData = { status: 'ok', service: 'autosoc-backend' }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: true,
      json: async () => mockData,
    })

    const result = await ApiClient.get('/health')
    expect(global.fetch).toHaveBeenCalledWith(
      'http://localhost:8000/health',
      expect.objectContaining({
        method: 'GET',
        headers: expect.objectContaining({ 'Content-Type': 'application/json' }),
      })
    )
    expect(result).toEqual(mockData)
  })

  it('should normalize endpoints lacking a leading slash', async () => {
    const mockData = { status: 'ok' }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => mockData })

    await ApiClient.get('health')

    expect(global.fetch).toHaveBeenCalledWith(
      'http://localhost:8000/health',
      expect.anything()
    )
  })

  it('should throw ApiError on non-OK response', async () => {
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: false,
      status: 500,
      statusText: 'Internal Server Error',
      json: async () => ({ detail: 'server error' }),
    })

    await expect(ApiClient.get('/health')).rejects.toThrow('API Error: 500 Internal Server Error')
  })

  it('should throw ApiError even when body is not JSON', async () => {
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: false,
      status: 502,
      statusText: 'Bad Gateway',
      json: async () => { throw new Error('Not JSON') },
    })

    await expect(ApiClient.get('/health')).rejects.toThrow('API Error: 502 Bad Gateway')
  })

  it('should throw a clean error when HTTP 200 body is invalid JSON', async () => {
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: true,
      json: async () => {
        throw new SyntaxError('Unexpected token < in JSON')
      },
    })

    await expect(ApiClient.get('/health')).rejects.toThrow('Invalid JSON response received from backend.')
  })

  it('should rethrow on request abort', async () => {
    ;(global.fetch as jest.Mock).mockImplementationOnce(() => {
      return Promise.reject(new DOMException('The operation was aborted', 'AbortError'))
    })

    await expect(ApiClient.get('/health', {}, 100)).rejects.toThrow()
  })
})

// ---------------------------------------------------------------------------
// ApiClient.post / put / delete
// ---------------------------------------------------------------------------
describe('ApiClient.post', () => {
  it('should serialize body as JSON', async () => {
    const payload = { action: 'triage', alertId: '123' }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: true,
      json: async () => ({ success: true }),
    })

    await ApiClient.post('/alerts/triage', payload)

    expect(global.fetch).toHaveBeenCalledWith(
      'http://localhost:8000/alerts/triage',
      expect.objectContaining({
        method: 'POST',
        body: JSON.stringify(payload),
      })
    )
  })
})

describe('ApiClient.put', () => {
  it('should send PUT with serialized body', async () => {
    const payload = { status: 'contained' }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: true,
      json: async () => ({ updated: true }),
    })

    await ApiClient.put('/incidents/123', payload)

    expect(global.fetch).toHaveBeenCalledWith(
      'http://localhost:8000/incidents/123',
      expect.objectContaining({ method: 'PUT', body: JSON.stringify(payload) })
    )
  })
})

describe('ApiClient.delete', () => {
  it('should send DELETE request', async () => {
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: true,
      json: async () => ({ deleted: true }),
    })

    await ApiClient.delete('/threat-hunting/queries/1')

    expect(global.fetch).toHaveBeenCalledWith(
      'http://localhost:8000/threat-hunting/queries/1',
      expect.objectContaining({ method: 'DELETE' })
    )
  })
})

// ---------------------------------------------------------------------------
// checkHealth
// ---------------------------------------------------------------------------
describe('checkHealth', () => {
  it('should return connected on success', async () => {
    const mockData = { status: 'ok', service: 'autosoc-backend' }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => mockData })

    const result = await checkHealth()
    expect(result).toEqual({ status: 'connected', data: mockData })
  })

  it('should return unavailable on network error', async () => {
    ;(global.fetch as jest.Mock).mockRejectedValueOnce(new Error('Network error'))

    const result = await checkHealth()
    expect(result.status).toBe('unavailable')
    expect(result.error).toBeDefined()
  })

  it('should return unavailable on malformed or non-ok health response', async () => {
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => ({ status: 'degraded' }) })
    expect((await checkHealth()).status).toBe('unavailable')

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => null })
    expect((await checkHealth()).status).toBe('unavailable')
  })
})

describe('resolveApiBaseUrl', () => {
  it('validates http/https URLs, strips embedded credentials and trailing slashes, and falls back safely', () => {
    expect(resolveApiBaseUrl('https://api.autosoc.local:8443/')).toBe('https://api.autosoc.local:8443')
    expect(resolveApiBaseUrl('https://user:secret@api.autosoc.local/')).toBe('https://api.autosoc.local')
    expect(resolveApiBaseUrl('')).toBe('http://localhost:8000')
    expect(resolveApiBaseUrl('   ')).toBe('http://localhost:8000')
    expect(resolveApiBaseUrl('javascript:alert(1)')).toBe('http://localhost:8000')
    expect(resolveApiBaseUrl('not-a-valid-url')).toBe('http://localhost:8000')
  })
})

// ---------------------------------------------------------------------------
// checkReadiness
// ---------------------------------------------------------------------------
describe('checkReadiness', () => {
  it('returns ready when all services healthy (HTTP 200)', async () => {
    const mockReadiness = { status: 'ok', postgres: true, redis: true, qdrant: true, kafka: true }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => mockReadiness })

    const result = await checkReadiness()
    expect(result.state).toBe('ready')
    expect(result.data).toEqual(mockReadiness)
  })

  it('returns degraded when any service is false (HTTP 200)', async () => {
    const mockReadiness = { status: 'ok', postgres: true, redis: false, qdrant: true, kafka: true }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => mockReadiness })

    const result = await checkReadiness()
    expect(result.state).toBe('degraded')
    expect(result.data?.redis).toBe(false)
  })

  it('returns degraded on HTTP 503 with detail object', async () => {
    const degradedDetail = { status: 'degraded', postgres: false, redis: true, qdrant: true, kafka: true }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: false,
      status: 503,
      statusText: 'Service Unavailable',
      json: async () => ({ detail: degradedDetail }),
    })

    const result = await checkReadiness()
    expect(result.state).toBe('degraded')
    expect(result.data).toEqual(degradedDetail)
  })

  it('returns unavailable on network failure', async () => {
    ;(global.fetch as jest.Mock).mockRejectedValueOnce(new Error('Connection refused'))

    const result = await checkReadiness()
    expect(result.state).toBe('unavailable')
    expect(result.error).toBeDefined()
  })

  it('returns unavailable on malformed 200 response (null)', async () => {
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => null })

    const result = await checkReadiness()
    expect(result.state).toBe('unavailable')
  })

  it('returns unavailable on HTTP 200 missing dependency booleans or array payload', async () => {
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => ({ status: 'ok' }) })
    const missingFlagsResult = await checkReadiness()
    expect(missingFlagsResult.state).toBe('unavailable')
    expect(missingFlagsResult.data).toBeUndefined()

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => [] })
    const arrayResult = await checkReadiness()
    expect(arrayResult.state).toBe('unavailable')
    expect(arrayResult.data).toBeUndefined()
  })

  it('does not fabricate false dependency booleans on generic 503 without dependency detail', async () => {
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: false,
      status: 503,
      statusText: 'Service Unavailable',
      json: async () => ({ detail: 'Upstream gateway error' }),
    })

    const result = await checkReadiness()
    expect(result.state).toBe('unavailable')
    expect(result.data).toBeUndefined()
  })

  it('preserves degraded without fabricated booleans on 503 degraded status string only', async () => {
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: false,
      status: 503,
      statusText: 'Service Unavailable',
      json: async () => ({ detail: { status: 'degraded' } }),
    })

    const result = await checkReadiness()
    expect(result.state).toBe('degraded')
    expect(result.data).toBeUndefined()
  })
})

// ---------------------------------------------------------------------------
// checkSystemInfo
// ---------------------------------------------------------------------------
describe('checkSystemInfo', () => {
  it('returns ok when endpoint responds with system info contract', async () => {
    const mockInfo: SystemInfoResponse = {
      project_name: 'AutoSOC API',
      version: '0.1.0',
      api_version: 'v1',
      environment: 'development',
    }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => mockInfo })

    const result = await checkSystemInfo()
    expect(result.status).toBe('ok')
    expect(result.data).toEqual(mockInfo)
  })

  it('returns unavailable on 404 or missing resource', async () => {
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: false,
      status: 404,
      statusText: 'Not Found',
      json: async () => ({ message: 'Not found' }),
    })

    const result = await checkSystemInfo()
    expect(result.status).toBe('unavailable')
  })

  it('returns unavailable on network error', async () => {
    ;(global.fetch as jest.Mock).mockRejectedValueOnce(new Error('Network failure'))

    const result = await checkSystemInfo()
    expect(result.status).toBe('unavailable')
  })

  it('returns unavailable on malformed or incomplete system info payload', async () => {
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => null })
    expect((await checkSystemInfo()).status).toBe('unavailable')

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: true,
      json: async () => ({ project_name: 'AutoSOC API' }),
    })
    expect((await checkSystemInfo()).status).toBe('unavailable')
  })
})

// ---------------------------------------------------------------------------
// ApiError 422 & validationErrors
// ---------------------------------------------------------------------------
describe('ApiError 422 validationErrors', () => {
  it('returns validation userMessage and extracts field errors', () => {
    const err = new ApiError(422, 'Unprocessable Entity', {
      message: 'Validation error',
      errors: [{ field: 'body -> source_type', message: 'Field required', type: 'missing' }],
    })
    expect(err.userMessage).toMatch(/failed validation/i)
    expect(err.validationErrors).toEqual([
      { field: 'body -> source_type', message: 'Field required', type: 'missing' },
    ])
  })

  it('sanitizes secret/trace strings inside 422 validation error messages', () => {
    const err = new ApiError(422, 'Unprocessable Entity', {
      errors: [
        {
          field: 'body -> auth',
          message: 'Invalid header Bearer secret123\nTraceback (most recent call last):',
          type: 'value_error',
        },
      ],
    })
    expect(err.validationErrors).toEqual([
      {
        field: 'body -> auth',
        message: 'Invalid header Bearer [REDACTED]',
        type: 'value_error',
      },
    ])
  })

  it('returns duplicate userMessage for 409 Conflict', () => {
    const err = new ApiError(409, 'Conflict', {
      message: 'Duplicate ingestion_id: event envelope already exists',
    })
    expect(err.userMessage).toMatch(/duplicate ingestion id/i)
  })
})

// ---------------------------------------------------------------------------
// ingestSecurityEvent & fetchRecentEvents (mocked fetch)
// ---------------------------------------------------------------------------
describe('ingestSecurityEvent', () => {
  it('posts payload to /api/v1/events/ingest and returns ingestion response', async () => {
    const mockRes = { ingestion_id: 'ing-123', event_id: 'evt-456', status: 'accepted' }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => mockRes })

    const res = await ingestSecurityEvent({ source_type: 'sysmon', raw_payload: '{}' })
    expect(global.fetch).toHaveBeenCalledWith(
      'http://localhost:8000/api/v1/events/ingest',
      expect.objectContaining({ method: 'POST' })
    )
    expect(res).toEqual(mockRes)
  })

  it('throws on malformed ingestion response without ingestion_id', async () => {
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => ({ ok: true }) })

    await expect(ingestSecurityEvent({ source_type: 'sysmon' })).rejects.toThrow(/malformed response/i)
  })
})

describe('fetchRecentEvents', () => {
  it('fetches bounded recent events from canonical backend items envelope', async () => {
    const backendBody = {
      items: [
        {
          ingestion_id: 'ing-1',
          source_type: 'sysmon',
          sensor_id: 'sensor-01',
          ingest_time: '2026-11-25T10:00:00Z',
          raw_hash: 'sha256:' + 'a'.repeat(64),
          payload_size_bytes: 52,
          raw_payload_preview: '<Event />',
          possible_duplicate: false,
          status: 'accepted',
          received_at: '2026-11-25T10:00:01Z',
        },
        {
          ingestion_id: 'ing-2',
          source_type: 'zeek',
          sensor_id: 'sensor-02',
          ingest_time: '2026-11-25T10:01:00Z',
          raw_hash: 'sha256:' + 'b'.repeat(64),
          payload_size_bytes: 40,
          raw_payload_preview: '{"uid":"123"}',
          possible_duplicate: true,
          status: 'accepted',
          received_at: '2026-11-25T10:01:01Z',
        },
      ],
      count: 2,
      limit: 10,
    }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => backendBody })

    const res = await fetchRecentEvents(10)
    expect(global.fetch).toHaveBeenCalledWith(
      'http://localhost:8000/api/v1/events/ingested?limit=10',
      expect.objectContaining({ method: 'GET' })
    )
    expect(res).toHaveLength(2)
    expect(res[1].possible_duplicate).toBe(true)
  })

  it('normalizes { events: [...] } envelope and enforces limit', async () => {
    const rows = [
      { ingestion_id: 'ing-1', status: 'accepted' },
      { ingestion_id: 'ing-2', status: 'accepted' },
      { ingestion_id: 'ing-3', status: 'accepted' },
    ]
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => ({ events: rows }) })

    const res = await fetchRecentEvents(2)
    expect(res).toHaveLength(2)
    expect(res[0].ingestion_id).toBe('ing-1')
  })
})

// ---------------------------------------------------------------------------
// buildNormalizedEventsQueryString & queryNormalizedEvents (Day 8)
// ---------------------------------------------------------------------------
describe('buildNormalizedEventsQueryString & queryNormalizedEvents', () => {
  it('builds default limit query string and omits unset filters', () => {
    const qs = buildNormalizedEventsQueryString({})
    expect(qs).toBe('limit=20')
  })

  it('includes combined search, filter, sort, and offset parameters', () => {
    const qs = buildNormalizedEventsQueryString({
      limit: 50,
      offset: 50,
      search: '  powershell.exe  ',
      source_type: 'sysmon',
      normalization_status: 'normalized',
      event_category: 'process',
      event_type: '  PROCESS.CREATE ',
      severity: 4,
      start_time: '2026-11-26T00:00:00Z',
      end_time: '2026-11-26T12:00:00Z',
      sort_by: 'normalization_status',
      sort_order: 'asc',
    })
    const parsed = new URLSearchParams(qs)
    expect(parsed.get('limit')).toBe('50')
    expect(parsed.get('offset')).toBe('50')
    expect(parsed.get('search')).toBe('powershell.exe')
    expect(parsed.get('source_type')).toBe('sysmon')
    expect(parsed.get('normalization_status')).toBe('normalized')
    expect(parsed.get('event_category')).toBe('process')
    expect(parsed.get('event_type')).toBe('process.create')
    expect(parsed.get('severity')).toBe('4')
    expect(parsed.get('start_time')).toBe('2026-11-26T00:00:00.000Z'.replace('.000Z', 'Z'))
    expect(parsed.get('end_time')).toBe('2026-11-26T12:00:00Z')
    expect(parsed.get('sort_by')).toBe('normalization_status')
    expect(parsed.get('sort_order')).toBe('asc')

    const clamped = new URLSearchParams(buildNormalizedEventsQueryString({ offset: 99999 }))
    expect(clamped.get('offset')).toBe('10000')
  })

  it('queries /api/v1/events/normalized and maps NormalizedEventListResult', async () => {
    const mockEnvelope = {
      items: [
        {
          event_id: 'evt-1',
          ingestion_id: 'ing-1',
          raw_envelope_id: 1,
          timestamp: '2026-11-26T10:00:00Z',
          source_type: 'sysmon',
          sensor_id: 'sensor-01',
          event_category: 'process',
          event_type: 'process.create',
          host: 'host-01',
          severity: 4,
          metadata: {},
          normalization_status: 'normalized',
          normalization_errors: [],
          normalization_warnings: ['minor warning'],
          created_at: '2026-11-26T10:00:01Z',
        },
      ],
      count: 1,
      limit: 20,
      total: 42,
      offset: 0,
      has_more: true,
    }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: true,
      json: async () => mockEnvelope,
    })

    const res = await queryNormalizedEvents({ source_type: 'sysmon', severity: 4 })

    expect(global.fetch).toHaveBeenCalledWith(
      'http://localhost:8000/api/v1/events/normalized?limit=20&source_type=sysmon&severity=4',
      expect.objectContaining({ method: 'GET' })
    )
    expect(res.count).toBe(1)
    expect(res.total).toBe(42)
    expect(res.has_more).toBe(true)
    expect(res.items[0].source).toBe('sysmon')
    expect(res.items[0].warnings).toEqual(['minor warning'])
  })
})

describe('fetchNormalizedEvents & fetchNormalizedEventById', () => {
  it('maps backend NormalizedEventResponse fields into NormalizedSecurityEvent', async () => {
    const backendBody = {
      items: [
        {
          event_id: 'evt-norm-101',
          ingestion_id: 'ing-norm-101',
          raw_envelope_id: 7,
          timestamp: '2026-11-25T10:00:00Z',
          source_type: 'suricata',
          sensor_id: 'sensor-01',
          event_category: 'alert',
          event_type: 'alert.ids',
          host: 'sensor-01',
          user: null,
          source_ip: '192.0.2.10',
          destination_ip: '198.51.100.42',
          source_port: 54321,
          destination_port: 443,
          protocol: 'tcp',
          process: null,
          file_hash: null,
          domain: 'example.invalid',
          command_line: null,
          severity: 4,
          metadata: { pipeline_version: '0.2.0' },
          normalization_status: 'normalized_with_warnings',
          normalization_errors: [],
          normalization_warnings: ['Invalid source_port out of range'],
          created_at: '2026-11-25T10:00:01Z',
        },
      ],
      count: 1,
      limit: 20,
    }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => backendBody })

    const res = await fetchNormalizedEvents(20)
    expect(global.fetch).toHaveBeenCalledWith(
      'http://localhost:8000/api/v1/events/normalized?limit=20',
      expect.objectContaining({ method: 'GET' })
    )
    expect(res).toHaveLength(1)
    expect(res[0].source).toBe('suricata')
    expect(res[0].normalization_status).toBe('normalized_with_warnings')
    expect(res[0].warnings).toEqual(['Invalid source_port out of range'])
  })

  it('fetches single normalized event by event_id', async () => {
    const backendItem = {
      event_id: 'evt-norm-202',
      ingestion_id: 'ing-norm-202',
      raw_envelope_id: 8,
      timestamp: '2026-11-25T10:05:00Z',
      source_type: 'zeek',
      sensor_id: 'zeek-01',
      event_category: 'network',
      event_type: 'network.dns',
      host: 'zeek-01',
      severity: 1,
      metadata: {},
      normalization_status: 'normalized',
      normalization_errors: [],
      normalization_warnings: [],
      created_at: '2026-11-25T10:05:01Z',
    }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => backendItem })

    const res = await fetchNormalizedEventById('evt-norm-202')
    expect(global.fetch).toHaveBeenCalledWith(
      'http://localhost:8000/api/v1/events/normalized/evt-norm-202',
      expect.objectContaining({ method: 'GET' })
    )
    expect(res.event_id).toBe('evt-norm-202')
    expect(res.source).toBe('zeek')
  })

  it('maps enrichment context and omits raw_event when provided in NormalizedEventResponse', async () => {
    const backendItem = {
      event_id: 'evt-enr-map',
      ingestion_id: 'ing-enr-map',
      raw_envelope_id: 2,
      timestamp: '2026-11-26T12:00:00Z',
      source_type: 'suricata',
      sensor_id: 'sensor-02',
      event_category: 'network',
      event_type: 'network.connection',
      host: 'edge-01',
      severity: 3,
      metadata: {},
      normalization_status: 'normalized',
      normalization_errors: [],
      normalization_warnings: [],
      enrichment_status: 'partial',
      enrichment: {
        status: 'partial',
        enriched_at: '2026-11-26T12:00:05Z',
        observables: [
          {
            observable: '203.0.113.10',
            observable_type: 'ip',
            classification: 'external',
            provider: 'geoip',
            source_field: 'destination_ip',
          },
        ],
        warnings: ['Provider B unavailable'],
        errors: [],
      },
      created_at: '2026-11-26T12:00:01Z',
    }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => backendItem })

    const res = await fetchNormalizedEventById('evt-enr-map')
    expect(res.enrichment_status).toBe('partial')
    expect(res.enrichment?.observables).toHaveLength(1)
    expect(res.enrichment?.observables?.[0].observable).toBe('203.0.113.10')
    expect(res.enrichment?.warnings).toEqual(['Provider B unavailable'])
    expect(res.raw_event).toBeUndefined()
  })

  it('maps canonical Day 9 backend EventEnrichmentResponse shape with observables and context', async () => {
    const canonicalBackendItem = {
      event_id: 'evt-day9-canon',
      ingestion_id: 'ing-day9-canon',
      raw_envelope_id: 9,
      timestamp: '2026-11-26T18:00:00Z',
      source_type: 'suricata',
      sensor_id: 'sensor-day9',
      event_category: 'alert',
      event_type: 'alert.ids',
      host: 'fw-01',
      severity: 5,
      metadata: {},
      normalization_status: 'normalized',
      normalization_errors: [],
      normalization_warnings: [],
      enrichment_status: 'enriched_partial',
      enrichment: {
        enrichment_id: 'enr-canon-1',
        event_id: 'evt-day9-canon',
        ingestion_id: 'ing-day9-canon',
        provider: 'autosoc.deterministic_local',
        provider_version: '0.1.0',
        enrichment_status: 'enriched_partial',
        live_lookup_performed: false,
        observable_count: 1,
        observables: [
          {
            observable_type: 'ip',
            normalized_value: '198.51.100.42',
            original_value: '198.51.100.42',
            classification: 'documentation_test_ip',
            verdict: 'unknown',
            provenance: {
              provider: 'autosoc.deterministic_local',
              provider_version: '0.1.0',
              source_fields: ['source_ip'],
              method: 'deterministic_ip_classifier',
              evidence: 'RFC 5737 TEST-NET-2',
              live_lookup_performed: false,
            },
          },
        ],
        context: {
          network: {
            is_internal_src: false,
            is_internal_dst: true,
            is_external_to_internal: true,
            dst_port_well_known: true,
          },
          indicators: {
            domain_tld: 'invalid',
            has_file_hash: false,
          },
        },
        warnings: ['malformed domain ignored'],
        errors: [],
        attempt_count: 1,
        enriched_at: '2026-11-26T18:00:02Z',
        created_at: '2026-11-26T18:00:02Z',
        updated_at: '2026-11-26T18:00:02Z',
      },
      created_at: '2026-11-26T18:00:01Z',
    }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: true,
      json: async () => canonicalBackendItem,
    })

    const res = await fetchNormalizedEventById('evt-day9-canon')
    expect(res.enrichment_status).toBe('enriched_partial')
    expect(res.enrichment?.status).toBe('enriched_partial')
    expect(res.enrichment?.provider).toBe('autosoc.deterministic_local')
    expect(res.enrichment?.live_lookup_performed).toBe(false)
    expect(res.enrichment?.context?.network?.is_external_to_internal).toBe(true)
    expect(res.enrichment?.context?.indicators?.domain_tld).toBe('invalid')
    expect(res.enrichment?.observables).toHaveLength(1)
    expect(res.enrichment?.observables?.[0].observable).toBe('198.51.100.42')
    expect(res.enrichment?.observables?.[0].verdict).toBe('unknown')
    expect(res.enrichment?.observables?.[0].source_field).toBe('source_ip')
    expect(res.enrichment?.observables?.[0].enriched_at).toBe('2026-11-26T18:00:02Z')
  })

  it('maps Day 10 provider-backed TI lookup fields when present', async () => {
    const backendItem = {
      event_id: 'evt-ti-map',
      ingestion_id: 'ing-ti-map',
      raw_envelope_id: 10,
      timestamp: '2026-11-28T10:00:00Z',
      source_type: 'suricata',
      sensor_id: 'sensor-01',
      event_category: 'network',
      event_type: 'network.alert',
      host: 'edge-01',
      severity: 4,
      metadata: {},
      normalization_status: 'normalized',
      normalization_errors: [],
      normalization_warnings: [],
      enrichment_status: 'enriched',
      enrichment: {
        status: 'enriched',
        live_lookup_performed: true,
        enriched_at: '2026-11-28T10:00:01Z',
        context: {
          threat_intel: {
            status: 'completed',
            provider: 'abuseipdb',
            cached: true,
            confidence: 0.9,
            lookup_timestamp: '2026-11-28T10:00:02Z',
            evidence_summary: 'Matched known scanner',
            sources: ['abuseipdb'],
          },
        },
        observables: [
          {
            observable_type: 'ip',
            normalized_value: '203.0.113.88',
            original_value: '203.0.113.88',
            classification: 'public_routable',
            verdict: 'suspicious',
            provider: 'abuseipdb',
            lookup_status: 'completed',
            lookup_timestamp: '2026-11-28T10:00:02Z',
            evidence_summary: 'Matched known scanner',
            confidence: 0.9,
            cached: true,
            live_lookup_performed: true,
            provenance: {
              source_fields: ['source_ip'],
              method: 'live_reputation_lookup',
              evidence: 'Matched known scanner',
            },
          },
        ],
      },
      created_at: '2026-11-28T10:00:00Z',
    }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => backendItem })

    const res = await fetchNormalizedEventById('evt-ti-map')
    const obs = res.enrichment?.observables?.[0]
    expect(obs?.lookup_status).toBe('completed')
    expect(obs?.confidence).toBe(0.9)
    expect(obs?.cached).toBe(true)
    expect(obs?.lookup_timestamp).toBe('2026-11-28T10:00:02Z')
    expect(obs?.evidence_summary).toBe('Matched known scanner')
    expect(res.enrichment?.context?.threat_intel?.cached).toBe(true)
    expect(res.enrichment?.context?.threat_intel?.confidence).toBe(0.9)
  })

  it('maps reconciled backend context.threat_intel cache_hits/providers_queried and observable references', async () => {
    const backendItem = {
      event_id: 'evt-ti-reconciled',
      ingestion_id: 'ing-ti-reconciled',
      raw_envelope_id: 11,
      timestamp: '2026-11-28T10:30:00Z',
      source_type: 'suricata',
      sensor_id: 'sensor-02',
      event_category: 'alert',
      event_type: 'alert.ids',
      host: 'fw-02',
      severity: 5,
      metadata: {},
      normalization_status: 'normalized',
      normalization_errors: [],
      normalization_warnings: [],
      enrichment_status: 'enriched',
      enrichment: {
        enrichment_id: 'enr-rec-1',
        event_id: 'evt-ti-reconciled',
        ingestion_id: 'ing-ti-reconciled',
        provider: 'autosoc.deterministic_local',
        provider_version: '0.1.0',
        enrichment_status: 'enriched',
        live_lookup_performed: false,
        observable_count: 1,
        observables: [
          {
            observable_type: 'ip',
            normalized_value: '203.0.113.99',
            original_value: '203.0.113.99',
            classification: 'documentation_test',
            verdict: 'malicious',
            confidence: 0.92,
            lookup_status: 'cache_hit',
            lookup_timestamp: '2026-11-28T10:30:02Z',
            cached: true,
            live_lookup_performed: false,
            evidence_summary: 'Controlled RFC 5737 test IP fixture',
            references: [
              { source_name: 'autosoc_synthetic_ti_fixture', reference_id: 'FIXTURE-IP-001' },
            ],
            provenance: {
              provider: 'autosoc.mock_ti_fixture',
              provider_version: '0.1.0',
              source_fields: ['source_ip'],
              method: 'deterministic_ip_classifier',
              evidence: 'Controlled RFC 5737 test IP fixture',
              live_lookup_performed: false,
            },
          },
        ],
        context: {
          network: { is_internal_src: false },
          threat_intel: {
            status: 'completed',
            providers_queried: ['autosoc.mock_ti_fixture'],
            cache_hits: 1,
            live_lookups: 0,
            max_confidence: 0.92,
            ip_score: 92,
            sources: ['autosoc.mock_ti_fixture'],
          },
        },
        warnings: [],
        errors: [],
        attempt_count: 2,
        enriched_at: '2026-11-28T10:30:02Z',
        created_at: '2026-11-28T10:30:01Z',
        updated_at: '2026-11-28T10:30:02Z',
      },
      created_at: '2026-11-28T10:30:00Z',
    }
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => backendItem })

    const res = await fetchNormalizedEventById('evt-ti-reconciled')
    const obs = res.enrichment?.observables?.[0]
    expect(obs?.lookup_status).toBe('cache_hit')
    expect(obs?.cached).toBe(true)
    expect(obs?.live_lookup_performed).toBe(false)
    expect(obs?.references?.[0].reference_id).toBe('FIXTURE-IP-001')
    expect(res.enrichment?.context?.threat_intel?.provider).toBe('autosoc.mock_ti_fixture')
    expect(res.enrichment?.context?.threat_intel?.cached).toBe(true)
    expect(res.enrichment?.context?.threat_intel?.live_lookup_performed).toBe(false)
    expect(res.enrichment?.context?.threat_intel?.confidence).toBe(0.92)
  })
})

// ---------------------------------------------------------------------------
// Day 13 Backend Contract Verification & Malformed Payload Rejections
// ---------------------------------------------------------------------------
describe('Day 13 backend contract validation & TI provider status', () => {
  it('throws on malformed ingested/normalized list responses instead of faking empty results', async () => {
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => ({ unexpected: true }) })
    await expect(fetchRecentEvents(10)).rejects.toThrow(/malformed response/i)

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => null })
    await expect(queryNormalizedEvents({})).rejects.toThrow(/malformed response/i)
  })

  it('handles empty backend lists cleanly for recent and normalized event queries', async () => {
    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: true,
      json: async () => ({ items: [], count: 0, limit: 20 }),
    })
    expect(await fetchRecentEvents(20)).toEqual([])

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: true,
      json: async () => ({ items: [], count: 0, total: 0, limit: 20, offset: 0, has_more: false }),
    })
    expect(await queryNormalizedEvents({})).toEqual({
      items: [],
      count: 0,
      total: 0,
      limit: 20,
      offset: 0,
      has_more: false,
    })
  })

  it('fetches and retries normalized event enrichment and rejects empty/array responses', async () => {
    const backendEnrichment = {
      enrichment_id: 'enr-13',
      event_id: 'evt-13',
      ingestion_id: 'ing-13',
      provider: 'autosoc.ti_coordinator',
      provider_version: '1.0.0',
      enrichment_status: 'enriched',
      live_lookup_performed: true,
      observable_count: 0,
      observables: [],
      provenance: { pipeline_version: '1.0.0' },
      warnings: [],
      errors: [],
      attempt_count: 2,
      enriched_at: '2026-11-28T18:00:00Z',
      created_at: '2026-11-28T18:00:00Z',
      updated_at: '2026-11-28T18:00:00Z',
    }

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => backendEnrichment })
    const fetched = await fetchNormalizedEventEnrichment('evt-13')
    expect(fetched.enrichment_id).toBe('enr-13')
    expect(fetched.status).toBe('enriched')
    expect(fetched.attempt_count).toBe(2)

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => backendEnrichment })
    const retried = await retryNormalizedEventEnrichment('evt-13', true)
    expect(global.fetch).toHaveBeenLastCalledWith(
      'http://localhost:8000/api/v1/events/normalized/evt-13/enrich?force_retry=true',
      expect.objectContaining({ method: 'POST' })
    )
    expect(retried.status).toBe('enriched')

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => ({}) })
    await expect(fetchNormalizedEventEnrichment('evt-13')).rejects.toThrow(/malformed response/i)

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => [] })
    await expect(retryNormalizedEventEnrichment('evt-13')).rejects.toThrow(/malformed response/i)
  })

  it('maps ThreatIntelProvidersStatusResponse and handles 404/501 unsupported vs 500/malformed errors', async () => {
    const backendProviders = {
      ti_enabled: true,
      policy: { max_retries: 2, circuit_breaker_threshold: 3 },
      providers: [
        {
          provider: 'virustotal',
          provider_version: '3.0',
          enabled: true,
          configured: true,
          operational_state: 'degraded',
          circuit_state: 'half_open',
          consecutive_failures: 1,
          total_requests: 10,
          total_failures: 1,
          total_retries: 2,
          last_success_at: '2026-11-28T17:50:00Z',
          last_failure_at: '2026-11-28T17:55:00Z',
          last_failure_category: 'timeout',
          cooldown_remaining_seconds: 12.5,
          last_duration_ms: 42.8,
          is_mock: false,
          last_error_summary: 'Upstream timeout Bearer secret-tok',
        },
      ],
      generated_at: '2026-11-28T18:00:00Z',
    }

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => backendProviders })
    const okRes = await fetchThreatIntelProvidersStatus()
    expect(okRes.supported).toBe(true)
    expect(okRes.ti_enabled).toBe(true)
    expect(okRes.generated_at).toBe('2026-11-28T18:00:00Z')
    expect(okRes.providers[0]).toMatchObject({
      provider_id: 'virustotal',
      provider_version: '3.0',
      enabled: true,
      configured: true,
      status: 'degraded',
      circuit_breaker_state: 'half_open',
      failure_category: 'timeout',
      retry_count: 2,
      cooldown_remaining_seconds: 12.5,
      last_duration_ms: 42.8,
      is_mock: false,
      last_error_summary: 'Upstream timeout Bearer [REDACTED]',
    })

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: false,
      status: 404,
      statusText: 'Not Found',
      json: async () => ({}),
    })
    expect(await fetchThreatIntelProvidersStatus()).toEqual({ supported: false, providers: [] })

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: false,
      status: 500,
      statusText: 'Internal Server Error',
      json: async () => ({}),
    })
    await expect(fetchThreatIntelProvidersStatus()).rejects.toMatchObject({ status: 500 })

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({ ok: true, json: async () => ({ wrong: true }) })
    await expect(fetchThreatIntelProvidersStatus()).rejects.toThrow(/malformed response/i)
  })

  it('preserves Day 16 TI observable fields (processing_duration_ms, is_mock, error_category)', async () => {
    const enrichmentWithDay16Fields = {
      enrichment_id: 'enr-day16',
      event_id: 'evt-day16',
      ingestion_id: 'ing-day16',
      provider: 'autosoc.ti_coordinator',
      provider_version: '1.0.0',
      enrichment_status: 'enriched',
      live_lookup_performed: false,
      observable_count: 1,
      observables: [
        {
          observable_type: 'ip',
          normalized_value: '203.0.113.99',
          verdict: 'malicious',
          provider: 'autosoc.mock_ti_fixture',
          lookup_status: 'found',
          live_lookup_performed: false,
          is_mock: true,
          processing_duration_ms: 1.75,
          retry_count: 1,
          retry_exhausted: false,
          error_category: 'timeout',
        },
      ],
      provenance: { pipeline_version: '1.0.0' },
      warnings: [],
      errors: [],
      attempt_count: 1,
      created_at: '2026-11-29T18:00:00Z',
      updated_at: '2026-11-29T18:00:00Z',
    }

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: true,
      json: async () => enrichmentWithDay16Fields,
    })

    const mapped = await fetchNormalizedEventEnrichment('evt-day16')
    expect(mapped.observables?.[0]).toMatchObject({
      observable: '203.0.113.99',
      is_mock: true,
      processing_duration_ms: 1.75,
      retry_count: 1,
      retry_exhausted: false,
      error_category: 'timeout',
      failure_category: 'timeout',
    })
  })

  it('captures valid X-Request-ID / X-Correlation-ID headers on ApiError, ignores unsafe headers, and handles 204 responses', async () => {
    ;(global.fetch as jest.Mock)
      .mockResolvedValueOnce({
        ok: false,
        status: 500,
        statusText: 'Internal Server Error',
        headers: new Headers({ 'X-Request-ID': 'req_abc-123.xyz' }),
        json: async () => ({ message: 'Internal Server Error' }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 422,
        statusText: 'Unprocessable Entity',
        headers: new Headers({ 'X-Correlation-ID': 'bad id with spaces / secrets' }),
        json: async () => ({ message: 'Validation error' }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 204,
        headers: new Headers(),
      })

    let caught500: unknown
    try {
      await ApiClient.get('/api/v1/test-cid')
    } catch (err) {
      caught500 = err
    }
    expect(caught500).toBeInstanceOf(ApiError)
    expect((caught500 as ApiError).correlationId).toBe('req_abc-123.xyz')

    let caught422: unknown
    try {
      await ApiClient.get('/api/v1/test-bad-cid')
    } catch (err) {
      caught422 = err
    }
    expect(caught422).toBeInstanceOf(ApiError)
    expect((caught422 as ApiError).correlationId).toBeUndefined()

    const noContentRes = await ApiClient.delete('/api/v1/test-204')
    expect(noContentRes).toBeUndefined()
  })

  it('drops invalid numeric values (NaN, Infinity, negative) during enrichment normalization', async () => {
    const invalidNumericsPayload = {
      enrichment_id: 'enr-invalid-num',
      enrichment_status: 'enriched_partial',
      provider: 'autosoc.ti',
      attempt_count: -2,
      observable_count: Number.NaN,
      observables: [
        {
          observable: '198.51.100.77',
          observable_type: 'ip',
          lookup_status: 'timeout',
          confidence: Number.POSITIVE_INFINITY,
          processing_duration_ms: -15,
          retry_count: Number.NaN,
          retry_exhausted: null,
          error_category: null,
          failure_category: null,
        },
      ],
      warnings: [],
      errors: [],
    }

    ;(global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: true,
      json: async () => invalidNumericsPayload,
    })

    const mapped = await fetchNormalizedEventEnrichment('evt-invalid-num')
    expect(mapped.attempt_count).toBeUndefined()
    expect(mapped.observable_count).toBe(1)
    expect(mapped.observables?.[0]).toMatchObject({
      observable: '198.51.100.77',
      confidence: null,
      processing_duration_ms: null,
      retry_count: null,
      retry_exhausted: null,
      error_category: null,
      failure_category: null,
    })
  })
})
