import {
  ApiError,
  checkHealth,
  checkReadiness,
  checkSystemInfo,
  classifyApiFailure,
  fetchNormalizedEventById,
  fetchNormalizedEventEnrichment,
  fetchRecentEvents,
  fetchThreatIntelProvidersStatus,
  ingestSecurityEvent,
  queryNormalizedEvents,
} from '@/lib/api'
import type { EventEnrichmentWireResponse, NormalizedEventResponse } from '@/types'

const mockFetch = jest.fn()

beforeEach(() => {
  jest.clearAllMocks()
  mockFetch.mockReset()
  global.fetch = mockFetch as unknown as typeof fetch
})

// ---------------------------------------------------------------------------
// Day 22 Phase 2 Contract Readiness Tests (Mocked HTTP matching backend DTOs)
// ---------------------------------------------------------------------------
describe('Day 22 Security Data API Contract Alignment (mocked HTTP)', () => {
  it('accepts HTTP 201 EventIngestionResponse matching backend POST /api/v1/events/ingest DTO', async () => {
    const wireResponse = {
      ingestion_id: '11111111-1111-4111-8111-111111111111',
      event_id: '22222222-2222-4222-8222-222222222222',
      source_type: 'sysmon',
      status: 'accepted',
      normalization_status: 'normalized',
      enrichment_status: 'enriched',
      possible_duplicate: false,
      received_at: '2026-11-30T15:30:00Z',
      warnings: [],
    }

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 201,
      headers: new Headers({ 'content-type': 'application/json', 'X-Request-ID': 'day22-ingest-201' }),
      text: async () => JSON.stringify(wireResponse),
    })

    const result = await ingestSecurityEvent({
      ingestion_id: '11111111-1111-4111-8111-111111111111',
      source_type: 'sysmon',
      sensor_id: 'sensor-01',
      ingest_time: '2026-11-30T15:29:59Z',
      raw_hash: 'sha256:' + 'a'.repeat(64),
      raw_payload: '{"EventID":1}',
    })

    expect(result).toEqual(wireResponse)
  })

  it('parses backend GET /api/v1/events/ingested IngestedEventListResponse cleanly', async () => {
    const wireEnvelope = {
      items: [
        {
          ingestion_id: '11111111-1111-4111-8111-111111111111',
          source_type: 'zeek',
          sensor_id: 'zeek-edge-01',
          ingest_time: '2026-11-30T15:00:00Z',
          raw_hash: 'sha256:' + 'b'.repeat(64),
          payload_size_bytes: 128,
          raw_payload_preview: '{"uid":"C123"}',
          possible_duplicate: false,
          status: 'accepted',
          received_at: '2026-11-30T15:00:01Z',
        },
      ],
      count: 1,
      limit: 20,
    }

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => JSON.stringify(wireEnvelope),
    })

    const records = await fetchRecentEvents(20)
    expect(records).toHaveLength(1)
    expect(records[0]).toMatchObject({
      ingestion_id: '11111111-1111-4111-8111-111111111111',
      source_type: 'zeek',
      sensor_id: 'zeek-edge-01',
      possible_duplicate: false,
      status: 'accepted',
    })
  })

  it('maps wire NormalizedEventResponse + EventEnrichmentWireResponse cleanly into presentation models', async () => {
    const wireEnrichment: EventEnrichmentWireResponse = {
      enrichment_id: 'enr-day22-1',
      event_id: 'evt-day22-1',
      ingestion_id: 'ing-day22-1',
      provider: 'autosoc.deterministic_local',
      provider_version: '0.3.0-day9',
      enrichment_status: 'enriched',
      live_lookup_performed: false,
      observable_count: 1,
      observables: [
        {
          observable_type: 'ip',
          normalized_value: '203.0.113.10',
          original_value: '203.0.113.10',
          classification: 'documentation_test',
          verdict: 'unknown',
          confidence: null,
          lookup_status: 'offline_only',
          cached: null,
          live_lookup_performed: false,
          evidence_summary: 'RFC 5737 test IP',
          references: [],
          context: { ip_version: 4 },
          provenance: {
            source_event_id: 'evt-day22-1',
            ingestion_id: 'ing-day22-1',
            source_fields: ['source_ip'],
            original_values: ['203.0.113.10'],
            provider: 'autosoc.deterministic_local',
            provider_version: '0.3.0-day9',
            method: 'deterministic_ip_classification',
            evidence: 'Classified as documentation_test',
            live_lookup_performed: false,
          },
        },
      ],
      context: {
        network: {
          is_internal_src: false,
          is_internal_dst: true,
          is_external_to_internal: true,
          src_ip_version: 4,
          dst_ip_version: 4,
          dst_port_well_known: true,
          geo: null,
        },
        indicators: {
          domain_length: null,
          domain_tld: null,
          subdomain_count: null,
          has_file_hash: false,
          file_hash_algorithm: null,
          has_command_line: false,
          command_line_length: null,
        },
        threat_intel: null,
      },
      enrichment_data: null,
      provenance: {
        pipeline_version: '0.3.0-day9',
        provider: 'autosoc.deterministic_local',
        provider_version: '0.3.0-day9',
        live_lookup_performed: false,
        enriched_fields: ['source_ip'],
        source_event_id: 'evt-day22-1',
        source_ingestion_id: 'ing-day22-1',
      },
      warnings: [],
      errors: [],
      attempt_count: 1,
      enriched_at: '2026-11-30T15:00:02Z',
      created_at: '2026-11-30T15:00:02Z',
      updated_at: '2026-11-30T15:00:02Z',
    }

    const wireNormalized: NormalizedEventResponse = {
      event_id: 'evt-day22-1',
      ingestion_id: 'ing-day22-1',
      raw_envelope_id: 1,
      timestamp: '2026-11-30T15:00:00.000Z',
      source_type: 'suricata',
      sensor_id: 'ids-01',
      event_category: 'network',
      event_type: 'network.flow',
      host: 'sensor-ids-01',
      source_ip: '203.0.113.10',
      destination_ip: '10.0.0.5',
      source_port: 54321,
      destination_port: 443,
      protocol: 'tcp',
      severity: 2,
      metadata: { pipeline_version: '0.2.0' },
      normalization_status: 'normalized',
      normalization_errors: [],
      normalization_warnings: [],
      enrichment_status: 'enriched',
      enrichment: wireEnrichment,
      created_at: '2026-11-30T15:00:01Z',
    }

    mockFetch
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () =>
          JSON.stringify({
            items: [wireNormalized],
            count: 1,
            total: 1,
            limit: 20,
            offset: 0,
            has_more: false,
          }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => JSON.stringify(wireEnrichment),
      })

    const listResult = await queryNormalizedEvents({ limit: 20 })
    expect(listResult.items).toHaveLength(1)
    expect(listResult.items[0].source).toBe('suricata')
    expect(listResult.items[0].enrichment).toMatchObject({
      enrichment_id: 'enr-day22-1',
      status: 'enriched',
      attempt_count: 1,
      live_lookup_performed: false,
    })
    expect(listResult.items[0].enrichment?.observables?.[0]).toMatchObject({
      observable: '203.0.113.10',
      verdict: 'unknown',
      confidence: null,
      lookup_status: 'offline_only',
    })

    const singleEnrichment = await fetchNormalizedEventEnrichment('evt-day22-1')
    expect(singleEnrichment.status).toBe('enriched')
    expect(singleEnrichment.context?.network?.is_external_to_internal).toBe(true)
  })

  it('handles 422, 404, 503, and sanitized 500 backend error contracts with X-Request-ID', async () => {
    mockFetch
      .mockResolvedValueOnce({
        ok: false,
        status: 422,
        statusText: 'Unprocessable Entity',
        headers: new Headers({ 'X-Request-ID': 'cid-422-v2' }),
        json: async () => ({
          message: 'Validation error',
          errors: [
            {
              field: 'body -> ingestion_id',
              message: "Missing required field 'ingestion_id'",
              type: 'missing_required_field',
            },
          ],
        }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 404,
        statusText: 'Not Found',
        headers: new Headers({ 'X-Request-ID': 'cid-404-v2' }),
        json: async () => ({ message: 'Not found' }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 503,
        statusText: 'Service Unavailable',
        headers: new Headers({ 'X-Request-ID': 'cid-503-v2' }),
        json: async () => ({
          detail: {
            status: 'degraded',
            postgres: false,
            redis: false,
            qdrant: false,
            kafka: false,
          },
        }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 500,
        statusText: 'Internal Server Error',
        headers: new Headers({ 'X-Request-ID': 'cid-500-v2' }),
        json: async () => ({ message: 'Internal Server Error' }),
      })

    let err422: unknown
    try {
      await ingestSecurityEvent({})
    } catch (e) {
      err422 = e
    }
    expect(err422).toBeInstanceOf(ApiError)
    expect((err422 as ApiError).correlationId).toBe('cid-422-v2')
    expect((err422 as ApiError).validationErrors).toEqual([
      {
        field: 'body -> ingestion_id',
        message: "Missing required field 'ingestion_id'",
        type: 'missing_required_field',
      },
    ])

    let err404: unknown
    try {
      await fetchNormalizedEventById('missing-evt')
    } catch (e) {
      err404 = e
    }
    expect(classifyApiFailure(err404)).toMatchObject({
      category: 'http',
      correlationId: 'cid-404-v2',
    })

    const ready503 = await checkReadiness()
    expect(ready503).toMatchObject({
      state: 'degraded',
      data: {
        status: 'degraded',
        postgres: false,
        redis: false,
        qdrant: false,
        kafka: false,
      },
    })

    let err500: unknown
    try {
      await fetchRecentEvents(10)
    } catch (e) {
      err500 = e
    }
    expect(classifyApiFailure(err500)).toMatchObject({
      category: 'server',
      correlationId: 'cid-500-v2',
      userMessage: 'The server encountered an unexpected error. Please try again later.',
    })
  })

  it('verifies /health, /api/v1/system/info, and TI providers response schemas cleanly', async () => {
    mockFetch
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () => '{"status":"ok","service":"autosoc-backend"}',
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () =>
          '{"project_name":"AutoSOC API","version":"0.1.0","api_version":"v1","environment":"development"}',
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () =>
          JSON.stringify({
            ti_enabled: false,
            policy: { timeout_seconds: 3.0 },
            providers: [
              {
                provider: 'virustotal',
                provider_version: 'v3',
                enabled: false,
                configured: false,
                operational_state: 'disabled',
                circuit_state: 'closed',
                consecutive_failures: 0,
                total_requests: 0,
                total_failures: 0,
                total_retries: 0,
                retry_exhausted: false,
                is_live: null,
                last_duration_ms: null,
                last_success_at: null,
                last_failure_at: null,
                last_failure_category: 'none',
                cooldown_remaining_seconds: null,
                last_error_summary: null,
              },
            ],
            generated_at: '2026-11-30T15:30:00Z',
          }),
      })

    const health = await checkHealth()
    expect(health).toEqual({
      status: 'connected',
      data: { status: 'ok', service: 'autosoc-backend' },
    })

    const info = await checkSystemInfo()
    expect(info).toEqual({
      status: 'ok',
      data: {
        project_name: 'AutoSOC API',
        version: '0.1.0',
        api_version: 'v1',
        environment: 'development',
      },
    })

    const ti = await fetchThreatIntelProvidersStatus()
    expect(ti.supported).toBe(true)
    expect(ti.ti_enabled).toBe(false)
    expect(ti.providers[0]).toMatchObject({
      provider_id: 'virustotal',
      enabled: false,
      configured: false,
      status: 'disabled',
      failure_category: null,
    })
  })
})
