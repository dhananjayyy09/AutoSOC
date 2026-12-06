import React from 'react'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import EventsPage from '@/app/(dashboard)/events/page'
import { EventIngestionForm } from '@/features/events'
import type { EventEnrichmentWireResponse, NormalizedEventResponse } from '@/types'

const mockFetch = jest.fn()

beforeEach(() => {
  jest.clearAllMocks()
  mockFetch.mockReset()
  global.fetch = mockFetch as unknown as typeof fetch
})

describe('Day 23 Event Ingestion & Normalized Event Integration (mocked HTTP)', () => {
  it('prevents synchronous double-submit, renders enrichment_status on 201, and handles 503 with Request ID', async () => {
    let resolveFirstSubmit!: (val: unknown) => void

    mockFetch
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            resolveFirstSubmit = resolve
          })
      )
      .mockResolvedValueOnce({
        ok: false,
        status: 503,
        statusText: 'Service Unavailable',
        headers: new Headers({ 'X-Request-ID': 'req-ingest-503' }),
        json: async () => ({ message: 'Database unavailable' }),
      })

    render(<EventIngestionForm />)
    const textarea = screen.getByLabelText(/event payload \(json\)/i)

    // Invalid array message references actual contract field `source_type`
    fireEvent.change(textarea, { target: { value: '[]' } })
    fireEvent.submit(textarea.closest('form')!)
    expect(await screen.findByRole('alert')).toHaveTextContent(/"source_type": "sysmon"/)

    // Synchronous double submit fires only ONE POST /api/v1/events/ingest
    fireEvent.change(textarea, {
      target: {
        value: JSON.stringify({
          ingestion_id: '11111111-1111-4111-8111-111111111111',
          source_type: 'sysmon',
          sensor_id: 'sensor-01',
          ingest_time: '2026-11-30T16:00:00Z',
          raw_hash: 'sha256:' + 'a'.repeat(64),
          raw_payload: '<Event>1</Event>',
        }),
      },
    })

    const form = textarea.closest('form')!
    fireEvent.submit(form)
    fireEvent.submit(form)
    expect(mockFetch).toHaveBeenCalledTimes(1)

    await act(async () => {
      resolveFirstSubmit({
        ok: true,
        status: 201,
        headers: new Headers({ 'content-type': 'application/json' }),
        text: async () =>
          JSON.stringify({
            ingestion_id: '11111111-1111-4111-8111-111111111111',
            event_id: '22222222-2222-4222-8222-222222222222',
            source_type: 'sysmon',
            status: 'accepted',
            normalization_status: 'normalized',
            enrichment_status: 'enriched',
            possible_duplicate: false,
            received_at: '2026-11-30T16:00:01Z',
            warnings: [],
          }),
      })
    })

    const statusBox = await screen.findByRole('status')
    expect(statusBox).toHaveTextContent('Event Accepted for Ingestion')
    expect(statusBox).toHaveTextContent('Enriched')
    expect(statusBox).toHaveTextContent('2026-11-30T16:00:01Z')

    // Second submission receives 503 -> displays Service Unavailable + Request ID, no fake success
    fireEvent.submit(form)
    const alertBox = await screen.findByRole('alert')
    expect(alertBox).toHaveTextContent('Service Unavailable')
    expect(alertBox).toHaveTextContent('Request ID: req-ingest-503')
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
  })

  it('connects EventsPage ingestion -> recent ingested -> normalized explorer -> enrichment wire DTO end-to-end', async () => {
    const user = userEvent.setup()

    const wireEnrichment: EventEnrichmentWireResponse = {
      enrichment_id: 'enr-day23-1',
      event_id: 'evt-day23-1',
      ingestion_id: 'ing-day23-1',
      provider: 'autosoc.deterministic_local',
      provider_version: '0.3.0-day9',
      enrichment_status: 'enriched',
      live_lookup_performed: false,
      observable_count: 1,
      observables: [
        {
          observable_type: 'ip',
          normalized_value: '203.0.113.44',
          original_value: '203.0.113.44',
          classification: 'documentation_test',
          verdict: 'unknown',
          confidence: null,
          lookup_status: 'offline_only',
          cached: null,
          live_lookup_performed: false,
          evidence_summary: 'RFC 5737 test address',
          references: [],
          context: { ip_version: 4 },
          provenance: {
            source_event_id: 'evt-day23-1',
            ingestion_id: 'ing-day23-1',
            source_fields: ['destination_ip'],
            original_values: ['203.0.113.44'],
            provider: 'autosoc.deterministic_local',
            provider_version: '0.3.0-day9',
            method: 'deterministic_ip_classification',
            evidence: 'Classified as documentation_test',
            live_lookup_performed: false,
            lookup_timestamp: '2026-11-30T16:10:02Z',
          },
        },
      ],
      context: {
        network: {
          is_internal_src: true,
          is_internal_dst: false,
          is_external_to_internal: false,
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
        enriched_fields: ['destination_ip'],
        source_event_id: 'evt-day23-1',
        source_ingestion_id: 'ing-day23-1',
      },
      warnings: [],
      errors: [],
      attempt_count: 1,
      enriched_at: '2026-11-30T16:10:02Z',
      created_at: '2026-11-30T16:10:02Z',
      updated_at: '2026-11-30T16:10:02Z',
    }

    const wireNormalized: NormalizedEventResponse = {
      event_id: 'evt-day23-1',
      ingestion_id: 'ing-day23-1',
      raw_envelope_id: 7,
      timestamp: '2026-11-30T16:10:00.000Z',
      source_type: 'zeek',
      sensor_id: 'zeek-core-01',
      event_category: 'network',
      event_type: 'network.conn',
      host: 'sensor-core',
      user: null,
      source_ip: '10.0.0.15',
      destination_ip: '203.0.113.44',
      source_port: 51200,
      destination_port: 443,
      protocol: 'tcp',
      severity: 2,
      metadata: { pipeline_version: '0.2.0' },
      normalization_status: 'normalized',
      normalization_errors: [],
      normalization_warnings: [],
      enrichment_status: 'enriched',
      enrichment: wireEnrichment,
      created_at: '2026-11-30T16:10:01Z',
    }

    let ingestedDone = false

    mockFetch.mockImplementation((input: string, init?: RequestInit) => {
      const url = String(input)
      if (url.endsWith('/api/v1/events/ingest') && init?.method === 'POST') {
        ingestedDone = true
        return Promise.resolve({
          ok: true,
          status: 201,
          headers: new Headers({ 'content-type': 'application/json', 'X-Request-ID': 'day23-ok' }),
          text: async () =>
            JSON.stringify({
              ingestion_id: 'ing-day23-1',
              event_id: 'evt-day23-1',
              source_type: 'zeek',
              status: 'accepted',
              normalization_status: 'normalized',
              enrichment_status: 'enriched',
              possible_duplicate: false,
              received_at: '2026-11-30T16:10:01Z',
              warnings: [],
            }),
        })
      }
      if (url.includes('/api/v1/events/ingested')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          headers: new Headers({ 'content-type': 'application/json' }),
          text: async () =>
            JSON.stringify({
              items: ingestedDone
                ? [
                    {
                      ingestion_id: 'ing-day23-1',
                      source_type: 'zeek',
                      sensor_id: 'zeek-core-01',
                      ingest_time: '2026-11-30T16:10:00Z',
                      raw_hash: 'sha256:' + 'c'.repeat(64),
                      payload_size_bytes: 96,
                      raw_payload_preview: '{"id.orig_h":"10.0.0.15"}',
                      possible_duplicate: false,
                      status: 'accepted',
                      received_at: '2026-11-30T16:10:01Z',
                    },
                  ]
                : [],
              count: ingestedDone ? 1 : 0,
              limit: 20,
            }),
        })
      }
      if (url.endsWith('/api/v1/events/normalized/evt-day23-1')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          headers: new Headers({ 'content-type': 'application/json' }),
          text: async () => JSON.stringify(wireNormalized),
        })
      }
      if (
        url.includes('/api/v1/events/normalized') ||
        url.includes('/api/v1/events?') ||
        url.endsWith('/api/v1/events')
      ) {
        return Promise.resolve({
          ok: true,
          status: 200,
          headers: new Headers({ 'content-type': 'application/json' }),
          text: async () =>
            JSON.stringify({
              items: ingestedDone ? [wireNormalized] : [],
              count: ingestedDone ? 1 : 0,
              total: ingestedDone ? 1 : 0,
              limit: 20,
              offset: 0,
              has_more: false,
            }),
        })
      }
      if (url.endsWith('/api/v1/events/threat-intelligence/providers')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          headers: new Headers({ 'content-type': 'application/json' }),
          text: async () =>
            JSON.stringify({
              ti_enabled: false,
              policy: {},
              providers: [],
              generated_at: '2026-11-30T16:10:00Z',
            }),
        })
      }
      throw new Error(`Unexpected fetch URL: ${url}`)
    })

    render(<EventsPage />)

    // Initial empty states rendered cleanly
    expect(await screen.findByText('No ingested events yet')).toBeInTheDocument()
    expect(await screen.findByText('No normalized events yet')).toBeInTheDocument()

    // Submit a controlled test envelope
    const textarea = screen.getByLabelText(/event payload \(json\)/i)
    fireEvent.change(textarea, {
      target: {
        value: JSON.stringify({
          ingestion_id: 'ing-day23-1',
          source_type: 'zeek',
          sensor_id: 'zeek-core-01',
          ingest_time: '2026-11-30T16:10:00Z',
          raw_hash: 'sha256:' + 'c'.repeat(64),
          raw_payload: '{"id.orig_h":"10.0.0.15"}',
        }),
      },
    })
    await user.click(screen.getByRole('button', { name: /submit event/i }))

    // Recent ingested and normalized explorer refresh automatically from backend responses
    expect(await screen.findByText('sensor-core')).toBeInTheDocument()
    expect(screen.getByText('2026-11-30T16:10:00.000Z')).toBeInTheDocument()

    // Inspect the persisted normalized event
    await user.click(screen.getByRole('button', { name: /inspect normalized event evt-day23-1/i }))

    await waitFor(() => {
      expect(screen.getByText('203.0.113.44')).toBeInTheDocument()
      expect(screen.getByText('RFC 5737 test address')).toBeInTheDocument()
      expect(screen.getByText('2026-11-30T16:10:02Z')).toBeInTheDocument()
    })

    // Reconciled Day 23 'auth' source filter option aligns with backend SourceTypeEnum.AUTH
    const sourceFilter = screen.getByLabelText(/source/i) as HTMLSelectElement
    expect(Array.from(sourceFilter.options).map((o) => o.value)).toContain('auth')
  })
})
