import React from 'react'
import '@testing-library/jest-dom'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HealthCheck } from '@/components/health-check'

jest.mock('@/lib/api', () => ({
  checkHealth: jest.fn(),
  checkReadiness: jest.fn(),
}))

import { checkHealth, checkReadiness } from '@/lib/api'

describe('HealthCheck Component', () => {
  beforeEach(() => {
    jest.clearAllMocks()
  })

  it('displays connected liveness and ready readiness when backend is fully operational', async () => {
    ;(checkHealth as jest.Mock).mockResolvedValue({
      status: 'connected',
      data: { status: 'ok', service: 'autosoc-backend' },
    })
    ;(checkReadiness as jest.Mock).mockResolvedValue({
      state: 'ready',
      data: {
        status: 'ok',
        postgres: true,
        redis: true,
        qdrant: true,
        kafka: true,
      },
    })

    render(<HealthCheck />)

    await waitFor(() => {
      expect(screen.getByText('Backend Connected')).toBeInTheDocument()
      expect(screen.getByText('READY')).toBeInTheDocument()
    })

    expect(screen.getAllByText('Ready').length).toBe(4) // postgres, redis, qdrant, kafka
  })

  it('displays degraded state when an infrastructure dependency fails', async () => {
    ;(checkHealth as jest.Mock).mockResolvedValue({
      status: 'connected',
      data: { status: 'ok', service: 'autosoc-backend' },
    })
    ;(checkReadiness as jest.Mock).mockResolvedValue({
      state: 'degraded',
      data: {
        status: 'degraded',
        postgres: false,
        redis: true,
        qdrant: true,
        kafka: true,
      },
    })

    render(<HealthCheck />)

    await waitFor(() => {
      expect(screen.getByText('Backend Connected')).toBeInTheDocument()
      expect(screen.getByText('DEGRADED / NOT READY')).toBeInTheDocument()
      expect(screen.getByText('Not Ready')).toBeInTheDocument() // postgres not ready
    })
  })

  it('displays unavailable state when backend is offline', async () => {
    ;(checkHealth as jest.Mock).mockResolvedValue({
      status: 'unavailable',
    })
    ;(checkReadiness as jest.Mock).mockResolvedValue({
      state: 'unavailable',
    })

    render(<HealthCheck />)

    await waitFor(() => {
      expect(screen.getByText('Backend Unavailable')).toBeInTheDocument()
      expect(screen.getByText('UNAVAILABLE')).toBeInTheDocument()
      expect(screen.getAllByText('Unknown').length).toBe(4)
    })
    expect(screen.queryByText('Not Ready')).not.toBeInTheDocument()
  })

  it('shows Checking... for infrastructure dependencies while readiness request is loading', () => {
    ;(checkHealth as jest.Mock).mockReturnValue(new Promise(() => {}))
    ;(checkReadiness as jest.Mock).mockReturnValue(new Promise(() => {}))

    render(<HealthCheck />)
    expect(screen.getByText('CHECKING...')).toBeInTheDocument()
    expect(screen.getAllByText('Checking...').length).toBe(4)
    expect(screen.queryByText('Not Ready')).not.toBeInTheDocument()
  })

  it('calls retry when Refresh button is clicked', async () => {
    const user = userEvent.setup()
    ;(checkHealth as jest.Mock).mockResolvedValue({ status: 'connected' })
    ;(checkReadiness as jest.Mock).mockResolvedValue({
      state: 'ready',
      data: { status: 'ok', postgres: true, redis: true, qdrant: true, kafka: true },
    })

    render(<HealthCheck />)

    await waitFor(() => {
      expect(screen.getByText('READY')).toBeInTheDocument()
    })

    const refreshButton = screen.getByRole('button', { name: /refresh/i })
    await user.click(refreshButton)

    await waitFor(() => {
      expect(checkHealth).toHaveBeenCalledTimes(2)
      expect(checkReadiness).toHaveBeenCalledTimes(2)
    })
  })

  it('surfaces timeout diagnostics and marks prior timestamp stale when refresh fails', async () => {
    const user = userEvent.setup()
    ;(checkHealth as jest.Mock)
      .mockResolvedValueOnce({ status: 'connected' })
      .mockResolvedValueOnce({
        status: 'unavailable',
        error: new DOMException('Aborted', 'AbortError'),
      })
    ;(checkReadiness as jest.Mock)
      .mockResolvedValueOnce({
        state: 'ready',
        data: { status: 'ok', postgres: true, redis: true, qdrant: true, kafka: true },
      })
      .mockResolvedValueOnce({
        state: 'unavailable',
        error: new TypeError('Failed to fetch'),
      })

    render(<HealthCheck />)

    await waitFor(() => {
      expect(screen.getByText('READY')).toBeInTheDocument()
      expect(screen.getByText(/Last verified:/i)).toBeInTheDocument()
    })

    await user.click(screen.getByRole('button', { name: /refresh/i }))

    await waitFor(() => {
      expect(screen.getByText('Backend Unavailable')).toBeInTheDocument()
      expect(screen.getByText(/timed out waiting for the backend service/i)).toBeInTheDocument()
      expect(screen.getByText(/unable to reach the server/i)).toBeInTheDocument()
      expect(screen.getByText(/\(stale — latest check failed\)/i)).toBeInTheDocument()
      expect(screen.getAllByText('Unknown').length).toBe(4)
    })
  })

  it('prevents duplicate concurrent refresh requests and exposes accessible landmarks', async () => {
    const user = userEvent.setup()
    let resolveHealth!: (v: { status: 'connected' | 'unavailable' }) => void
    let resolveReady!: (v: { state: 'ready' }) => void

    ;(checkHealth as jest.Mock)
      .mockResolvedValueOnce({ status: 'connected' })
      .mockImplementationOnce(() => new Promise((r) => { resolveHealth = r }))
    ;(checkReadiness as jest.Mock)
      .mockResolvedValueOnce({
        state: 'ready',
        data: { status: 'ok', postgres: true, redis: true, qdrant: true, kafka: true },
      })
      .mockImplementationOnce(() => new Promise((r) => { resolveReady = r }))

    render(<HealthCheck />)

    expect(screen.getByRole('region', { name: 'System operational status' })).toBeInTheDocument()

    await waitFor(() => {
      expect(screen.getByText('READY')).toBeInTheDocument()
    })

    const btn = screen.getByRole('button', { name: 'Refresh system status' })
    await user.click(btn)
    await user.click(btn)

    expect(screen.getByRole('button', { name: 'Refreshing system status' })).toBeDisabled()
    expect(checkHealth).toHaveBeenCalledTimes(2)
    expect(checkReadiness).toHaveBeenCalledTimes(2)

    resolveHealth({ status: 'connected' })
    resolveReady({ state: 'ready' })

    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Refresh system status' })).not.toBeDisabled()
    })
  })
})
