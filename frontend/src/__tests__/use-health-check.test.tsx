import { renderHook, waitFor, act } from '@testing-library/react'
import { useHealthCheck } from '@/hooks/use-health-check'

// Mock the API module
jest.mock('@/lib/api', () => ({
  checkHealth: jest.fn(),
}))

import { checkHealth } from '@/lib/api'

describe('useHealthCheck', () => {
  beforeEach(() => {
    jest.clearAllMocks()
  })

  it('should start in loading state', async () => {
    let resolveHealth: (val: { status: "connected" | "unavailable" }) => void
    const pendingPromise = new Promise<{ status: "connected" | "unavailable" }>((resolve) => {
      resolveHealth = resolve
    })
    ;(checkHealth as jest.Mock).mockReturnValueOnce(pendingPromise)

    const { result } = renderHook(() => useHealthCheck())

    expect(result.current.status).toBe('loading')

    await act(async () => {
      resolveHealth!({ status: 'connected' })
    })
  })

  it('should transition to connected on successful health check', async () => {
    ;(checkHealth as jest.Mock).mockResolvedValueOnce({ status: 'connected' })

    const { result } = renderHook(() => useHealthCheck())

    await waitFor(() => {
      expect(result.current.status).toBe('connected')
    })

    expect(checkHealth).toHaveBeenCalledTimes(1)
  })

  it('should transition to unavailable on failed health check', async () => {
    ;(checkHealth as jest.Mock).mockResolvedValueOnce({ status: 'unavailable' })

    const { result } = renderHook(() => useHealthCheck())

    await waitFor(() => {
      expect(result.current.status).toBe('unavailable')
    })
  })

  it('should retry health check when retry is called', async () => {
    ;(checkHealth as jest.Mock)
      .mockResolvedValueOnce({ status: 'unavailable' })
      .mockResolvedValueOnce({ status: 'connected' })

    const { result } = renderHook(() => useHealthCheck())

    await waitFor(() => {
      expect(result.current.status).toBe('unavailable')
    })

    await act(async () => {
      result.current.retry()
    })

    await waitFor(() => {
      expect(result.current.status).toBe('connected')
    })

    expect(checkHealth).toHaveBeenCalledTimes(2)
  })

  it('ignores stale out-of-order health responses on retry and unmounts cleanly', async () => {
    let resolveInitial!: (val: { status: 'connected' | 'unavailable' }) => void
    let resolveRetry!: (val: { status: 'connected' | 'unavailable' }) => void

    ;(checkHealth as jest.Mock)
      .mockImplementationOnce(() => new Promise((r) => { resolveInitial = r }))
      .mockImplementationOnce(() => new Promise((r) => { resolveRetry = r }))

    const { result, unmount } = renderHook(() => useHealthCheck())

    act(() => {
      void result.current.retry()
    })

    await act(async () => {
      resolveRetry({ status: 'connected' })
    })
    expect(result.current.status).toBe('connected')

    await act(async () => {
      resolveInitial({ status: 'unavailable' })
    })
    expect(result.current.status).toBe('connected')

    unmount()
  })

  it('ignores duplicate retry calls while a retry is already in flight', async () => {
    let resolveRetry!: (val: { status: 'connected' | 'unavailable' }) => void
    ;(checkHealth as jest.Mock)
      .mockResolvedValueOnce({ status: 'connected' })
      .mockImplementationOnce(() => new Promise((r) => { resolveRetry = r }))

    const { result } = renderHook(() => useHealthCheck())
    await waitFor(() => expect(result.current.status).toBe('connected'))

    act(() => {
      void result.current.retry()
      void result.current.retry()
    })
    expect(checkHealth).toHaveBeenCalledTimes(2)

    await act(async () => {
      resolveRetry({ status: 'connected' })
    })
    expect(result.current.isRetrying).toBe(false)
  })

  it('recovers cleanly from unavailable error state back to connected and clears stale flags', async () => {
    ;(checkHealth as jest.Mock)
      .mockResolvedValueOnce({ status: 'connected' })
      .mockResolvedValueOnce({
        status: 'unavailable',
        error: new DOMException('Timed out', 'AbortError'),
      })
      .mockResolvedValueOnce({ status: 'connected' })

    const { result } = renderHook(() => useHealthCheck())
    await waitFor(() => expect(result.current.status).toBe('connected'))

    await act(async () => {
      await result.current.retry()
    })
    expect(result.current.status).toBe('unavailable')
    expect(result.current.isStale).toBe(true)
    expect(result.current.errorCategory).toBe('timeout')
    expect(result.current.errorMessage).toMatch(/timed out/i)

    await act(async () => {
      await result.current.retry()
    })
    expect(result.current.status).toBe('connected')
    expect(result.current.isStale).toBe(false)
    expect(result.current.errorCategory).toBeNull()
    expect(result.current.errorMessage).toBeNull()
    expect(result.current.lastSuccessAt).toBeTruthy()
  })
})
