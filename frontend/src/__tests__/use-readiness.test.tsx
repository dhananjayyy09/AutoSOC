import { renderHook, waitFor, act } from '@testing-library/react'
import { useReadiness } from '@/hooks/use-readiness'
import type { ReadinessResult } from '@/types'

// Mock the API module
jest.mock('@/lib/api', () => ({
  checkReadiness: jest.fn(),
}))

import { checkReadiness } from '@/lib/api'

describe('useReadiness', () => {
  beforeEach(() => {
    jest.clearAllMocks()
  })

  it('should start in loading state', async () => {
    let resolveReadiness: (val: ReadinessResult) => void
    const pendingPromise = new Promise<ReadinessResult>((resolve) => {
      resolveReadiness = resolve
    })
    ;(checkReadiness as jest.Mock).mockReturnValueOnce(pendingPromise)

    const { result } = renderHook(() => useReadiness())

    expect(result.current.state).toBe('loading')

    await act(async () => {
      resolveReadiness!({ state: 'ready' })
    })
  })

  it('should transition to ready when dependencies are healthy', async () => {
    const mockData = {
      status: 'ok',
      postgres: true,
      redis: true,
      qdrant: true,
      kafka: true,
    }
    ;(checkReadiness as jest.Mock).mockResolvedValueOnce({
      state: 'ready',
      data: mockData,
    })

    const { result } = renderHook(() => useReadiness())

    await waitFor(() => {
      expect(result.current.state).toBe('ready')
      expect(result.current.data).toEqual(mockData)
    })

    expect(checkReadiness).toHaveBeenCalledTimes(1)
  })

  it('should transition to degraded when any dependency fails', async () => {
    const degradedData = {
      status: 'degraded',
      postgres: false,
      redis: true,
      qdrant: true,
      kafka: true,
    }
    ;(checkReadiness as jest.Mock).mockResolvedValueOnce({
      state: 'degraded',
      data: degradedData,
    })

    const { result } = renderHook(() => useReadiness())

    await waitFor(() => {
      expect(result.current.state).toBe('degraded')
      expect(result.current.data).toEqual(degradedData)
    })
  })

  it('should transition to unavailable on network failure', async () => {
    ;(checkReadiness as jest.Mock).mockResolvedValueOnce({
      state: 'unavailable',
      error: new Error('Failed to fetch'),
    })

    const { result } = renderHook(() => useReadiness())

    await waitFor(() => {
      expect(result.current.state).toBe('unavailable')
    })
  })

  it('should retry readiness check when retry is called', async () => {
    ;(checkReadiness as jest.Mock)
      .mockResolvedValueOnce({ state: 'unavailable' })
      .mockResolvedValueOnce({
        state: 'ready',
        data: { status: 'ok', postgres: true, redis: true, qdrant: true, kafka: true },
      })

    const { result } = renderHook(() => useReadiness())

    await waitFor(() => {
      expect(result.current.state).toBe('unavailable')
    })

    await act(async () => {
      result.current.retry()
    })

    await waitFor(() => {
      expect(result.current.state).toBe('ready')
    })

    expect(checkReadiness).toHaveBeenCalledTimes(2)
  })

  it('clears stale readiness data when retry transitions to unavailable', async () => {
    ;(checkReadiness as jest.Mock)
      .mockResolvedValueOnce({
        state: 'ready',
        data: { status: 'ok', postgres: true, redis: true, qdrant: true, kafka: true },
      })
      .mockResolvedValueOnce({ state: 'unavailable' })

    const { result } = renderHook(() => useReadiness())

    await waitFor(() => {
      expect(result.current.state).toBe('ready')
      expect(result.current.data?.postgres).toBe(true)
    })

    await act(async () => {
      await result.current.retry()
    })

    await waitFor(() => {
      expect(result.current.state).toBe('unavailable')
      expect(result.current.data).toBeUndefined()
    })
  })

  it('ignores stale out-of-order readiness responses on rapid retry and unmounts cleanly', async () => {
    let resolveInitial!: (val: ReadinessResult) => void
    let resolveRetry!: (val: ReadinessResult) => void

    ;(checkReadiness as jest.Mock)
      .mockImplementationOnce(() => new Promise((r) => { resolveInitial = r }))
      .mockImplementationOnce(() => new Promise((r) => { resolveRetry = r }))

    const { result, unmount } = renderHook(() => useReadiness())

    act(() => {
      void result.current.retry()
    })

    await act(async () => {
      resolveRetry({
        state: 'ready',
        data: { status: 'ok', postgres: true, redis: true, qdrant: true, kafka: true },
      })
    })
    expect(result.current.state).toBe('ready')
    expect(result.current.data?.postgres).toBe(true)

    await act(async () => {
      resolveInitial({ state: 'unavailable' })
    })
    expect(result.current.state).toBe('ready')
    expect(result.current.data?.postgres).toBe(true)

    unmount()
  })

  it('ignores duplicate retry calls while a readiness retry is already in flight', async () => {
    let resolveRetry!: (val: ReadinessResult) => void
    ;(checkReadiness as jest.Mock)
      .mockResolvedValueOnce({
        state: 'ready',
        data: { status: 'ok', postgres: true, redis: true, qdrant: true, kafka: true },
      })
      .mockImplementationOnce(() => new Promise((r) => { resolveRetry = r }))

    const { result } = renderHook(() => useReadiness())
    await waitFor(() => expect(result.current.state).toBe('ready'))

    act(() => {
      void result.current.retry()
      void result.current.retry()
    })
    expect(checkReadiness).toHaveBeenCalledTimes(2)

    await act(async () => {
      resolveRetry({
        state: 'ready',
        data: { status: 'ok', postgres: true, redis: true, qdrant: true, kafka: true },
      })
    })
    expect(result.current.isRetrying).toBe(false)
  })

  it('recovers cleanly from unavailable error state back to ready and clears stale flags', async () => {
    ;(checkReadiness as jest.Mock)
      .mockResolvedValueOnce({
        state: 'ready',
        data: { status: 'ok', postgres: true, redis: true, qdrant: true, kafka: true },
      })
      .mockResolvedValueOnce({
        state: 'unavailable',
        error: new TypeError('Failed to fetch'),
      })
      .mockResolvedValueOnce({
        state: 'ready',
        data: { status: 'ok', postgres: true, redis: true, qdrant: true, kafka: true },
      })

    const { result } = renderHook(() => useReadiness())
    await waitFor(() => expect(result.current.state).toBe('ready'))

    await act(async () => {
      await result.current.retry()
    })
    expect(result.current.state).toBe('unavailable')
    expect(result.current.isStale).toBe(true)
    expect(result.current.errorCategory).toBe('network')
    expect(result.current.data).toBeUndefined()

    await act(async () => {
      await result.current.retry()
    })
    expect(result.current.state).toBe('ready')
    expect(result.current.isStale).toBe(false)
    expect(result.current.errorCategory).toBeNull()
    expect(result.current.errorMessage).toBeNull()
    expect(result.current.data?.postgres).toBe(true)
  })
})
