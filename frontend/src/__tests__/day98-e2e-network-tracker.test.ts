/* eslint-disable @typescript-eslint/no-require-imports */
const { createCdpNetworkTracker } = require("../../scripts/cdp-network-tracker.cjs")

function createMockCdp(bodiesByRequestId: Record<string, { body: string; base64Encoded?: boolean }> = {}) {
  const listeners = new Map<string, Array<(params: Record<string, unknown>) => unknown>>()
  return {
    on(event: string, fn: (params: Record<string, unknown>) => unknown) {
      const list = listeners.get(event) ?? []
      list.push(fn)
      listeners.set(event, list)
    },
    async emit(event: string, params: Record<string, unknown>) {
      for (const fn of listeners.get(event) ?? []) {
        await fn(params)
      }
    },
    async send(method: string, params: { requestId?: string } = {}) {
      if (method === "Network.getResponseBody" && params.requestId) {
        return bodiesByRequestId[params.requestId] ?? { body: "", base64Encoded: false }
      }
      return {}
    },
  }
}

describe("Day 98 — E2E-SCRIPT-01 CDP Network Tracker (OPTIONS Preflight vs POST Completion)", () => {
  it("ignores CORS OPTIONS 200 preflight and resolves only after matched POST request completes with status and parsed body", async () => {
    const cdp = createMockCdp({
      "req-post-1": {
        body: JSON.stringify({
          ok: true,
          status: "valid",
          action_authorization_granted: false,
        }),
        base64Encoded: false,
      },
    })
    const tracker = createCdpNetworkTracker(cdp)
    const startTs = Date.now()

    const waitPromise = tracker.waitForApiRequest({
      method: "POST",
      urlPath: "/api/v1/llm/generate-structured",
      afterTimestamp: startTs,
      timeoutMs: 2000,
      allowedStatuses: [200],
      requireValidJson: true,
      validateBody: (json: { action_authorization_granted?: boolean } | null) => ({
        ok: json?.action_authorization_granted === false,
        reason: "Must enforce action_authorization_granted=false",
      }),
    })

    // 1. CORS OPTIONS preflight arrives first and finishes with HTTP 200
    await cdp.emit("Network.requestWillBeSent", {
      requestId: "req-opt-1",
      request: {
        method: "OPTIONS",
        url: "http://127.0.0.1:18000/api/v1/llm/generate-structured",
        headers: {},
      },
    })
    await cdp.emit("Network.responseReceived", {
      requestId: "req-opt-1",
      response: {
        url: "http://127.0.0.1:18000/api/v1/llm/generate-structured",
        status: 200,
        statusText: "OK",
        headers: {},
      },
    })
    await cdp.emit("Network.loadingFinished", { requestId: "req-opt-1" })

    // 2. Actual POST starts and completes afterwards with full JSON body
    await cdp.emit("Network.requestWillBeSent", {
      requestId: "req-post-1",
      request: {
        method: "POST",
        url: "http://127.0.0.1:18000/api/v1/llm/generate-structured",
        headers: { Authorization: "Bearer tok-demo" },
      },
    })
    await cdp.emit("Network.responseReceived", {
      requestId: "req-post-1",
      response: {
        url: "http://127.0.0.1:18000/api/v1/llm/generate-structured",
        status: 200,
        statusText: "OK",
        headers: { "content-type": "application/json" },
      },
    })
    await cdp.emit("Network.loadingFinished", { requestId: "req-post-1" })

    const result = await waitPromise
    expect(result.requestId).toBe("req-post-1")
    expect(result.method).toBe("POST")
    expect(result.status).toBe(200)
    expect(result.optionsPreflightsSeen).toHaveLength(1)
    expect(result.optionsPreflightsSeen[0].requestId).toBe("req-opt-1")
    expect(result.json).toEqual({
      ok: true,
      status: "valid",
      action_authorization_granted: false,
    })
  })

  it("fails with descriptive timeout when OPTIONS succeeds but the actual POST is missing", async () => {
    const cdp = createMockCdp()
    const tracker = createCdpNetworkTracker(cdp)
    const startTs = Date.now()

    await cdp.emit("Network.requestWillBeSent", {
      requestId: "req-opt-only",
      request: {
        method: "OPTIONS",
        url: "http://127.0.0.1:18000/api/v1/llm/generate-structured",
        headers: {},
      },
    })
    await cdp.emit("Network.responseReceived", {
      requestId: "req-opt-only",
      response: {
        url: "http://127.0.0.1:18000/api/v1/llm/generate-structured",
        status: 200,
        headers: {},
      },
    })
    await cdp.emit("Network.loadingFinished", { requestId: "req-opt-only" })

    await expect(
      tracker.waitForApiRequest({
        method: "POST",
        urlPath: "/api/v1/llm/generate-structured",
        afterTimestamp: startTs,
        timeoutMs: 80,
      })
    ).rejects.toThrow(/Timed out waiting .*POST \/api\/v1\/llm\/generate-structured.*optionsPreflightsSeen=1, matchingStarted=0/i)
  })

  it("fails when the matched POST returns an unexpected HTTP error status, network failure, or invalid JSON body", async () => {
    // 1. Disallowed HTTP status (500 when only 200 allowed)
    const cdp500 = createMockCdp({
      "req-500": { body: JSON.stringify({ detail: "boom" }) },
    })
    const tracker500 = createCdpNetworkTracker(cdp500)
    const p500 = tracker500.waitForApiRequest({
      method: "POST",
      urlPath: "/api/v1/llm/generate-structured",
      afterTimestamp: Date.now() - 10,
      timeoutMs: 1000,
      allowedStatuses: [200],
      requireValidJson: true,
    })
    await cdp500.emit("Network.requestWillBeSent", {
      requestId: "req-500",
      request: { method: "POST", url: "http://127.0.0.1:18000/api/v1/llm/generate-structured" },
    })
    await cdp500.emit("Network.responseReceived", {
      requestId: "req-500",
      response: { url: "http://127.0.0.1:18000/api/v1/llm/generate-structured", status: 500 },
    })
    await cdp500.emit("Network.loadingFinished", { requestId: "req-500" })
    await expect(p500).rejects.toThrow(/unexpected HTTP 500/i)

    // 2. Invalid JSON body
    const cdpBadJson = createMockCdp({
      "req-bad-json": { body: "<html>not-json</html>" },
    })
    const trackerBadJson = createCdpNetworkTracker(cdpBadJson)
    const pBadJson = trackerBadJson.waitForApiRequest({
      method: "POST",
      urlPath: "/api/v1/llm/generate-structured",
      afterTimestamp: Date.now() - 10,
      timeoutMs: 1000,
      allowedStatuses: [200],
      requireValidJson: true,
    })
    await cdpBadJson.emit("Network.requestWillBeSent", {
      requestId: "req-bad-json",
      request: { method: "POST", url: "http://127.0.0.1:18000/api/v1/llm/generate-structured" },
    })
    await cdpBadJson.emit("Network.responseReceived", {
      requestId: "req-bad-json",
      response: { url: "http://127.0.0.1:18000/api/v1/llm/generate-structured", status: 200 },
    })
    await cdpBadJson.emit("Network.loadingFinished", { requestId: "req-bad-json" })
    await expect(pBadJson).rejects.toThrow(/invalid JSON body/i)

    // 3. Network layer loadingFailed
    const cdpFail = createMockCdp()
    const trackerFail = createCdpNetworkTracker(cdpFail)
    const pFail = trackerFail.waitForApiRequest({
      method: "POST",
      urlPath: "/api/v1/llm/generate-structured",
      afterTimestamp: Date.now() - 10,
      timeoutMs: 1000,
    })
    await cdpFail.emit("Network.requestWillBeSent", {
      requestId: "req-net-err",
      request: { method: "POST", url: "http://127.0.0.1:18000/api/v1/llm/generate-structured" },
    })
    await cdpFail.emit("Network.loadingFailed", {
      requestId: "req-net-err",
      errorText: "net::ERR_CONNECTION_REFUSED",
    })
    await expect(pFail).rejects.toThrow(/ERR_CONNECTION_REFUSED/i)
  })
})
