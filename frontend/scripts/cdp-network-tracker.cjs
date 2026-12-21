"use strict";

/**
 * Deterministic Chrome DevTools Protocol (CDP) network request/response tracker
 * fixing E2E-SCRIPT-01:
 * - Tracks every network transaction strictly by `requestId` + HTTP `method` + normalized pathname.
 * - Explicitly separates CORS `OPTIONS` preflight responses from actual `POST`/`GET` requests.
 * - Waits for BOTH `Network.responseReceived` AND `Network.loadingFinished` (or `loadingFailed`),
 *   retrieves the full response body via `Network.getResponseBody`, parses JSON safely, and fails
 *   cleanly on missing POST, timeout, network error, disallowed status, or invalid response body.
 */

function normalizeUrlPathname(rawUrl) {
  try {
    return new URL(rawUrl).pathname;
  } catch {
    return String(rawUrl || "").split(/[?#]/)[0];
  }
}

function createCdpNetworkTracker(cdp) {
  const requestsById = new Map();
  const chronologicalEvents = [];
  const waiters = new Set();

  function notifyWaiters() {
    for (const check of Array.from(waiters)) {
      check();
    }
  }

  cdp.on("Network.requestWillBeSent", (params) => {
    const req = params.request || {};
    const method = String(req.method || "GET").toUpperCase();
    const url = String(req.url || "");
    const pathname = normalizeUrlPathname(url);
    const headers = req.headers || {};
    const startedAt = Date.now();
    const existing = requestsById.get(params.requestId);
    const record = existing || {
      requestId: params.requestId,
      method,
      url,
      pathname,
      headers,
      isPreflight: method === "OPTIONS",
      startedAt,
      status: null,
      statusText: null,
      responseHeaders: null,
      mimeType: null,
      responseReceivedAt: null,
      completedAt: null,
      failed: false,
      errorText: null,
      body: null,
      json: null,
      jsonParseError: null,
      bodyLoaded: false,
    };
    record.method = method;
    record.url = url;
    record.pathname = pathname;
    record.headers = headers;
    record.isPreflight = method === "OPTIONS";
    requestsById.set(params.requestId, record);
    chronologicalEvents.push({
      event: "requestWillBeSent",
      requestId: params.requestId,
      method,
      pathname,
      url,
      isPreflight: record.isPreflight,
      ts: startedAt,
    });
    notifyWaiters();
  });

  cdp.on("Network.responseReceived", (params) => {
    const resp = params.response || {};
    const existing = requestsById.get(params.requestId);
    const url = String(resp.url || existing?.url || "");
    const pathname = normalizeUrlPathname(url);
    const record = existing || {
      requestId: params.requestId,
      method: "UNKNOWN",
      url,
      pathname,
      headers: {},
      isPreflight: false,
      startedAt: Date.now(),
      status: null,
      statusText: null,
      responseHeaders: null,
      mimeType: null,
      responseReceivedAt: null,
      completedAt: null,
      failed: false,
      errorText: null,
      body: null,
      json: null,
      jsonParseError: null,
      bodyLoaded: false,
    };
    record.status = typeof resp.status === "number" ? resp.status : null;
    record.statusText = typeof resp.statusText === "string" ? resp.statusText : null;
    record.responseHeaders = resp.headers || {};
    record.mimeType = resp.mimeType || null;
    record.responseReceivedAt = Date.now();
    requestsById.set(params.requestId, record);
    chronologicalEvents.push({
      event: "responseReceived",
      requestId: params.requestId,
      method: record.method,
      pathname: record.pathname,
      status: record.status,
      isPreflight: record.isPreflight,
      ts: record.responseReceivedAt,
    });
    notifyWaiters();
  });

  cdp.on("Network.loadingFinished", async (params) => {
    const record = requestsById.get(params.requestId);
    if (!record) return;
    record.completedAt = Date.now();
    if (!record.isPreflight && typeof cdp.send === "function") {
      try {
        const bodyRes = await cdp.send("Network.getResponseBody", {
          requestId: params.requestId,
        });
        if (bodyRes && typeof bodyRes.body === "string") {
          record.body = bodyRes.base64Encoded
            ? Buffer.from(bodyRes.body, "base64").toString("utf8")
            : bodyRes.body;
          if (record.body.trim()) {
            try {
              record.json = JSON.parse(record.body);
            } catch (parseErr) {
              record.json = null;
              record.jsonParseError =
                parseErr instanceof Error ? parseErr.message : String(parseErr);
            }
          }
        }
      } catch {
        // Response body may be empty (e.g. 204) or unavailable
      }
    }
    record.bodyLoaded = true;
    chronologicalEvents.push({
      event: "loadingFinished",
      requestId: params.requestId,
      method: record.method,
      pathname: record.pathname,
      status: record.status,
      isPreflight: record.isPreflight,
      ts: record.completedAt,
    });
    notifyWaiters();
  });

  cdp.on("Network.loadingFailed", (params) => {
    const record = requestsById.get(params.requestId);
    if (!record) return;
    record.failed = true;
    record.errorText = params.errorText || "Network.loadingFailed";
    record.completedAt = Date.now();
    record.bodyLoaded = true;
    chronologicalEvents.push({
      event: "loadingFailed",
      requestId: params.requestId,
      method: record.method,
      pathname: record.pathname,
      errorText: record.errorText,
      isPreflight: record.isPreflight,
      ts: record.completedAt,
    });
    notifyWaiters();
  });

  function findPreflights(urlPath, afterTimestamp) {
    const matches = [];
    for (const rec of requestsById.values()) {
      if (rec.isPreflight && rec.pathname === urlPath && rec.startedAt >= afterTimestamp) {
        matches.push({
          requestId: rec.requestId,
          method: rec.method,
          status: rec.status,
          startedAt: rec.startedAt,
          responseReceivedAt: rec.responseReceivedAt,
          completedAt: rec.completedAt,
        });
      }
    }
    return matches;
  }

  /**
   * Waits strictly for a completed HTTP request matching exact `method` and `urlPath`
   * started at or after `afterTimestamp`. Never resolves on CORS `OPTIONS` preflight.
   */
  function waitForApiRequest({
    method = "POST",
    urlPath,
    afterTimestamp = 0,
    timeoutMs = 15000,
    allowedStatuses = null,
    requireValidJson = false,
    validateBody = null,
  }) {
    if (!urlPath) {
      return Promise.reject(new Error("waitForApiRequest requires urlPath"));
    }
    const targetMethod = String(method).toUpperCase();

    return new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        waiters.delete(check);
        const preflights = findPreflights(urlPath, afterTimestamp);
        const startedMatches = Array.from(requestsById.values()).filter(
          (r) => r.method === targetMethod && r.pathname === urlPath && r.startedAt >= afterTimestamp
        );
        reject(
          new Error(
            `Timed out waiting ${timeoutMs}ms for ${targetMethod} ${urlPath} ` +
              `(optionsPreflightsSeen=${preflights.length}, matchingStarted=${startedMatches.length})`
          )
        );
      }, timeoutMs);

      function finishWithRecord(rec) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        waiters.delete(check);

        const optionsPreflightsSeen = findPreflights(urlPath, afterTimestamp);
        const summary = {
          requestId: rec.requestId,
          method: rec.method,
          url: rec.url,
          pathname: rec.pathname,
          optionsPreflightsSeen,
          startedAt: rec.startedAt,
          responseReceivedAt: rec.responseReceivedAt,
          completedAt: rec.completedAt,
          durationMs:
            rec.completedAt !== null ? Math.max(0, rec.completedAt - rec.startedAt) : null,
          status: rec.status,
          statusText: rec.statusText,
          body: rec.body,
          json: rec.json,
          failed: rec.failed,
          errorText: rec.errorText,
        };

        if (rec.failed) {
          reject(
            new Error(
              `${targetMethod} ${urlPath} failed at network layer (${rec.errorText || "unknown"})`
            )
          );
          return;
        }
        if (rec.status === null) {
          reject(new Error(`${targetMethod} ${urlPath} completed without an HTTP response status`));
          return;
        }
        if (Array.isArray(allowedStatuses) && !allowedStatuses.includes(rec.status)) {
          reject(
            new Error(
              `${targetMethod} ${urlPath} returned unexpected HTTP ${rec.status} ` +
                `(expected one of [${allowedStatuses.join(", ")}])`
            )
          );
          return;
        }
        if (requireValidJson && (rec.json === null || rec.jsonParseError)) {
          reject(
            new Error(
              `${targetMethod} ${urlPath} returned invalid JSON body` +
                (rec.jsonParseError ? `: ${rec.jsonParseError}` : "")
            )
          );
          return;
        }
        if (typeof validateBody === "function") {
          const checkRes = validateBody(rec.json, summary);
          if (checkRes === false) {
            reject(new Error(`${targetMethod} ${urlPath} failed response body validation`));
            return;
          }
          if (checkRes && typeof checkRes === "object" && checkRes.ok === false) {
            reject(
              new Error(
                `${targetMethod} ${urlPath} failed response body validation: ${checkRes.reason || "invalid payload"}`
              )
            );
            return;
          }
        }
        resolve(summary);
      }

      function check() {
        for (const rec of requestsById.values()) {
          if (
            !rec.isPreflight &&
            rec.method === targetMethod &&
            rec.pathname === urlPath &&
            rec.startedAt >= afterTimestamp &&
            rec.completedAt !== null &&
            rec.bodyLoaded
          ) {
            finishWithRecord(rec);
            return;
          }
        }
      }

      waiters.add(check);
      check();
    });
  }

  function getAuditSummary() {
    const all = Array.from(requestsById.values());
    const spoofedHeaderRequests = all.filter((rec) => {
      const keys = Object.keys(rec.headers || {}).map((k) => k.toLowerCase());
      return (
        keys.includes("x-tenant-id") ||
        keys.includes("x-role") ||
        keys.includes("x-user")
      );
    });
    return {
      totalRequests: all.length,
      directBrowserCallsToOllama11434: all.filter((r) => r.url.includes("11434")).length,
      directBrowserCallsToQdrant6333: all.filter((r) => r.url.includes("6333")).length,
      spoofedHeaderCount: spoofedHeaderRequests.length,
      chronologicalEvents,
    };
  }

  return {
    waitForApiRequest,
    getAuditSummary,
    requestsById,
  };
}

module.exports = {
  createCdpNetworkTracker,
  normalizeUrlPathname,
};
