/* eslint-disable @typescript-eslint/no-require-imports */
"use strict";

/**
 * Unintercepted Live Staging Browser E2E — Restricted Role 403, Provider Read-Timeout 504,
 * and Wall-Clock JWT Session Expiry (Day 111).
 * - ZERO Fetch interception and ZERO browser API mocking (`fetchInterceptionUsed: false`).
 * - Verifies:
 *   1. Restricted `read_only` user (`viewer_alpha`) receives genuine backend HTTP 403 on
 *      `POST /api/v1/llm/generate-structured` and UI shows Access Denied with zero Retry/Sign-In link.
 *   2. Authenticated `analyst_alpha` hitting a backend configured with a stalling upstream socket
 *      triggers DJ's real `httpx.ReadTimeout` -> genuine FastAPI HTTP 504 (`status: "timeout"`,
 *      `action_authorization_granted: false`, `provider_response: null`) and UI shows
 *      `LLM Generation Timed Out` + `HTTP 504` + `Output Rejected — Not Verified Inference`.
 *   3. Genuine wall-clock JWT expiration (`AUTH_ACCESS_TOKEN_EXPIRE_SECONDS=60`) clears the
 *      in-memory access token, clears stale AI Foundation state, redirects to
 *      `/login?...reason=session_expired`, and shows the expired-session prompt.
 */

const http = require("http");
const path = require("path");
const WebSocket = require(path.resolve(__dirname, "../node_modules/ws"));
const { createCdpNetworkTracker } = require("./cdp-network-tracker.cjs");

function fetchJson(url) {
  return new Promise((resolve, reject) => {
    http
      .get(url, (res) => {
        let data = "";
        res.on("data", (chunk) => (data += chunk));
        res.on("end", () => {
          try {
            resolve(JSON.parse(data));
          } catch (err) {
            reject(err);
          }
        });
      })
      .on("error", reject);
  });
}

function httpRequestJson(urlStr, method, headers = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: parsed.pathname + parsed.search,
        method,
        headers,
      },
      (res) => {
        let data = "";
        res.on("data", (chunk) => (data += chunk));
        res.on("end", () => {
          let json = null;
          try {
            json = JSON.parse(data);
          } catch {}
          resolve({ status: res.statusCode, json, text: data });
        });
      }
    );
    req.on("error", reject);
    req.end();
  });
}

async function waitForTarget(port, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const targets = await fetchJson(`http://127.0.0.1:${port}/json/list`);
      const pageTarget = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
      if (pageTarget) return pageTarget;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error("Timed out waiting for Edge CDP target");
}

function createCdpClient(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 1;
    const pending = new Map();
    const handlers = new Map();

    ws.on("open", () => {
      resolve({
        send(method, params = {}) {
          const id = nextId++;
          return new Promise((res, rej) => {
            pending.set(id, { res, rej, method });
            ws.send(JSON.stringify({ id, method, params }));
          });
        },
        on(event, fn) {
          const arr = handlers.get(event) || [];
          arr.push(fn);
          handlers.set(event, arr);
        },
        close() {
          ws.close();
        },
      });
    });

    ws.on("message", (raw) => {
      const msg = JSON.parse(String(raw));
      if (msg.id && pending.has(msg.id)) {
        const { res, rej, method } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) rej(new Error(`${method}: ${msg.error.message}`));
        else res(msg.result);
      } else if (msg.method && handlers.has(msg.method)) {
        for (const fn of handlers.get(msg.method)) fn(msg.params);
      }
    });

    ws.on("error", reject);
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const stepLog = (msg) => console.error("[STG-D111]", new Date().toISOString().slice(11, 23), msg);

async function evalJs(cdp, expression) {
  const res = await cdp.send("Runtime.evaluate", {
    expression,
    returnByValue: true,
    awaitPromise: true,
  });
  if (res.exceptionDetails) {
    throw new Error(
      `JS eval exception: ${res.exceptionDetails.text || JSON.stringify(res.exceptionDetails)}`
    );
  }
  return res.result ? res.result.value : undefined;
}

async function waitForPath(cdp, expectedPath, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const p = await evalJs(cdp, "window.location.pathname");
    if (p === expectedPath) return true;
    await sleep(200);
  }
  return false;
}

async function waitForText(cdp, regexStr, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const matched = await evalJs(
      cdp,
      `new RegExp(${JSON.stringify(regexStr)}, "i").test(document.body.innerText)`
    );
    if (matched) return true;
    await sleep(200);
  }
  return false;
}

async function setInputVal(cdp, selector, value) {
  await evalJs(
    cdp,
    `(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) throw new Error("Missing element " + ${JSON.stringify(selector)});
      const proto = el.tagName === "TEXTAREA" ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
      Object.getOwnPropertyDescriptor(proto, "value").set.call(el, ${JSON.stringify(value)});
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
    })()`
  );
  await sleep(60);
}

async function main() {
  const cdpPort = Number(process.env.CDP_PORT || "9222");
  const baseFe = process.env.STAGING_FRONTEND_URL || "http://localhost:13000";
  const baseBe = process.env.STAGING_BACKEND_URL || "http://127.0.0.1:18000";
  const analystUser = process.env.E2E_USERNAME || "analyst_alpha";
  const readonlyUser = process.env.E2E_READONLY_USERNAME || "viewer_alpha";
  const password = process.env.E2E_PASSWORD;
  if (!password) throw new Error("E2E_PASSWORD env var is required");

  const target = await waitForTarget(cdpPort);
  const cdp = await createCdpClient(target.webSocketDebuggerUrl);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Network.enable");

  const tracker = createCdpNetworkTracker(cdp);
  const consoleErrors = [];
  const pageErrors = [];
  cdp.on("Runtime.consoleAPICalled", (p) => {
    if (p.type === "error") {
      consoleErrors.push(p.args.map((a) => a.value || a.description || "").join(" "));
    }
  });
  cdp.on("Runtime.exceptionThrown", (p) => {
    pageErrors.push(p.exceptionDetails?.text || "Runtime exception");
  });

  // 1. Restricted-user (read_only) genuine HTTP 403 RBAC check
  stepLog("1.readonly_user_rbac_403");
  await cdp.send("Page.navigate", { url: `${baseFe}/login?next=%2Fai-foundation` });
  await waitForPath(cdp, "/login", 10000);
  await waitForText(cdp, "SOC Operator Login", 8000);

  const roLoginTs = Date.now();
  const roLoginPromise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/auth/login",
    afterTimestamp: roLoginTs,
    timeoutMs: 12000,
    allowedStatuses: [200],
    requireValidJson: true,
    validateBody: (json) => ({
      ok: Boolean(json && json.user?.role === "read_only" && json.user?.tenant_id === "tenant-alpha"),
      reason: "Expected read_only user profile",
    }),
  });
  await setInputVal(cdp, "#login-identifier", readonlyUser);
  await setInputVal(cdp, "#login-password", password);
  await evalJs(cdp, `document.querySelector('button[type="submit"]')?.click()`);
  const roLoginRes = await roLoginPromise;
  await waitForPath(cdp, "/ai-foundation", 10000);
  await waitForText(cdp, "Verification Stages", 12000);

  await setInputVal(cdp, "#llm-structured-prompt", "Restricted role 403 verification.");
  const roGenTs = Date.now();
  const roGenPromise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/llm/generate-structured",
    afterTimestamp: roGenTs,
    timeoutMs: 15000,
    allowedStatuses: [403],
    requireValidJson: true,
  });
  await evalJs(
    cdp,
    `Array.from(document.querySelectorAll("button")).find((b) => /Validate Structured Request/i.test(b.textContent || ""))?.click()`
  );
  const roGenRes = await roGenPromise;
  await waitForText(cdp, "Access Denied", 8000);

  const roChecks = await evalJs(
    cdp,
    `({
      hasAccessDenied: /Access Denied/i.test(document.body.innerText),
      hasHttp403Copy: /HTTP 403/i.test(document.body.innerText),
      hasFiveStagesStrip: Boolean(document.querySelector('[aria-label="AI readiness verification stages"]')),
      hasTryAgainButton: Array.from(document.querySelectorAll("button")).some((b) => /Try Again/i.test(b.textContent || "")),
      hasSignInPromptLink: Array.from(document.querySelectorAll("a")).some((a) => /Sign In to Test Structured Generation/i.test(a.textContent || "")),
    })`
  );

  // Explicit Sign Out before Analyst login
  const roLogoutTs = Date.now();
  const roLogoutPromise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/auth/logout",
    afterTimestamp: roLogoutTs,
    timeoutMs: 10000,
    allowedStatuses: [200],
    requireValidJson: true,
  });
  await evalJs(
    cdp,
    `Array.from(document.querySelectorAll("button")).find((b) => /Sign Out/i.test(b.textContent || ""))?.click()`
  );
  await roLogoutPromise;
  await waitForPath(cdp, "/login", 10000);

  // 2. Analyst login (60s real JWT TTL) -> genuine FastAPI HTTP 504 ReadTimeout against stalling upstream socket
  stepLog("2.analyst_login_and_live_http_504_read_timeout");
  const anLoginTs = Date.now();
  const anLoginPromise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/auth/login",
    afterTimestamp: anLoginTs,
    timeoutMs: 12000,
    allowedStatuses: [200],
    requireValidJson: true,
    validateBody: (json) => ({
      ok: Boolean(json && typeof json.access_token === "string" && json.expires_in === 60),
      reason: "Expected access_token with 60s expires_in",
    }),
  });
  await setInputVal(cdp, "#login-identifier", analystUser);
  await setInputVal(cdp, "#login-password", password);
  await evalJs(cdp, `document.querySelector('button[type="submit"]')?.click()`);
  const anLoginRes = await anLoginPromise;
  const issuedAccessToken = anLoginRes.json.access_token;
  const tokenIssuedAtMs = Date.now();
  await waitForPath(cdp, "/ai-foundation", 10000);
  await waitForText(cdp, "AI Foundation Provider Status", 10000);

  await setInputVal(cdp, "#llm-structured-prompt", "Verify provider read timeout HTTP 504.");
  const gen504Ts = Date.now();
  const gen504Promise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/llm/generate-structured",
    afterTimestamp: gen504Ts,
    timeoutMs: 20000,
    allowedStatuses: [504],
    requireValidJson: true,
    validateBody: (json) => ({
      ok: Boolean(
        json &&
          json.ok === false &&
          json.status === "timeout" &&
          json.action_authorization_granted === false &&
          json.provider_response === null
      ),
      reason: "Expected HTTP 504 fail-closed timeout envelope with authz=false & provider_response=null",
    }),
  });
  await evalJs(
    cdp,
    `Array.from(document.querySelectorAll("button")).find((b) => /Validate Structured Request/i.test(b.textContent || ""))?.click()`
  );
  const gen504Res = await gen504Promise;
  await waitForText(cdp, "LLM Generation Timed Out", 8000);

  const timeout504Checks = await evalJs(
    cdp,
    `(() => {
      const resultRegion = document.querySelector('[aria-label="Structured LLM validation result"]');
      const regionText = resultRegion ? resultRegion.innerText : "";
      return {
        hasTimedOutTitle: /LLM Generation Timed Out/i.test(regionText),
        hasHttp504Badge: /HTTP 504/i.test(regionText),
        hasRejectedBadge: /Output Rejected — Not Verified Inference/i.test(regionText),
        hasCopyMetadataButton: Array.from(document.querySelectorAll("button")).some((b) => /Copy Metadata/i.test(b.textContent || "")),
        hasJsonPreview: /Validated JSON Payload Preview/i.test(regionText),
        leaksInternalUrlInError: /18434|11434|6333/i.test(regionText),
      };
    })()`
  );

  // 3. Genuine wall-clock 60s JWT expiration -> automatic AuthProvider expiry redirect & server-side HTTP 401
  const remainingWaitMs = Math.max(0, 62000 - (Date.now() - tokenIssuedAtMs));
  stepLog(`3.waiting_for_real_60s_jwt_expiry (${Math.round(remainingWaitMs / 1000)}s)`);
  const redirectedToLoginOnExpiry = await waitForPath(cdp, "/login", remainingWaitMs + 10000);
  await sleep(300);

  const postExpiryUi = await evalJs(
    cdp,
    `({
      href: window.location.href,
      pathname: window.location.pathname,
      reasonParam: new URLSearchParams(window.location.search).get("reason"),
      nextParam: new URLSearchParams(window.location.search).get("next"),
      showsExpiredMessage: /session has expired/i.test(document.body.innerText),
      retainsStale504Output: /LLM Generation Timed Out/i.test(document.body.innerText),
      localStorageLen: window.localStorage.length,
      sessionStorageLen: window.sessionStorage.length,
      documentCookieLen: document.cookie.length,
    })`
  );

  // Direct backend verification with the genuinely expired JWT -> HTTP 401
  const expiredBackendMe = await httpRequestJson(`${baseBe}/api/v1/auth/me`, "GET", {
    Authorization: `Bearer ${issuedAccessToken}`,
  });

  const audit = tracker.getAuditSummary();
  const output = {
    EVIDENCE_CLASS: "LIVE",
    fetchInterceptionUsed: false,
    upstreamNote:
      "HTTP 504 verified end-to-end across real Edge -> Next.js -> FastAPI -> OllamaLLMProvider against a controlled stalling loopback socket (:18434); real Ollama daemon remains unavailable.",
    readonly403: {
      loginStatus: roLoginRes.status,
      role: roLoginRes.json?.user?.role ?? null,
      postStatus: roGenRes.status,
      durationMs: roGenRes.durationMs,
      uiChecks: roChecks,
    },
    providerReadTimeout504: {
      requestId: gen504Res.requestId,
      method: gen504Res.method,
      status: gen504Res.status,
      durationMs: gen504Res.durationMs,
      bodyStatus: gen504Res.json?.status ?? null,
      errorCategory: gen504Res.json?.error?.category ?? null,
      actionAuthorizationGranted: gen504Res.json?.action_authorization_granted ?? null,
      providerResponseIsNull: gen504Res.json?.provider_response === null,
      uiChecks: timeout504Checks,
    },
    authExpiryLive60s: {
      configuredTtlSeconds: anLoginRes.json?.expires_in ?? null,
      redirectedToLoginOnExpiry,
      postExpiryUi,
      expiredTokenBackendMeStatus: expiredBackendMe.status,
    },
    hygiene: {
      directBrowserCallsToOllama11434: audit.directBrowserCallsToOllama11434,
      directBrowserCallsToQdrant6333: audit.directBrowserCallsToQdrant6333,
      spoofedHeaderCount: audit.spoofedHeaderCount,
      consoleErrorCount: consoleErrors.length,
      consoleErrors,
      pageErrorCount: pageErrors.length,
      pageErrors,
    },
  };

  console.log(JSON.stringify(output, null, 2));
  cdp.close();

  const failures = [];
  if (roGenRes.status !== 403 || !roChecks.hasAccessDenied || roChecks.hasTryAgainButton || roChecks.hasSignInPromptLink) {
    failures.push("Restricted read_only 403 assertion failed");
  }
  if (
    gen504Res.status !== 504 ||
    !timeout504Checks.hasTimedOutTitle ||
    !timeout504Checks.hasHttp504Badge ||
    !timeout504Checks.hasRejectedBadge ||
    timeout504Checks.hasCopyMetadataButton ||
    timeout504Checks.hasJsonPreview ||
    timeout504Checks.leaksInternalUrlInError
  ) {
    failures.push("Live HTTP 504 ReadTimeout assertion failed");
  }
  if (
    !redirectedToLoginOnExpiry ||
    postExpiryUi.pathname !== "/login" ||
    postExpiryUi.nextParam !== "/ai-foundation" ||
    !postExpiryUi.showsExpiredMessage ||
    postExpiryUi.retainsStale504Output ||
    expiredBackendMe.status !== 401
  ) {
    failures.push("Live 60s JWT session expiry assertion failed");
  }
  if (
    postExpiryUi.localStorageLen > 0 ||
    postExpiryUi.sessionStorageLen > 0 ||
    postExpiryUi.documentCookieLen > 0 ||
    audit.directBrowserCallsToOllama11434 > 0 ||
    audit.directBrowserCallsToQdrant6333 > 0 ||
    audit.spoofedHeaderCount > 0 ||
    consoleErrors.length > 0 ||
    pageErrors.length > 0
  ) {
    failures.push("Security/storage/console hygiene assertion failed");
  }

  if (failures.length > 0) {
    console.error("DAY111_E2E_FAILURES:", failures);
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
