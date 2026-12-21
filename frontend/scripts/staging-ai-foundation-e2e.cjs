/* eslint-disable @typescript-eslint/no-require-imports */
"use strict";

/**
 * Unintercepted Live Staging Browser E2E Verification for AutoSOC Phase 4 (Days 96-98).
 * - ZERO Fetch interception and ZERO API mocking (`fetchInterceptionUsed: false`).
 * - Uses `createCdpNetworkTracker` (E2E-SCRIPT-01 fix) to separate CORS `OPTIONS` preflights
 *   from real `POST` / `GET` responses and validate response status + parsed JSON bodies.
 * - Verifies `UX-TENANT-HANDOFF-01` (explicit Sign Out strips alert/incident handoff params),
 *   `RESP-STG-768` (360px, 768px, 1024px, 1366px zero horizontal overflow), accessibility,
 *   storage hygiene, and zero direct browser calls to Ollama (:11434) or Qdrant (:6333).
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
const stepLog = (msg) => console.error("[STG-E2E]", new Date().toISOString().slice(11, 23), msg);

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

async function waitForPath(cdp, expectedPath, timeoutMs = 10000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const p = await evalJs(cdp, "window.location.pathname");
    if (p === expectedPath) return true;
    await sleep(150);
  }
  return false;
}

async function waitForText(cdp, regexStr, timeoutMs = 10000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const matched = await evalJs(
      cdp,
      `new RegExp(${JSON.stringify(regexStr)}, "i").test(document.body.innerText)`
    );
    if (matched) return true;
    await sleep(150);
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

async function submitLoginForm(cdp, username, password) {
  await setInputVal(cdp, "#login-identifier", username);
  await setInputVal(cdp, "#login-password", password);
  await evalJs(cdp, `document.querySelector('button[type="submit"]')?.click()`);
}

async function dispatchKey(cdp, key, code, windowsVirtualKeyCode) {
  await cdp.send("Input.dispatchKeyEvent", {
    type: "keyDown",
    key,
    code,
    windowsVirtualKeyCode,
    nativeVirtualKeyCode: windowsVirtualKeyCode,
  });
  await cdp.send("Input.dispatchKeyEvent", {
    type: "keyUp",
    key,
    code,
    windowsVirtualKeyCode,
    nativeVirtualKeyCode: windowsVirtualKeyCode,
  });
  await sleep(100);
}

async function auditViewportLayoutAndA11y(cdp, label, width, height) {
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width,
    height,
    deviceScaleFactor: 1,
    mobile: width < 768,
  });
  await sleep(180);
  return evalJs(
    cdp,
    `(() => {
      const vw = window.innerWidth;
      const docScroll = document.documentElement.scrollWidth;
      const main = document.querySelector("main#main-content");
      const mainRect = main ? main.getBoundingClientRect() : null;
      const h1s = Array.from(document.querySelectorAll("h1"));
      const skipLink = document.querySelector('a[href="#main-content"]');
      const unlabeledButtons = Array.from(document.querySelectorAll("button")).filter((b) => {
        const text = (b.innerText || b.textContent || "").trim();
        const aria = (b.getAttribute("aria-label") || b.getAttribute("title") || "").trim();
        return !text && !aria;
      });
      const unlabeledInputs = Array.from(document.querySelectorAll("input, select, textarea")).filter((el) => {
        if (el.type === "hidden") return false;
        const id = el.getAttribute("id");
        const hasForLabel = id ? Boolean(document.querySelector('label[for="' + id + '"]')) : false;
        const aria = (el.getAttribute("aria-label") || el.getAttribute("aria-labelledby") || "").trim();
        const wrappedLabel = Boolean(el.closest("label"));
        return !hasForLabel && !aria && !wrappedLabel;
      });
      const textContainerOverflows = [];
      for (const el of Array.from(document.querySelectorAll("p, dd, dt, h1, h2, h3, code, pre, div.rounded-full, header"))) {
        const rect = el.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) continue;
        const st = window.getComputedStyle(el);
        if (st.position === "fixed") continue;
        const edge = main && main.contains(el) ? mainRect.right : vw;
        const exceedsEdge = rect.right > edge + 1.5;
        const selfOverflow =
          st.overflowX !== "auto" &&
          st.overflowX !== "scroll" &&
          st.overflowX !== "hidden" &&
          el.scrollWidth > el.clientWidth + 2;
        if (exceedsEdge || selfOverflow) {
          textContainerOverflows.push({
            tag: el.tagName,
            cls: String(el.className || "").slice(0, 100),
            scrollW: el.scrollWidth,
            clientW: el.clientWidth,
            rectRight: Math.round(rect.right),
            edge: Math.round(edge),
            text: (el.innerText || "").trim().slice(0, 60),
          });
        }
      }
      return {
        label: ${JSON.stringify(label)},
        width: ${width},
        height: ${height},
        docScrollWidth: docScroll,
        docOverflowX: docScroll > vw,
        mainScrollWidth: main ? main.scrollWidth : null,
        mainClientWidth: main ? main.clientWidth : null,
        mainOverflowX: main ? main.scrollWidth > main.clientWidth : false,
        textContainerOverflowCount: textContainerOverflows.length,
        textContainerOverflows: textContainerOverflows.slice(0, 10),
        hasMainLandmark: Boolean(main),
        h1Count: h1s.length,
        hasSkipLink: Boolean(skipLink),
        unlabeledButtonCount: unlabeledButtons.length,
        unlabeledInputCount: unlabeledInputs.length,
      };
    })()`
  );
}

async function main() {
  const cdpPort = Number(process.env.CDP_PORT || "9222");
  const baseFe = process.env.STAGING_FRONTEND_URL || "http://localhost:13000";
  const alphaUser = process.env.E2E_USERNAME || "analyst_alpha";
  const betaUser = process.env.E2E_BETA_USERNAME || "analyst_beta";
  const password = process.env.E2E_PASSWORD;
  if (!password) {
    throw new Error("E2E_PASSWORD env var is required");
  }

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

  const viewports = [
    ["mobile-360", 360, 800],
    ["tablet-768", 768, 1024],
    ["intermediate-1024", 1024, 768],
    ["desktop-1366", 1366, 768],
  ];

  // 1. Unauthenticated Alert Handoff -> /login (scrubs forbidden params immediately)
  stepLog("1.unauthenticated_alert_handoff_and_login_a11y");
  const alertHandoffUrl =
    `${baseFe}/ai-foundation?alertId=alrt-stg-01&mitre_technique=T1110.001` +
    `&ioc_ref=198.51.100.77&raw_log=MUST_BE_DROPPED&tenant_id=tenant-beta` +
    `&returnTo=${encodeURIComponent("/alerts?alertId=alrt-stg-01")}`;

  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width: 1366,
    height: 768,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await cdp.send("Page.navigate", { url: alertHandoffUrl });
  const unauthRedirected = await waitForPath(cdp, "/login", 10000);
  await waitForText(cdp, "SOC Operator Login", 8000);
  const unauthNextParam = await evalJs(cdp, "new URLSearchParams(window.location.search).get('next')");

  await dispatchKey(cdp, "Tab", "Tab", 9);
  const skipLinkFocused = await evalJs(
    cdp,
    `({
      tagName: document.activeElement?.tagName || null,
      href: document.activeElement?.getAttribute?.("href") || null,
      text: (document.activeElement?.textContent || "").trim(),
    })`
  );
  await dispatchKey(cdp, "Enter", "Enter", 13);
  const skipLinkTargetId = await evalJs(cdp, "document.activeElement?.id || null");

  const loginViewports = [];
  for (const [name, w, h] of viewports) {
    loginViewports.push(await auditViewportLayoutAndA11y(cdp, `live-login-${name}`, w, h));
  }

  // 2. Live Alpha Login + Provider Status + Real Unintercepted POSTs (E2E-SCRIPT-01 fix)
  stepLog("2.alpha_login_and_live_staging_api_calls");
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width: 1366,
    height: 768,
    deviceScaleFactor: 1,
    mobile: false,
  });
  const loginStartTs = Date.now();
  const loginPostPromise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/auth/login",
    afterTimestamp: loginStartTs,
    timeoutMs: 12000,
    allowedStatuses: [200],
    requireValidJson: true,
    validateBody: (json) => ({
      ok: Boolean(json && typeof json.access_token === "string" && json.user?.tenant_id === "tenant-alpha"),
      reason: "Expected access_token and tenant-alpha user profile",
    }),
  });
  const statusGetPromise = tracker.waitForApiRequest({
    method: "GET",
    urlPath: "/api/v1/llm/status",
    afterTimestamp: loginStartTs,
    timeoutMs: 15000,
    allowedStatuses: [200],
    requireValidJson: true,
    validateBody: (json) => ({
      ok: Boolean(json && typeof json.status === "string" && json.context_telemetry?.context_consumption_verified === false),
      reason: "Expected live status string and context_consumption_verified=false",
    }),
  });

  await submitLoginForm(cdp, alphaUser, password);
  const loginPostResult = await loginPostPromise;
  const landedAi = await waitForPath(cdp, "/ai-foundation", 10000);
  const statusGetResult = await statusGetPromise;
  await waitForText(cdp, "alrt-stg-01", 8000);
  await waitForText(cdp, "Consumption: Not Verified", 8000);

  const handoffChecks = await evalJs(
    cdp,
    `({
      href: window.location.href,
      hasAlertId: /alert:\\s*alrt-stg-01/i.test(document.body.innerText),
      hasTechnique: /technique:\\s*T1110\\.001/i.test(document.body.innerText),
      hasIocRef: /ioc:\\s*198\\.51\\.100\\.77/i.test(document.body.innerText),
      leaksDroppedParam: /MUST_BE_DROPPED/i.test(document.body.innerText),
      neverShowsSemanticallyVerified: !/Semantically Verified/i.test(document.body.innerText),
      hasNoPhase5AgentsUi: !/agent trace|autonomous execution log|execute playbook/i.test(document.body.innerText),
      localStorageLen: window.localStorage.length,
      sessionStorageLen: window.sessionStorage.length,
      documentCookieLen: document.cookie.length,
    })`
  );

  // Trigger real POST /api/v1/knowledge/retrieve (unintercepted!)
  stepLog("2b.live_post_knowledge_retrieve");
  const ragStartTs = Date.now();
  const ragPostPromise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/knowledge/retrieve",
    afterTimestamp: ragStartTs,
    timeoutMs: 20000,
    allowedStatuses: [200, 503],
    requireValidJson: true,
  });
  await evalJs(
    cdp,
    `Array.from(document.querySelectorAll("button")).find((b) => /Retrieve Grounded Context/i.test(b.textContent || ""))?.click()`
  );
  const ragPostResult = await ragPostPromise;

  // Trigger real POST /api/v1/llm/generate-structured (unintercepted!)
  stepLog("2c.live_post_llm_generate_structured");
  await setInputVal(cdp, "#llm-structured-prompt", "Summarize live staging status for T1110.001.");
  const genStartTs = Date.now();
  const genPostPromise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/llm/generate-structured",
    afterTimestamp: genStartTs,
    timeoutMs: 65000,
    allowedStatuses: [200, 422, 503, 504],
    requireValidJson: true,
    validateBody: (json, summary) => {
      if (summary.status === 200) {
        return {
          ok: Boolean(json && json.action_authorization_granted === false),
          reason: "HTTP 200 structured output must assert action_authorization_granted=false",
        };
      }
      return {
        ok: Boolean(json && (json.detail || json.error || json.status)),
        reason: "Non-200 staging response must return structured JSON diagnostic",
      };
    },
  });
  await evalJs(
    cdp,
    `Array.from(document.querySelectorAll("button")).find((b) => /Validate Structured Request/i.test(b.textContent || ""))?.click()`
  );
  const genPostResult = await genPostPromise;
  await sleep(300);

  // 3. Audit all 4 viewports on live staging /ai-foundation (RESP-STG-768 fix)
  stepLog("3.responsive_audit_360_768_1024_1366");
  const aiViewports = [];
  for (const [name, w, h] of viewports) {
    aiViewports.push(await auditViewportLayoutAndA11y(cdp, `live-ai-${name}`, w, h));
  }
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width: 1366,
    height: 768,
    deviceScaleFactor: 1,
    mobile: false,
  });
  await sleep(150);

  // 4. Explicit Sign Out from Alert Handoff -> Relogin as tenant-beta (UX-TENANT-HANDOFF-01 fix)
  stepLog("4.explicit_signout_from_alert_handoff_and_beta_relogin");
  const logout1Start = Date.now();
  const logout1Promise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/auth/logout",
    afterTimestamp: logout1Start,
    timeoutMs: 10000,
    allowedStatuses: [200],
    requireValidJson: true,
  });
  await evalJs(
    cdp,
    `Array.from(document.querySelectorAll("button")).find((b) => /Sign Out/i.test(b.textContent || ""))?.click()`
  );
  await logout1Promise;
  const logout1Redirected = await waitForPath(cdp, "/login", 10000);
  await sleep(200);
  const postAlertLogoutHref = await evalJs(cdp, "window.location.href");
  const postAlertLogoutNext = await evalJs(
    cdp,
    "new URLSearchParams(window.location.search).get('next')"
  );

  const betaLoginStart = Date.now();
  const betaLoginPromise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/auth/login",
    afterTimestamp: betaLoginStart,
    timeoutMs: 12000,
    allowedStatuses: [200],
    requireValidJson: true,
    validateBody: (json) => ({
      ok: Boolean(json && json.user?.tenant_id === "tenant-beta"),
      reason: "Expected tenant-beta login profile",
    }),
  });
  await submitLoginForm(cdp, betaUser, password);
  await betaLoginPromise;
  await waitForPath(cdp, "/ai-foundation", 10000);
  await waitForText(cdp, "tenant:\\s*tenant-beta", 10000);
  await sleep(300);

  const betaReloginChecks = await evalJs(
    cdp,
    `({
      href: window.location.href,
      search: window.location.search,
      hasBetaTenant: /tenant:\\s*tenant-beta/i.test(document.body.innerText),
      hasStaleAlphaAlertId: /alrt-stg-01/i.test(document.body.innerText),
      hasStaleAlphaTenant: /tenant-alpha/i.test(document.body.innerText),
      hasHandoffBanner: Boolean(document.querySelector('[aria-label="Read-only alert or incident context handoff"]')),
      ragQueryValue: document.querySelector("#rag-ctx-query")?.value || "",
      localStorageLen: window.localStorage.length,
      sessionStorageLen: window.sessionStorage.length,
      documentCookieLen: document.cookie.length,
    })`
  );

  // 5. Explicit Sign Out from Incident Handoff (UX-TENANT-HANDOFF-01 incident path)
  stepLog("5.explicit_signout_from_incident_handoff");
  const incidentHandoffUrl =
    `${baseFe}/ai-foundation?incidentId=inc-stg-02&mitre_tactic=TA0006` +
    `&returnTo=${encodeURIComponent("/incidents?incidentId=inc-stg-02")}`;
  await cdp.send("Page.navigate", { url: incidentHandoffUrl });
  // Note: full page navigation resets in-memory Option A session; log in as beta to verify incident handoff -> Sign Out!
  await waitForPath(cdp, "/login", 10000);
  await waitForText(cdp, "SOC Operator Login", 8000);
  const incLoginStart = Date.now();
  const incLoginPromise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/auth/login",
    afterTimestamp: incLoginStart,
    timeoutMs: 12000,
    allowedStatuses: [200],
    requireValidJson: true,
  });
  await submitLoginForm(cdp, betaUser, password);
  await incLoginPromise;
  await waitForPath(cdp, "/ai-foundation", 10000);
  await waitForText(cdp, "inc-stg-02", 8000);

  const logout2Start = Date.now();
  const logout2Promise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/auth/logout",
    afterTimestamp: logout2Start,
    timeoutMs: 10000,
    allowedStatuses: [200],
    requireValidJson: true,
  });
  await evalJs(
    cdp,
    `Array.from(document.querySelectorAll("button")).find((b) => /Sign Out/i.test(b.textContent || ""))?.click()`
  );
  await logout2Promise;
  await waitForPath(cdp, "/login", 10000);
  await sleep(200);
  const postIncidentLogoutHref = await evalJs(cdp, "window.location.href");
  const postIncidentLogoutNext = await evalJs(
    cdp,
    "new URLSearchParams(window.location.search).get('next')"
  );

  const networkAudit = tracker.getAuditSummary();

  const output = {
    EVIDENCE_CLASS: "LIVE",
    fetchInterceptionUsed: false,
    authAndHandoff: {
      unauthRedirected,
      unauthNextParam,
      unauthScrubbedForbiddenParams:
        Boolean(unauthNextParam) &&
        !unauthNextParam.includes("raw_log") &&
        !unauthNextParam.includes("MUST_BE_DROPPED") &&
        !unauthNextParam.includes("tenant_id"),
      skipLinkFocused,
      skipLinkTargetId,
      landedAi,
      handoffChecks,
      logout1Redirected,
      postAlertLogoutHref,
      postAlertLogoutNext,
      betaReloginChecks,
      postIncidentLogoutHref,
      postIncidentLogoutNext,
    },
    liveNetworkVerification: {
      loginPost: {
        requestId: loginPostResult.requestId,
        method: loginPostResult.method,
        status: loginPostResult.status,
        optionsPreflightsSeen: loginPostResult.optionsPreflightsSeen.length,
        durationMs: loginPostResult.durationMs,
      },
      llmStatusGet: {
        requestId: statusGetResult.requestId,
        method: statusGetResult.method,
        status: statusGetResult.status,
        backendStatus: statusGetResult.json?.status ?? null,
        enabled: statusGetResult.json?.enabled ?? null,
        providerAvailable: statusGetResult.json?.provider_available ?? null,
        inferenceVerified: statusGetResult.json?.inference_verified ?? null,
        contextConsumptionVerified:
          statusGetResult.json?.context_telemetry?.context_consumption_verified ?? null,
      },
      knowledgeRetrievePost: {
        requestId: ragPostResult.requestId,
        method: ragPostResult.method,
        status: ragPostResult.status,
        optionsPreflightsSeen: ragPostResult.optionsPreflightsSeen.length,
        durationMs: ragPostResult.durationMs,
      },
      llmGenerateStructuredPost: {
        requestId: genPostResult.requestId,
        method: genPostResult.method,
        status: genPostResult.status,
        optionsPreflightsSeen: genPostResult.optionsPreflightsSeen.length,
        optionsStatuses: genPostResult.optionsPreflightsSeen.map((o) => o.status),
        durationMs: genPostResult.durationMs,
        bodyStatus: genPostResult.json?.status ?? null,
        actionAuthorizationGranted:
          genPostResult.json?.action_authorization_granted ?? null,
      },
    },
    viewports: {
      login: loginViewports,
      aiFoundation: aiViewports,
    },
    hygiene: {
      directBrowserCallsToOllama11434: networkAudit.directBrowserCallsToOllama11434,
      directBrowserCallsToQdrant6333: networkAudit.directBrowserCallsToQdrant6333,
      spoofedHeaderCount: networkAudit.spoofedHeaderCount,
      consoleErrorCount: consoleErrors.length,
      consoleErrors,
      pageErrorCount: pageErrors.length,
      pageErrors,
    },
  };

  console.log(JSON.stringify(output, null, 2));
  cdp.close();

  const failures = [];
  if (!output.authAndHandoff.unauthScrubbedForbiddenParams) {
    failures.push("Unauthenticated redirect did not scrub raw_log/tenant_id from ?next=");
  }
  if (postAlertLogoutNext !== "/ai-foundation") {
    failures.push(`Alert explicit Sign Out retained params in ?next=: ${postAlertLogoutNext}`);
  }
  if (postIncidentLogoutNext !== "/ai-foundation") {
    failures.push(`Incident explicit Sign Out retained params in ?next=: ${postIncidentLogoutNext}`);
  }
  if (
    !betaReloginChecks.hasBetaTenant ||
    betaReloginChecks.hasStaleAlphaAlertId ||
    betaReloginChecks.hasStaleAlphaTenant ||
    betaReloginChecks.hasHandoffBanner ||
    betaReloginChecks.search !== ""
  ) {
    failures.push(`Beta relogin retained stale Alpha handoff state: ${JSON.stringify(betaReloginChecks)}`);
  }
  if (genPostResult.method !== "POST") {
    failures.push(`Expected POST for /api/v1/llm/generate-structured, got ${genPostResult.method}`);
  }
  for (const vp of [...loginViewports, ...aiViewports]) {
    if (vp.docOverflowX || vp.mainOverflowX || vp.textContainerOverflowCount > 0) {
      failures.push(`Viewport overflow detected on ${vp.label}: ${JSON.stringify(vp)}`);
    }
    if (!vp.hasMainLandmark || vp.h1Count !== 1 || !vp.hasSkipLink || vp.unlabeledButtonCount > 0 || vp.unlabeledInputCount > 0) {
      failures.push(`Accessibility check failed on ${vp.label}: ${JSON.stringify(vp)}`);
    }
  }
  if (
    networkAudit.directBrowserCallsToOllama11434 > 0 ||
    networkAudit.directBrowserCallsToQdrant6333 > 0 ||
    networkAudit.spoofedHeaderCount > 0 ||
    consoleErrors.length > 0 ||
    pageErrors.length > 0 ||
    betaReloginChecks.localStorageLen > 0 ||
    betaReloginChecks.sessionStorageLen > 0 ||
    betaReloginChecks.documentCookieLen > 0
  ) {
    failures.push("Security/hygiene/console error assertion failed");
  }

  if (failures.length > 0) {
    console.error("STAGING_E2E_ASSERTION_FAILURES:", failures);
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
