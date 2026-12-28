/* eslint-disable @typescript-eslint/no-require-imports */
"use strict";

/**
 * Unintercepted Live Staging Browser E2E — Phase 5 `/agents` & `/investigations` (Days 113–116).
 * - ZERO Fetch interception and ZERO browser API mocking (`fetchInterceptionUsed: false`).
 * - Verifies against live local staging FastAPI (:18000) + Next.js (:13000):
 *   1. Authenticated `analyst_alpha` visiting `/agents` receives real backend `HTTP 404` on
 *      `GET /api/v1/agents` and renders honest Pending Endpoint notice with zero fabricated agents.
 *   2. Visiting `/investigations` receives real backend `HTTP 404` on `GET /api/v1/agents` and
 *      `GET /api/v1/investigations`, disables task submission honestly, and renders zero fabricated results.
 *   3. Explicit Sign Out from `/investigations?investigationId=inv-alpha-99&agent_id=agent.security.triage`
 *      revokes session (`POST /api/v1/auth/logout` 200), strips entity query params cleanly to
 *      `/login?next=%2Finvestigations`, and relogin as `analyst_beta` exhibits zero stale Alpha state.
 *   4. Restricted `viewer_alpha` (`read_only`) renders `/investigations` cleanly with submit disabled.
 *   5. Responsive + Accessibility audit across all 8 viewports (`360x800`, `768x1024`, `1024x768`,
 *      `1366x768` on both `/agents` and `/investigations`) + keyboard focus + storage/network hygiene.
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
const stepLog = (msg) => console.error("[STG-P5]", new Date().toISOString().slice(11, 23), msg);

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
    const pathname = await evalJs(cdp, "window.location.pathname");
    if (pathname === expectedPath) return true;
    await sleep(150);
  }
  return false;
}

async function waitForText(cdp, regexSrc, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const matched = await evalJs(
      cdp,
      `new RegExp(${JSON.stringify(regexSrc)}, "i").test(document.body ? document.body.innerText : "")`
    );
    if (matched) return true;
    await sleep(150);
  }
  return false;
}

async function submitLoginForm(cdp, username, password) {
  await evalJs(
    cdp,
    `(() => {
      const setNative = (el, val) => {
        const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value").set;
        setter.call(el, val);
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
      };
      const u = document.querySelector("#login-identifier");
      const p = document.querySelector("#login-password");
      if (!u || !p) throw new Error("Login inputs missing");
      setNative(u, ${JSON.stringify(username)});
      setNative(p, ${JSON.stringify(password)});
      const btn = document.querySelector('button[type="submit"]');
      if (!btn) throw new Error("Submit button missing");
      btn.click();
    })()`
  );
}

async function auditViewport(cdp, width, height) {
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width,
    height,
    deviceScaleFactor: 1,
    mobile: width < 640,
  });
  await sleep(220);
  return evalJs(
    cdp,
    `(() => {
      const docEl = document.documentElement;
      const main = document.querySelector("main#main-content") || document.querySelector("main");
      const docOverflowX = docEl.scrollWidth > docEl.clientWidth + 1;
      const mainOverflowX = main ? main.scrollWidth > main.clientWidth + 1 : false;
      let textContainerOverflowCount = 0;
      for (const el of document.querySelectorAll("p, h1, h2, h3, h4, span, code, li")) {
        const style = window.getComputedStyle(el);
        if (style.display === "none" || style.visibility === "hidden") continue;
        if (style.overflowX === "auto" || style.overflowX === "scroll" || style.overflowX === "hidden") continue;
        const rect = el.getBoundingClientRect();
        if (rect.width > 0 && rect.right > window.innerWidth + 2) {
          textContainerOverflowCount += 1;
        }
      }
      const buttons = Array.from(document.querySelectorAll("button"));
      let unlabeledButtonCount = 0;
      for (const b of buttons) {
        const rect = b.getBoundingClientRect();
        if (rect.width === 0 && rect.height === 0) continue;
        const name = (b.getAttribute("aria-label") || b.textContent || "").trim();
        if (!name) unlabeledButtonCount += 1;
      }
      const inputs = Array.from(document.querySelectorAll("input, textarea, select"));
      let unlabeledInputCount = 0;
      for (const inp of inputs) {
        const id = inp.getAttribute("id");
        const hasLabel = Boolean(
          inp.getAttribute("aria-label") ||
            inp.getAttribute("aria-labelledby") ||
            (id && document.querySelector('label[for="' + id + '"]')) ||
            inp.closest("label")
        );
        if (!hasLabel) unlabeledInputCount += 1;
      }
      const skipLink = document.querySelector('a[href="#main-content"]');
      return {
        width: ${width},
        height: ${height},
        docOverflowX,
        mainOverflowX,
        textContainerOverflowCount,
        hasMainLandmark: Boolean(main),
        h1Count: document.querySelectorAll("h1").length,
        hasSkipLink: Boolean(skipLink),
        unlabeledButtonCount,
        unlabeledInputCount,
      };
    })()`
  );
}

async function main() {
  const cdpPort = Number(process.env.STAGING_CDP_PORT || "9222");
  const baseFe = process.env.STAGING_FRONTEND_URL || "http://127.0.0.1:13000";
  const alphaUser = process.env.STAGING_ALPHA_USER || "analyst_alpha";
  const betaUser = process.env.STAGING_BETA_USER || "analyst_beta";
  const viewerUser = process.env.STAGING_VIEWER_USER || "viewer_alpha";
  const password = process.env.STAGING_DEMO_PASSWORD;
  if (!password) {
    throw new Error("STAGING_DEMO_PASSWORD env var required");
  }

  const target = await waitForTarget(cdpPort);
  const cdp = await createCdpClient(target.webSocketDebuggerUrl);
  const tracker = createCdpNetworkTracker(cdp);

  const consoleErrors = [];
  const pageErrors = [];
  cdp.on("Runtime.consoleAPICalled", (p) => {
    if (p.type === "error") {
      const txt = (p.args || []).map((a) => a.value || a.description || "").join(" ");
      // Filter expected browser 404/401 resource logs caused by intentionally testing unmounted endpoints
      if (!/status of 404|status of 401/i.test(txt)) {
        consoleErrors.push(txt);
      }
    }
  });
  cdp.on("Runtime.exceptionThrown", (p) => {
    pageErrors.push(p.exceptionDetails?.text || JSON.stringify(p.exceptionDetails));
  });

  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("Network.enable");
  await cdp.send("DOM.enable");

  const viewports = [
    [360, 800],
    [768, 1024],
    [1024, 768],
    [1366, 768],
  ];

  // 1. Login as analyst_alpha -> /agents
  stepLog("1.login_alpha_and_verify_agents_route");
  await cdp.send("Page.navigate", { url: `${baseFe}/agents` });
  const redirectedToLogin = await waitForPath(cdp, "/login", 12000);
  await waitForText(cdp, "SOC Operator Login", 10000);

  const login1Start = Date.now();
  const login1Promise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/auth/login",
    afterTimestamp: login1Start,
    timeoutMs: 12000,
    allowedStatuses: [200],
    requireValidJson: true,
  });
  const agentsGetStart = Date.now();
  const agentsGetPromise = tracker.waitForApiRequest({
    method: "GET",
    urlPath: "/api/v1/agents",
    afterTimestamp: agentsGetStart,
    timeoutMs: 12000,
    allowedStatuses: [404],
    requireValidJson: false,
  });

  await submitLoginForm(cdp, alphaUser, password);
  const login1Res = await login1Promise;
  const landedAgents = await waitForPath(cdp, "/agents", 12000);
  const agentsGetRes = await agentsGetPromise;
  await waitForText(cdp, "Multi-Agent Registry Endpoint Pending \\(HTTP 404\\)", 10000);

  const agentsChecks = await evalJs(
    cdp,
    `({
      hasPendingNotice: /Multi-Agent Registry Endpoint Pending \\(HTTP 404\\)/i.test(document.body.innerText),
      hasNoFabricatedAgents: !/agent\\.security\\.triage/i.test(document.body.innerText),
      hasInvestigationsLink: Boolean(document.querySelector('a[href="/investigations"]')),
      hasAdvisoryLockCopy: /Advisory Only/i.test(document.body.innerText),
    })`
  );

  // Responsive + a11y audit on /agents (4 viewports)
  stepLog("2.viewport_audit_agents");
  const agentsViewports = [];
  for (const [w, h] of viewports) {
    agentsViewports.push(await auditViewport(cdp, w, h));
  }
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width: 1366,
    height: 768,
    deviceScaleFactor: 1,
    mobile: false,
  });

  // 3. Navigate client-side to /investigations (keeps in-memory auth session intact!)
  stepLog("3.navigate_investigations_and_verify_honest_404");
  const invGetStart = Date.now();
  const invGetPromise = tracker.waitForApiRequest({
    method: "GET",
    urlPath: "/api/v1/investigations",
    afterTimestamp: invGetStart,
    timeoutMs: 12000,
    allowedStatuses: [404],
    requireValidJson: false,
  });
  await evalJs(
    cdp,
    `document.querySelector('a[href="/investigations"]')?.click()`
  );
  const landedInvestigations = await waitForPath(cdp, "/investigations", 12000);
  const invGetRes = await invGetPromise;
  await waitForText(cdp, "Task Submission Unavailable", 10000);

  const investigationsChecks = await evalJs(
    cdp,
    `(() => {
      const submitBtn = Array.from(document.querySelectorAll("button")).find((b) =>
        /Run Advisory Investigation/i.test(b.textContent || "")
      );
      return {
        hasTaskSubmissionUnavailable: /Task Submission Unavailable/i.test(document.body.innerText),
        hasInvestigationsApiPending: /Investigations API Pending Backend Integration \\(HTTP 404\\)/i.test(document.body.innerText),
        submitButtonDisabled: Boolean(submitBtn && submitBtn.disabled),
        hasAdvisorySafetyNotice: /cannot authorize host isolation/i.test(document.body.innerText),
        hasNoPhase6Explainability: !/SHAP|Reasoning Trace|Evidence Provenance Timeline/i.test(document.body.innerText),
      };
    })()`
  );

  // Keyboard focus check on /investigations
  await cdp.send("Input.dispatchKeyEvent", {
    type: "keyDown",
    key: "Tab",
    code: "Tab",
    windowsVirtualKeyCode: 9,
  });
  await cdp.send("Input.dispatchKeyEvent", {
    type: "keyUp",
    key: "Tab",
    code: "Tab",
    windowsVirtualKeyCode: 9,
  });
  const keyboardFocusedTag = await evalJs(
    cdp,
    "document.activeElement ? document.activeElement.tagName : null"
  );

  // Responsive + a11y audit on /investigations (4 viewports)
  stepLog("4.viewport_audit_investigations");
  const investigationsViewports = [];
  for (const [w, h] of viewports) {
    investigationsViewports.push(await auditViewport(cdp, w, h));
  }
  await cdp.send("Emulation.setDeviceMetricsOverride", {
    width: 1366,
    height: 768,
    deviceScaleFactor: 1,
    mobile: false,
  });

  // 5. Explicit Sign Out from /investigations?investigationId=inv-alpha-99&agent_id=agent.security.triage -> Tenant Beta relogin
  stepLog("5.explicit_logout_strips_investigation_params_and_beta_switch");
  await evalJs(
    cdp,
    `window.history.replaceState(null, "", "/investigations?investigationId=inv-alpha-99&agent_id=agent.security.triage")`
  );
  await sleep(150);
  const logoutStart = Date.now();
  const logoutPromise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/auth/logout",
    afterTimestamp: logoutStart,
    timeoutMs: 10000,
    allowedStatuses: [200],
    requireValidJson: true,
  });
  await evalJs(
    cdp,
    `Array.from(document.querySelectorAll("button")).find((b) => /Sign Out/i.test(b.textContent || ""))?.click()`
  );
  const logoutRes = await logoutPromise;
  const logoutRedirected = await waitForPath(cdp, "/login", 10000);
  await sleep(200);
  const postLogoutNext = await evalJs(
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
  });
  await submitLoginForm(cdp, betaUser, password);
  await betaLoginPromise;
  await waitForPath(cdp, "/investigations", 12000);
  await waitForText(cdp, "tenant:\\s*tenant-beta", 10000);

  const betaSwitchChecks = await evalJs(
    cdp,
    `({
      href: window.location.href,
      hasBetaTenant: /tenant:\\s*tenant-beta/i.test(document.body.innerText),
      hasStaleAlphaTenant: /tenant-alpha/i.test(document.body.innerText),
      hasStaleInvestigationParam: /inv-alpha-99/i.test(window.location.href) || /inv-alpha-99/i.test(document.body.innerText),
      localStorageLen: window.localStorage.length,
      sessionStorageLen: window.sessionStorage.length,
      documentCookieLen: document.cookie.length,
    })`
  );

  // 6. Read-only viewer check
  stepLog("6.viewer_readonly_check");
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

  const viewerLoginStart = Date.now();
  const viewerLoginPromise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/auth/login",
    afterTimestamp: viewerLoginStart,
    timeoutMs: 12000,
    allowedStatuses: [200],
    requireValidJson: true,
  });
  await submitLoginForm(cdp, viewerUser, password);
  await viewerLoginPromise;
  await waitForPath(cdp, "/investigations", 12000);
  await waitForText(cdp, "Read-Only", 10000);
  const viewerChecks = await evalJs(
    cdp,
    `(() => {
      const submitBtn = Array.from(document.querySelectorAll("button")).find((b) =>
        /Run Advisory Investigation/i.test(b.textContent || "")
      );
      return {
        hasReadOnlyBadge: /Read-Only/i.test(document.body.innerText),
        submitButtonDisabled: Boolean(submitBtn && submitBtn.disabled),
        localStorageLen: window.localStorage.length,
        sessionStorageLen: window.sessionStorage.length,
        documentCookieLen: document.cookie.length,
      };
    })()`
  );

  const networkAudit = tracker.getAuditSummary();

  const routesMountedLive = agentsGetRes.status === 200 && invGetRes.status === 200;

  const output = {
    EVIDENCE_CLASS: "LIVE",
    fetchInterceptionUsed: false,
    liveBackendInvestigationExecution: routesMountedLive ? "VERIFIED_LIVE" : "BLOCKED",
    liveExecutionBlocker: routesMountedLive
      ? null
      : "Phase 5 HTTP routes (/api/v1/agents, /api/v1/investigations) remain unmounted (HTTP 404). Honest 404 UI verification proves frontend resilience only, NOT live backend investigation execution.",
    agentsRoute: {
      redirectedToLogin,
      loginStatus: login1Res.status,
      landedAgents,
      backendAgentsGetStatus: agentsGetRes.status,
      agentsChecks,
    },
    investigationsRoute: {
      landedInvestigations,
      backendInvestigationsGetStatus: invGetRes.status,
      investigationsChecks,
      keyboardFocusedTag,
    },
    logoutAndTenantSwitch: {
      logoutStatus: logoutRes.status,
      logoutRedirected,
      postLogoutNext,
      strippedEntityParams:
        postLogoutNext === "/investigations" &&
        !String(postLogoutNext).includes("inv-alpha-99") &&
        !String(postLogoutNext).includes("agent_id"),
      betaSwitchChecks,
    },
    viewerReadOnly: viewerChecks,
    viewports: {
      agents: agentsViewports,
      investigations: investigationsViewports,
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

  const allViewports = [...agentsViewports, ...investigationsViewports];
  const anyViewportIssue = allViewports.some(
    (v) =>
      v.docOverflowX ||
      v.mainOverflowX ||
      v.textContainerOverflowCount > 0 ||
      !v.hasMainLandmark ||
      v.h1Count !== 1 ||
      !v.hasSkipLink ||
      v.unlabeledButtonCount > 0 ||
      v.unlabeledInputCount > 0
  );

  const ok =
    redirectedToLogin &&
    landedAgents &&
    agentsGetRes.status === 404 &&
    agentsChecks.hasPendingNotice &&
    agentsChecks.hasNoFabricatedAgents &&
    landedInvestigations &&
    invGetRes.status === 404 &&
    investigationsChecks.hasTaskSubmissionUnavailable &&
    investigationsChecks.hasInvestigationsApiPending &&
    investigationsChecks.submitButtonDisabled &&
    investigationsChecks.hasAdvisorySafetyNotice &&
    investigationsChecks.hasNoPhase6Explainability &&
    Boolean(keyboardFocusedTag) &&
    logoutRedirected &&
    output.logoutAndTenantSwitch.strippedEntityParams &&
    betaSwitchChecks.hasBetaTenant &&
    !betaSwitchChecks.hasStaleAlphaTenant &&
    !betaSwitchChecks.hasStaleInvestigationParam &&
    betaSwitchChecks.localStorageLen === 0 &&
    betaSwitchChecks.sessionStorageLen === 0 &&
    betaSwitchChecks.documentCookieLen === 0 &&
    viewerChecks.hasReadOnlyBadge &&
    viewerChecks.submitButtonDisabled &&
    viewerChecks.localStorageLen === 0 &&
    viewerChecks.sessionStorageLen === 0 &&
    viewerChecks.documentCookieLen === 0 &&
    !anyViewportIssue &&
    networkAudit.directBrowserCallsToOllama11434 === 0 &&
    networkAudit.directBrowserCallsToQdrant6333 === 0 &&
    networkAudit.spoofedHeaderCount === 0 &&
    consoleErrors.length === 0 &&
    pageErrors.length === 0;

  if (!ok) {
    console.error("PHASE5_LIVE_E2E_ASSERTION_FAILED");
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("PHASE5_LIVE_E2E_FATAL:", err);
  process.exit(1);
});
