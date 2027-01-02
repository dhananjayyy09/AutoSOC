/* eslint-disable @typescript-eslint/no-require-imports */
"use strict";

/**
 * Unintercepted CONTROLLED_LOCAL_SERVER Browser E2E — Phase 5 Week 20 Days 131–133.
 * - ZERO Fetch interception and ZERO browser API mocking (`fetchInterceptionUsed: false`).
 * - Evidence classification: `CONTROLLED_LOCAL_SERVER` (NOT live Redis-backed HTTP 429,
 *   which is honestly `BLOCKED` on Shreyash's host because Redis :6379 & Docker are offline).
 * - Verifies over real loopback TCP + real headless Microsoft Edge CDP:
 *   1. Real HTTP 429 with CORS-exposed `Retry-After: 37` and `X-Correlation-ID: trace:d133-429-ok`
 *      renders `Rate Limit Exceeded (HTTP 429)`, `retry-after: 37s`, wait hint, and correlation ID.
 *   2. Real HTTP 504 Gateway Timeout (real `build_unmounted_phase5_agents_router()` + slow stub
 *      exceeding `timeout_seconds`) renders `Agent Execution Timed Out (HTTP 504)` and correlation ID.
 *   3. Real HTTP 500 ordinary failure renders distinct error banner (not rate-limited or timeout).
 *   4. Real `payload.detections`, `technique_ids`, `tactic_ids` submission over real TCP.
 *   5. Responsive + Accessibility audit across all 8 viewports (`360x800`, `768x1024`,
 *      `1024x768`, `1366x768` × `/agents` & expanded `/investigations`) + zero storage/network leaks.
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

function httpJsonRequest(urlStr, method, bodyObj) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const body = bodyObj !== undefined ? JSON.stringify(bodyObj) : null;
    const reqHeaders = {};
    if (body !== null) {
      reqHeaders["Content-Type"] = "application/json";
      reqHeaders["Content-Length"] = Buffer.byteLength(body);
    }
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: u.pathname + u.search,
        method,
        headers: reqHeaders,
      },
      (res) => {
        let data = "";
        res.on("data", (chunk) => (data += chunk));
        res.on("end", () => resolve({ status: res.statusCode, raw: data }));
      }
    );
    req.on("error", reject);
    if (body !== null) req.write(body);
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
const stepLog = (msg) => console.error("[CTRL-D133]", new Date().toISOString().slice(11, 23), msg);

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

async function setInputValue(cdp, selector, value) {
  await evalJs(
    cdp,
    `(() => {
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el) throw new Error("Missing element: " + ${JSON.stringify(selector)});
      const proto =
        el.tagName === "TEXTAREA"
          ? window.HTMLTextAreaElement.prototype
          : window.HTMLInputElement.prototype;
      const setter = Object.getOwnPropertyDescriptor(proto, "value").set;
      setter.call(el, ${JSON.stringify(value)});
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
    })()`
  );
}

async function clickButtonByText(cdp, regexSrc) {
  await evalJs(
    cdp,
    `(() => {
      const re = new RegExp(${JSON.stringify(regexSrc)}, "i");
      const btn = Array.from(document.querySelectorAll("button")).find((b) =>
        re.test((b.textContent || "").trim())
      );
      if (!btn) throw new Error("Missing button matching: " + ${JSON.stringify(regexSrc)});
      if (btn.disabled) throw new Error("Button is disabled: " + ${JSON.stringify(regexSrc)});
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
  const baseBe = process.env.STAGING_BACKEND_URL || "http://127.0.0.1:18000";
  const password = process.env.STAGING_DEMO_PASSWORD;
  if (!password) throw new Error("STAGING_DEMO_PASSWORD required");

  const target = await waitForTarget(cdpPort);
  const cdp = await createCdpClient(target.webSocketDebuggerUrl);
  const tracker = createCdpNetworkTracker(cdp);

  const consoleErrors = [];
  const pageErrors = [];
  cdp.on("Runtime.consoleAPICalled", (p) => {
    if (p.type === "error") {
      const txt = (p.args || []).map((a) => a.value || a.description || "").join(" ");
      if (!/status of (401|429|500|504)/i.test(txt)) consoleErrors.push(txt);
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

  // 1. Login -> /agents (200) + 4 viewports
  stepLog("1.login_and_agents");
  await cdp.send("Page.navigate", { url: `${baseFe}/agents` });
  await waitForPath(cdp, "/login", 12000);
  await waitForText(cdp, "SOC Operator Login", 10000);
  await setInputValue(cdp, "#login-identifier", "analyst_alpha");
  await setInputValue(cdp, "#login-password", password);
  await evalJs(cdp, `document.querySelector('button[type="submit"]')?.click()`);
  await waitForPath(cdp, "/agents", 12000);
  await waitForText(cdp, "registered specialist agent", 12000);

  const agentsViewports = [];
  for (const [w, h] of viewports) agentsViewports.push(await auditViewport(cdp, w, h));
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1366, height: 768, deviceScaleFactor: 1, mobile: false });

  // 2. Navigate to /investigations (mode: normal) -> submit payload.detections + technique_ids + tactic_ids
  stepLog("2.detections_technique_tactic_ui_submit");
  await evalJs(cdp, `document.querySelector('a[href="/investigations"]')?.click()`);
  await waitForPath(cdp, "/investigations", 12000);
  await waitForText(cdp, "No active investigations", 12000);

  await evalJs(cdp, `document.querySelector('details summary')?.click()`);
  await sleep(100);
  await clickButtonByText(cdp, "^Add Detection$");
  await setInputValue(cdp, 'input[aria-label="Detection 1 ID"]', "det-d133-01");
  await setInputValue(cdp, 'input[aria-label="Detection 1 Rule ID"]', "DET-AUTH-001");
  await setInputValue(cdp, 'input[aria-label="Detection 1 MITRE Techniques"]', "T1110");
  await setInputValue(cdp, 'input[aria-label="Detection 1 Summary"]', "SSH brute force detection.");
  await setInputValue(cdp, "#payload-technique-ids", "T1110");
  await setInputValue(cdp, "#payload-tactic-ids", "TA0006");
  await setInputValue(cdp, "#inv-title", "Day 133 detections check");
  await setInputValue(cdp, "#inv-summary", "Verify detections, technique_ids, and tactic_ids.");

  const postDetPromise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/investigations",
    afterTimestamp: Date.now(),
    timeoutMs: 15000,
    allowedStatuses: [200],
    requireValidJson: true,
  });
  await clickButtonByText(cdp, "^Run Advisory Investigation$");
  const postDetRes = await postDetPromise;
  const sawDetSubmission = await waitForText(cdp, "Submission Response:", 10000);

  // Expanded viewport check including new detections + technique_ids + tactic_ids inputs
  stepLog("3.viewport_audit_investigations_expanded_d133");
  const investigationsViewports = [];
  for (const [w, h] of viewports) investigationsViewports.push(await auditViewport(cdp, w, h));
  await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1366, height: 768, deviceScaleFactor: 1, mobile: false });

  // 4. Controlled real TCP HTTP 429 + CORS-exposed Retry-After: 37 + correlation ID
  stepLog("4.controlled_429_retry_after");
  await httpJsonRequest(`${baseBe}/__ctrl/mode`, "POST", { mode: "429" });
  const post429Promise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/investigations",
    afterTimestamp: Date.now(),
    timeoutMs: 15000,
    allowedStatuses: [429],
    requireValidJson: true,
  });
  await clickButtonByText(cdp, "^Run Advisory Investigation$");
  const post429Res = await post429Promise;
  const saw429Title = await waitForText(cdp, "Rate Limit Exceeded \\(HTTP 429\\)", 10000);
  const ui429 = await evalJs(
    cdp,
    `({
      hasWaitHint: /Wait 37s before retrying manually/i.test(document.body.innerText),
      hasRetryAfterMeta: /retry-after:\\s*37s/i.test(document.body.innerText),
      hasCorrelation: /trace:d133-429-ok/i.test(document.body.innerText),
    })`
  );

  // 5. Controlled real TCP HTTP 504 (real router + slow specialist exceeding timeout_seconds)
  stepLog("5.controlled_504_timeout");
  await httpJsonRequest(`${baseBe}/__ctrl/mode`, "POST", { mode: "504" });
  const post504Promise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/investigations",
    afterTimestamp: Date.now(),
    timeoutMs: 25000,
    allowedStatuses: [504],
    requireValidJson: true,
  });
  await clickButtonByText(cdp, "^Run Advisory Investigation$");
  const post504Res = await post504Promise;
  const saw504Title = await waitForText(cdp, "Agent Execution Timed Out \\(HTTP 504\\)", 12000);
  const ui504 = await evalJs(
    cdp,
    `({
      hasCorrelation: /trace:d133-504-ok/i.test(document.body.innerText),
      notLabeledRateLimit: !/Rate Limit Exceeded/i.test(document.body.innerText),
    })`
  );

  // 6. Controlled real TCP HTTP 500 ordinary error (distinct from 429 & 504)
  stepLog("6.controlled_500_ordinary_error");
  await httpJsonRequest(`${baseBe}/__ctrl/mode`, "POST", { mode: "500" });
  const post500Promise = tracker.waitForApiRequest({
    method: "POST",
    urlPath: "/api/v1/investigations",
    afterTimestamp: Date.now(),
    timeoutMs: 15000,
    allowedStatuses: [500],
    requireValidJson: true,
  });
  await clickButtonByText(cdp, "^Run Advisory Investigation$");
  const post500Res = await post500Promise;
  await sleep(300);
  const ui500 = await evalJs(
    cdp,
    `({
      notLabeled429: !/Rate Limit Exceeded/i.test(document.body.innerText),
      notLabeled504: !/Agent Execution Timed Out/i.test(document.body.innerText),
      hasCorrelation: /trace:d133-500-ok/i.test(document.body.innerText),
      hasHttp500Badge: /HTTP 500/i.test(document.body.innerText),
    })`
  );

  const storageAudit = await evalJs(
    cdp,
    `({
      localStorageLen: window.localStorage.length,
      sessionStorageLen: window.sessionStorage.length,
      documentCookieLen: document.cookie.length,
    })`
  );
  const networkAudit = tracker.getAuditSummary();

  const output = {
    EVIDENCE_CLASS: "CONTROLLED_LOCAL_SERVER",
    fetchInterceptionUsed: false,
    redisBackedLive429: "BLOCKED",
    redisBackedLive429Blocker:
      "Redis 127.0.0.1:6379 and Docker Desktop daemon are offline on Shreyash workstation; rate_limit.py fails open without Redis.",
    detectionsSubmit: { status: postDetRes.status, sawDetSubmission },
    http429: { status: post429Res.status, saw429Title, ...ui429 },
    http504: { status: post504Res.status, saw504Title, ...ui504 },
    http500: { status: post500Res.status, ...ui500 },
    viewports: { agents: agentsViewports, investigations: investigationsViewports },
    storageAudit,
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
    postDetRes.status === 200 &&
    sawDetSubmission &&
    post429Res.status === 429 &&
    saw429Title &&
    ui429.hasWaitHint &&
    ui429.hasRetryAfterMeta &&
    ui429.hasCorrelation &&
    post504Res.status === 504 &&
    saw504Title &&
    ui504.hasCorrelation &&
    ui504.notLabeledRateLimit &&
    post500Res.status === 500 &&
    ui500.notLabeled429 &&
    ui500.notLabeled504 &&
    ui500.hasCorrelation &&
    ui500.hasHttp500Badge &&
    !anyViewportIssue &&
    storageAudit.localStorageLen === 0 &&
    storageAudit.sessionStorageLen === 0 &&
    storageAudit.documentCookieLen === 0 &&
    networkAudit.directBrowserCallsToOllama11434 === 0 &&
    networkAudit.directBrowserCallsToQdrant6333 === 0 &&
    networkAudit.spoofedHeaderCount === 0 &&
    consoleErrors.length === 0 &&
    pageErrors.length === 0;

  if (!ok) {
    console.error("DAY133_CONTROLLED_429_504_E2E_ASSERTION_FAILED");
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("DAY133_CONTROLLED_429_504_E2E_FATAL:", err);
  process.exit(1);
});
