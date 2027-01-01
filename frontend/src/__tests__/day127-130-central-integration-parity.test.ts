import { ApiClient, ApiError } from "@/lib/api";
import { containsInlineSecret, isSafeEvidenceRef } from "@/lib/agents-api";

describe("Days 127-130 Central Integration Parity", () => {
  const originalFetch = global.fetch;

  beforeEach(() => {
    global.fetch = jest.fn();
  });

  afterEach(() => {
    global.fetch = originalFetch;
    jest.restoreAllMocks();
  });

  it("blocks raw through 10x percent-encoded, mixed malformed, and invalid UTF-8 credential URIs (SEC-127-URI-DEPTH-01)", () => {
    const fp = "FeCi127UriCanary91";
    const raw = `postgresql://svc:${fp}@db.internal:5432/autosoc`;

    let enc = raw;
    for (let depth = 0; depth <= 10; depth += 1) {
      expect(containsInlineSecret(enc)).toBe(true);
      enc = encodeURIComponent(enc);
    }

    expect(containsInlineSecret(`postgresql%3A%2F%2Fsvc%3A${fp}%ZZ%40db.internal`)).toBe(true);
    expect(containsInlineSecret(`postgresql%3A%2F%2Fu%3A${fp}%FF%40db.internal`)).toBe(true);

    // Benign strings remain allowed
    expect(containsInlineSecret("https://example.com/status?check=ok")).toBe(false);
    expect(containsInlineSecret("curated://d127/alpha/playbook")).toBe(false);
    expect(containsInlineSecret("not_a_uri_%ZZ_%2_trailing")).toBe(false);
    expect(containsInlineSecret("100%25 ok")).toBe(false);
  });

  it("enforces SEC-124-07 evidence-ref parity across traversal, leading slash, and double slash", () => {
    expect(isSafeEvidenceRef("rag:../escape")).toBe(false);
    expect(isSafeEvidenceRef("rag:/etc/passwd")).toBe(false);
    expect(isSafeEvidenceRef("rag:a//b")).toBe(false);
    expect(isSafeEvidenceRef("ti:otx/pulse-12345")).toBe(true);
  });

  it("enforces canonical SEC-124-05 correlation ID grammar inside api.ts extractSafeCorrelationId", async () => {
    for (const bad of ["a", ".leading", "-leading", "_leading", ":leading"]) {
      (global.fetch as jest.Mock).mockResolvedValueOnce({
        ok: false,
        status: 500,
        statusText: "Internal Server Error",
        headers: new Headers({ "content-type": "application/json", "X-Request-ID": bad }),
        json: async () => ({ message: "fail" }),
      });
      let caught: unknown;
      try {
        await ApiClient.get("/api/v1/health");
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(ApiError);
      expect((caught as ApiError).correlationId).toBeUndefined();
    }

    (global.fetch as jest.Mock).mockResolvedValueOnce({
      ok: false,
      status: 500,
      statusText: "Internal Server Error",
      headers: new Headers({ "content-type": "application/json", "X-Request-ID": "trace:d127-ok" }),
      json: async () => ({ message: "fail" }),
    });
    let caughtOk: unknown;
    try {
      await ApiClient.get("/api/v1/health");
    } catch (err) {
      caughtOk = err;
    }
    expect(caughtOk).toBeInstanceOf(ApiError);
    expect((caughtOk as ApiError).correlationId).toBe("trace:d127-ok");
  });
});
