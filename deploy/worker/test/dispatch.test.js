// The cron's dispatch of the daily tracker run, against a fake GitHub. No network.
import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index.js";
import { ATTEMPTS, dispatchTracker } from "../src/dispatch.js";

const TOKEN = "github_pat_test";
const withToken = { ...env, TRACKER_DISPATCH_TOKEN: TOKEN };

function fakeGitHub(...answers) {
  const calls = [];
  const fetchFn = async (url, init) => {
    calls.push({ url, init });
    const a = answers[Math.min(calls.length, answers.length) - 1];
    if (a instanceof Error) throw a;
    return new Response(a.body ?? null, { status: a.status });
  };
  return { calls, fetchFn, wait: async () => {} };
}

describe("dispatchTracker", () => {
  it("starts tracker.yml on main as the daily run", async () => {
    const gh = fakeGitHub({ status: 204 });
    expect(await dispatchTracker(withToken, gh)).toBe(204);
    expect(gh.calls).toHaveLength(1);
    const { url, init } = gh.calls[0];
    expect(url).toBe("https://api.github.com/repos/limbowatch/limbowatch/actions/workflows/tracker.yml/dispatches");
    expect(init.method).toBe("POST");
    expect(init.headers.Authorization).toBe(`Bearer ${TOKEN}`);
    expect(init.headers["X-GitHub-Api-Version"]).toBe("2022-11-28");
    expect(init.headers["User-Agent"]).toMatch(/^limbowatch-cron/);
    expect(JSON.parse(init.body)).toEqual({ ref: "main", inputs: { daily: "true" } });
  });

  it("doesn't call GitHub without a token", async () => {
    const gh = fakeGitHub({ status: 204 });
    await expect(dispatchTracker({ ...env, TRACKER_DISPATCH_TOKEN: "" }, gh)).rejects.toThrow(/TRACKER_DISPATCH_TOKEN/);
    expect(gh.calls).toHaveLength(0);
  });

  it("retries GitHub's errors and network failures", async () => {
    const gh = fakeGitHub({ status: 502 }, new Error("connection reset"), { status: 204 });
    expect(await dispatchTracker(withToken, gh)).toBe(204);
    expect(gh.calls).toHaveLength(3);
  });

  it("gives up after its attempts, saying why", async () => {
    const gh = fakeGitHub({ status: 503, body: "unavailable" });
    await expect(dispatchTracker(withToken, gh)).rejects.toThrow(/HTTP 503: unavailable/);
    expect(gh.calls).toHaveLength(ATTEMPTS);
  });

  it("doesn't retry a refusal, and never puts the token in the error", async () => {
    const gh = fakeGitHub({ status: 401, body: '{"message":"Bad credentials"}' });
    const err = await dispatchTracker(withToken, gh).catch((e) => e);
    expect(err.message).toMatch(/HTTP 401/);
    expect(err.message).not.toContain(TOKEN);
    expect(gh.calls).toHaveLength(1);
  });
});

describe("scheduled", () => {
  afterEach(() => vi.restoreAllMocks());

  it("hands the dispatch to waitUntil", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(null, { status: 204 }));
    const pending = [];
    await worker.scheduled({ cron: "17 6 * * *", scheduledTime: Date.now() }, withToken, { waitUntil: (p) => pending.push(p) });
    expect(pending).toHaveLength(1);
    await expect(pending[0]).resolves.toBe(204);
    expect(spy).toHaveBeenCalledOnce();
  });
});
