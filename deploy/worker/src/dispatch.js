// Starts the daily tracker run on time. GitHub starts the workflow's own schedule (06:17 UTC) hours late, 6 to 21
// hours by 2026-12 (F-239), so this Worker's cron, at the same time, starts it through the API instead. The run
// carries `daily: true`: it posts the daily report, and whichever of it and GitHub's late scheduled run starts second
// skips itself (.github/workflows/tracker.yml, job `gate`).
//
// The token is a fine-grained GitHub token for limbowatch/limbowatch only, with Actions: read and write, kept as the
// Worker secret TRACKER_DISPATCH_TOKEN (deploy/README.md). It's sent to api.github.com only and never logged.

export const API = "https://api.github.com";
export const ATTEMPTS = 3;
export const RETRY_MS = 30_000;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// GitHub's answer, or why it failed. Retried: network errors and 5xx (GitHub's side). Not retried: 4xx, which a retry
// won't fix (a bad or expired token, a workflow or input that doesn't exist).
export async function dispatchTracker(env, { fetchFn = fetch, wait = sleep } = {}) {
  const token = env.TRACKER_DISPATCH_TOKEN;
  if (!token) throw new Error("the secret TRACKER_DISPATCH_TOKEN isn't set (deploy/README.md)");
  const url = `${API}/repos/${env.TRACKER_REPO}/actions/workflows/${env.TRACKER_WORKFLOW}/dispatches`;
  const init = {
    method: "POST",
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      "User-Agent": "limbowatch-cron (+https://limbo.watch)",
      "X-GitHub-Api-Version": "2022-11-28",
    },
    body: JSON.stringify({ ref: env.TRACKER_REF || "main", inputs: { daily: "true" } }),
  };
  let why = "";
  for (let attempt = 1; attempt <= ATTEMPTS; attempt++) {
    if (attempt > 1) await wait(RETRY_MS);
    let res;
    try {
      res = await fetchFn(url, init);
    } catch (e) {
      why = `network error: ${e?.message ?? e}`;
      continue;
    }
    if (res.ok) {
      console.log(`started ${env.TRACKER_WORKFLOW} on ${env.TRACKER_REPO}: HTTP ${res.status}, attempt ${attempt}`);
      return res.status;
    }
    why = `HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`;
    if (res.status < 500) break;
  }
  throw new Error(`starting ${env.TRACKER_WORKFLOW} failed, ${why}`);
}
