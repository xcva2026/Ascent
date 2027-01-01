/* Lowhunt console client for Node 18+ and browsers. No dependencies.
 *
 *   import { Client } from "./lowhunt.mjs";
 *   const api = new Client("http://127.0.0.1:8808");
 *   const id = await api.start(["https://example.com"], { max_pages: 20 });
 *   const done = await api.wait(id);
 */
export class LowhuntError extends Error {
  constructor(status, message) {
    super(status + ": " + message);
    this.status = status;
    this.message = message;
  }
}

//: Statuses that mean "busy", not "wrong". A 404 is an answer.
const RETRYABLE = new Set([429, 500, 502, 503, 504]);

export class Client {
  constructor(base = "http://127.0.0.1:8808", token = "", timeoutMs = 30000,
              { retries = 0, backoffMs = 200 } = {}) {
    this.base = base.replace(/\/+$/, "");
    this.token = token;
    this.timeoutMs = timeoutMs;
    this.retries = Math.max(0, retries);
    this.backoffMs = Math.max(0, backoffMs);
    this.clientId = "js/1.0.0b2";
  }

  async once(method, path, payload) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const headers = { "Content-Type": "application/json", "X-Lowhunt-Client": this.clientId };
    if (this.token) headers["X-Lowhunt-Token"] = this.token;
    try {
      const response = await fetch(this.base + path, {
        method,
        headers,
        body: payload === undefined ? undefined : JSON.stringify(payload),
        signal: controller.signal,
      });
      const text = await response.text();
      let body = {};
      try { body = text ? JSON.parse(text) : {}; } catch { body = { error: text }; }
      if (!response.ok) throw new LowhuntError(response.status, body.error || text);
      return body;
    } finally {
      clearTimeout(timer);
    }
  }

  async call(method, path, payload) {
    let attempt = 0;
    for (;;) {
      try {
        return await this.once(method, path, payload);
      } catch (error) {
        const transient = !(error instanceof LowhuntError) || RETRYABLE.has(error.status);
        if (!transient || attempt >= this.retries) throw error;
        attempt += 1;
        await new Promise((done) => setTimeout(done, this.backoffMs * 2 ** (attempt - 1)));
      }
    }
  }

  meta() { return this.call("GET", "/api/v1/meta"); }

  async checks() { return (await this.call("GET", "/api/v1/checks")).checks; }

  start(targets, options = {}, checks = null) {
    const payload = {
      targets: Array.isArray(targets) ? targets.join("\n") : String(targets),
      options,
    };
    if (checks && checks.length) payload.checks = checks;
    return this.call("POST", "/api/v1/jobs", payload).then((r) => r.id);
  }

  job(id, since = 0, wait = 0) {
    const suffix = wait ? "&wait=" + wait : "";
    return this.call("GET", "/api/v1/jobs/" + id + "?since=" + since + suffix);
  }

  async wait(id, timeoutMs = 300000, intervalMs = 500) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const snapshot = await this.job(id);
      if (["done", "error", "cancelled"].includes(snapshot.status)) return snapshot;
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
    throw new Error("job " + id + " did not finish in " + timeoutMs + "ms");
  }

  cancel(id) { return this.call("POST", "/api/v1/jobs/" + id + "/cancel", {}); }

  async history() { return (await this.call("GET", "/api/v1/history")).history; }

  /** Incremental events for a job; poll with a moving cursor. */
  async events(id, since = 0) {
    return (await this.call("GET", "/api/v1/jobs/" + id + "?since=" + since)).events || [];
  }

  historyOne(id) { return this.call("GET", "/api/v1/history/" + id); }

  diff(baseline, current) { return this.call("POST", "/api/v1/diff", { baseline, current }); }

  async findings(id) {
    const snapshot = await this.wait(id);
    const out = [];
    for (const result of snapshot.results || []) out.push(...(result.findings || []));
    return out;
  }
}

export default Client;
