/* Offline self-test for the JavaScript client: no server, no dependencies.
 *
 *   node sdk/javascript/selftest.mjs
 *
 * It stubs fetch, so it can run anywhere Node 18+ exists - including the
 * machine that has no network. Every assertion is about behaviour a caller
 * relies on: retries, the client header, incremental events, typed 4xx.
 */
import { Client, LowhuntError } from "./lowhunt.mjs";

let calls = 0;
let seenClient = "";
let fail = 0;

globalThis.fetch = async (url, options = {}) => {
  calls += 1;
  seenClient = (options.headers || {})["X-Lowhunt-Client"] || "";
  const path = String(url).replace("http://stub", "");
  if (path.startsWith("/api/v1/meta") && calls === 1) {
    return new Response(JSON.stringify({ error: "temporary" }), { status: 503 });
  }
  if (path.startsWith("/api/v1/jobs/missing")) {
    return new Response(JSON.stringify({ error: "unknown job" }), { status: 404 });
  }
  if (path.startsWith("/api/v1/jobs/")) {
    return new Response(JSON.stringify({ events: [{ n: 1 }, { n: 2 }] }), { status: 200 });
  }
  return new Response(
    JSON.stringify({ tool: "lowhunt", version: "2.5.0-200", checks: 704 }),
    { status: 200 },
  );
};

function check(name, condition) {
  if (condition) {
    console.log("PASS", name);
    return;
  }
  console.log("FAIL", name);
  fail += 1;
}

const api = new Client("http://stub", "", 5000, { retries: 1, backoffMs: 1 });

calls = 0;
const meta = await api.meta();
check("retries a 503 then succeeds", meta.tool === "lowhunt" && calls === 2);
check("sends the client header", seenClient === "js/1.0.0b2");

const events = await api.events("job1");
check("events parsed", events.length === 2);

calls = 0;
try {
  await api.events("missing");
  check("404 raises", false);
} catch (error) {
  check("404 raises a typed error", error instanceof LowhuntError && error.status === 404);
  check("404 is not retried", calls === 1);
}

check("checks count from meta", meta.checks === 704);

console.log(fail === 0 ? "RESULT: ALL PASS" : "RESULT: " + fail + " FAILED");
process.exit(fail === 0 ? 0 : 1);
