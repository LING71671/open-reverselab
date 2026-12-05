import assert from "node:assert/strict";
import { after, test } from "node:test";
import { mkdtemp, rm, readFile, writeFile, realpath } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { EventEmitter } from "node:events";
import { loadConfigFromFile, resolveConfig } from "vite";
import { setTimeout as delay } from "node:timers/promises";

const temporary = await mkdtemp(path.join(tmpdir(), "reverselab-utf8-test-"));
const previousData = process.env.REVERSELAB_DATA_DIR;
process.env.REVERSELAB_DATA_DIR = path.join(temporary, "registry");
const loaded = await loadConfigFromFile({ command: "serve", mode: "test" }, path.resolve(import.meta.dirname, "../vite.config.ts"));
const plugin = loaded.config.plugins.flat().find(item => item?.name === "reverselab-native-backend");
const routes = new Map();
plugin.configureServer({ config: { server: {} }, middlewares: { use: (route, handler) => routes.set(route, handler) } });
after(async () => {
  if (previousData === undefined) delete process.env.REVERSELAB_DATA_DIR;
  else process.env.REVERSELAB_DATA_DIR = previousData;
  assert.ok(path.resolve(temporary).startsWith(path.resolve(tmpdir()) + path.sep));
  await rm(temporary, { recursive: true, force: true });
});

function request(route, payload, chunkSize = 1) {
  return startRequest(route, payload, chunkSize).result;
}

test("legacy report endpoint stores repeated saves separately in the configured default workspace", async t => {
  const previousDefault = process.env.REVERSELAB_WORKSPACE_DIR;
  const root = path.join(temporary, "legacy-workspace");
  process.env.REVERSELAB_WORKSPACE_DIR = root;
  t.after(() => {
    if (previousDefault === undefined) delete process.env.REVERSELAB_WORKSPACE_DIR;
    else process.env.REVERSELAB_WORKSPACE_DIR = previousDefault;
  });
  const report = {
    target: "同名输入.txt", summary: "first summary", script: "print('fixture 🧪')",
    key: "fixture-key", flag: "fixture-result", executionOutput: { stdout: "fixture-output" },
  };
  const [first, second] = await Promise.all([report, { ...report, summary: "second summary" }]
    .map(input => request("/api/system/save-report", input)));
  const canonicalRoot = await realpath(root);
  for (const result of [first, second]) {
    assert.equal(result.status, 200, JSON.stringify(result.body));
    assert.equal(result.body.status, "saved");
    assert.equal(path.dirname(path.dirname(result.body.report_path)), path.join(canonicalRoot, ".reverselab", "reports", "legacy"));
    assert.equal(path.dirname(path.dirname(result.body.script_path)), path.join(canonicalRoot, ".reverselab", "exports", "legacy"));
    assert.equal(await readFile(result.body.script_path, "utf8"), report.script);
  }
  assert.notEqual(first.body.report_path, second.body.report_path);
  assert.notEqual(first.body.script_path, second.body.script_path);
  const firstText = await readFile(first.body.report_path, "utf8");
  for (const field of [report.target, report.summary, report.script, report.key, report.flag, report.executionOutput.stdout]) {
    assert.ok(firstText.includes(field));
  }
  assert.ok((await readFile(second.body.report_path, "utf8")).includes("second summary"));
});

test("local services check the peer, Host, browser origin and request media type before dispatch", () => {
  const host = "localhost:1420";
  const headers = { host, origin: `http://${host}`, "sec-fetch-site": "same-origin", "content-type": "application/json; charset=utf-8" };
  function status(changes = {}, remoteAddress = "127.0.0.1", method = "POST") {
    let result;
    routes.get("/api")({ method, socket: { remoteAddress }, headers: { ...headers, ...changes } }, {
      writeHead(code) { result = code; }, end() {},
    }, () => { result = 200; });
    return result;
  }
  assert.equal([...routes.keys()][0], "/api");
  assert.equal(status(), 200);
  assert.equal(status({ origin: undefined, "sec-fetch-site": undefined }, "::ffff:127.0.0.1"), 200);
  assert.equal(status({ host: "[::1]:1420", origin: "http://[::1]:1420" }, "::1"), 200);
  assert.equal(status({}, "192.0.2.1"), 403);
  assert.equal(status({ host: "unrelated.example", origin: "http://unrelated.example" }), 403);
  assert.equal(status({ origin: "null" }), 403);
  assert.equal(status({ origin: "http://localhost:3000" }), 403);
  assert.equal(status({ origin: undefined, "sec-fetch-site": "cross-site" }, "::1", "GET"), 403);
  assert.equal(status({ "content-type": "text/plain" }), 415);
});

test("builds expose only the public diagnostic setting", async t => {
  const keys = { VITE_LLM_API_KEY: "private-test-value", VITE_LLM_BASE_URL: "https://fixture.invalid/v1", VITE_LLM_MODEL: "private-model", VITE_SENTRY_DSN: "public-test-dsn" };
  for (const [key, value] of Object.entries(keys)) {
    const previous = process.env[key];
    process.env[key] = value;
    t.after(() => { if (previous === undefined) delete process.env[key]; else process.env[key] = previous; });
  }
  const config = await resolveConfig({ root: path.resolve(import.meta.dirname, "..") }, "build", "production");
  for (const key of Object.keys(keys).filter(key => key.startsWith("VITE_LLM_"))) {
    assert.equal(config.env[key], undefined);
    assert.equal(config.define?.[`import.meta.env.${key}`], undefined);
  }
  assert.equal(JSON.parse(config.define["import.meta.env.VITE_SENTRY_DSN"]), "public-test-dsn");
});

function startRequest(route, payload, chunkSize = 1) {
  const req = new PassThrough();
  const res = new EventEmitter();
  const result = new Promise((resolve, reject) => {
    req.method = "POST";
    res.setHeader = () => {};
    res.end = body => { res.writableEnded = true; try { resolve({ status: res.statusCode || 200, body: JSON.parse(body) }); } catch (error) { reject(error); } };
    req.on("error", reject);
    routes.get(route)(req, res, () => reject(new Error("Route not handled")));
    const bytes = Buffer.from(JSON.stringify(payload), "utf8");
    // PassThrough preserves these chunk boundaries, including inside Unicode code points.
    for (let offset = 0; offset < bytes.length; offset += chunkSize) req.write(bytes.subarray(offset, offset + chunkSize));
    req.end();
  });
  return { result, cancel() { res.destroyed = true; res.emit("close"); } };
}

async function ready(path) {
  for (let attempt = 0; attempt < 200; attempt++) {
    try { return JSON.parse(await readFile(path, "utf8")); } catch {}
    await delay(25);
  }
  assert.fail("Python fixture did not become ready");
}

const waitingScript = (readyPath, releasePath) => `import json, os, time\nwith open(${JSON.stringify(readyPath)}, 'w') as output: json.dump(os.getpid(), output)\nwhile not os.path.exists(${JSON.stringify(releasePath)}): time.sleep(0.01)\nprint('completed')`;

test("workspace save and load preserve Chinese and supplementary Unicode across byte boundaries", async () => {
  const root = path.join(temporary, "workspace");
  assert.equal((await request("/api/workspace", { action: "create", root })).status, 200);
  const content = "从真实目标计算 SHA256 并与 triage 比对。交叉验证 𠮷 🧪";
  const snapshot = { sessions: [{ id: "utf8", title: content }], records: { utf8: { messages: [{ content }], deliverables: { assertions: [{ name: content }] } } } };
  for (const chunkSize of [1, 2, 3, 7, 65536]) {
    assert.equal((await request("/api/workspace", { action: "save", root, snapshot }, chunkSize)).status, 200);
    const loaded = await request("/api/workspace", { action: "load", root });
    assert.equal(loaded.status, 200);
    assert.deepEqual(loaded.body, snapshot);
  }
});

test("Python receives the original Unicode script across byte boundaries", async () => {
  const content = "中文脚本 🧪 𠮷";
  const response = await request("/api/system/exec-python", { script: `print(${JSON.stringify(content)})` });
  assert.equal(response.status, 200);
  assert.equal(response.body.success, true);
  assert.equal(response.body.stdout.trim(), content);
});

test("unbounded real Python keeps running beyond old deadlines under a controlled clock", async t => {
  let now = 0;
  const timers = [];
  t.mock.method(performance, "now", () => now);
  t.mock.method(globalThis, "setTimeout", (callback, duration) => { const timer = { callback, duration }; timers.push(timer); return timer; });
  t.mock.method(globalThis, "clearTimeout", () => {});
  const readyPath = path.join(temporary, "unbounded-ready.json"), releasePath = path.join(temporary, "unbounded-release");
  const running = startRequest("/api/system/exec-python", { script: waitingScript(readyPath, releasePath) });
  try {
    const pid = await ready(readyPath);
    now = 120000;
    assert.equal(timers.length, 0, "an omitted budget must not schedule a deadline");
    assert.doesNotThrow(() => process.kill(pid, 0));
    await writeFile(releasePath, "done");
    const result = await running.result;
    assert.equal(result.body.success, true);
    assert.equal(result.body.stdout.trim(), "completed");
    assert.equal(result.body.durationMs, 120000);
    const target = path.join(temporary, "triage.txt");
    await writeFile(target, "observed");
    const triage = await request("/api/system/triage", { target, timeoutMs: null });
    assert.equal(triage.status, 200);
    assert.equal(triage.body.sizeBytes, 8);
    assert.equal(timers.length, 0);
  } finally { running.cancel(); }
});

test("explicit tool deadlines preserve durations above 60 seconds and avoid timer overflow", async t => {
  let now = 0;
  const timers = [];
  t.mock.method(performance, "now", () => now);
  t.mock.method(globalThis, "setTimeout", (callback, duration) => { const timer = { callback, duration }; timers.push(timer); return timer; });
  t.mock.method(globalThis, "clearTimeout", () => {});
  for (const timeoutMs of [120000, 2147483647 + 60000]) {
    now = 0;
    const readyPath = path.join(temporary, `bounded-${timeoutMs}.json`);
    const running = startRequest("/api/system/exec-python", { script: waitingScript(readyPath, path.join(temporary, "never-release")), timeoutMs });
    try {
      const pid = await ready(readyPath);
      assert.equal(timers.at(-1).duration, Math.min(timeoutMs, 2147483647));
      now = timeoutMs === 120000 ? 61000 : 2147483647;
      timers.at(-1).callback();
      assert.equal(timers.at(-1).duration, timeoutMs - now);
      assert.doesNotThrow(() => process.kill(pid, 0));
      now = timeoutMs;
      timers.at(-1).callback();
      const result = await running.result;
      assert.equal(result.body.success, false);
      assert.match(result.body.stderr, /time budget exhausted/);
      assert.throws(() => process.kill(pid, 0), { code: "ESRCH" });
    } finally { running.cancel(); }
  }
});

test("disconnecting an unbounded request terminates its real Python descendants", async () => {
  const readyPath = path.join(temporary, "tree-ready.json");
  const script = `import json, os, subprocess, sys, time\nchild = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\nwith open(${JSON.stringify(readyPath)}, 'w') as output: json.dump([os.getpid(), child.pid], output)\ntime.sleep(60)`;
  const running = startRequest("/api/system/exec-python", { script });
  try {
    const pids = await ready(readyPath);
    for (const pid of pids) assert.doesNotThrow(() => process.kill(pid, 0));
    running.cancel();
    for (let attempt = 0; attempt < 200; attempt++) {
      const alive = pids.filter(pid => { try { process.kill(pid, 0); return true; } catch { return false; } });
      if (!alive.length) return;
      await delay(25);
    }
    assert.fail("A cancelled Python descendant is still running");
  } finally { running.cancel(); }
});

test("already exhausted budgets do not execute scripts", async () => {
  const marker = path.join(temporary, "must-not-exist");
  const result = await request("/api/system/exec-python", { script: `open(${JSON.stringify(marker)}, 'w').write('unexpected')`, timeoutMs: 0 });
  assert.equal(result.status, 400);
  assert.match(result.body.error, /time budget exhausted/);
  await assert.rejects(readFile(marker), { code: "ENOENT" });
});

test("extension and MCP JSON endpoints preserve service errors and keep credentials out of responses", async () => {
  const listed = await request("/api/extensions", { request: { operation: "list" } });
  assert.equal(listed.status, 200);
  assert.deepEqual(listed.body.entries, []);
  const sources = await request("/api/extensions", { request: { operation: "sources/list" } });
  assert.equal(sources.body.sources.length, 1);
  assert.equal(sources.body.sources[0].source, "https://github.com/LING71671/open-reverselab-knowledge");
  assert.equal(sources.body.sources[0].title, "Open ReverseLab 官方知识库");
  const invalid = await request("/api/extensions", { request: { operation: "missing-operation" } });
  assert.equal(invalid.status, 400);
  assert.equal(invalid.body.ok, false);
  assert.match(invalid.body.error, /Unknown extension operation/);
  const configured = await request("/api/mcp", { request: { operation: "configure", connection: {
    id: "unicode-fixture", name: "工具连接 𠮷", transport: "stdio", command: "python", args: [], env: { FIXTURE_SECRET: "synthetic-secret-value" },
  } } });
  assert.equal(configured.status, 200);
  assert.equal(configured.body.connection.name, "工具连接 𠮷");
  assert.equal(JSON.stringify(configured.body).includes("synthetic-secret-value"), false);
  assert.equal(configured.body.connection.connected, false);
  const badEnvelope = await request("/api/extensions", { operation: "list" });
  assert.equal(badEnvelope.status, 400);
});
