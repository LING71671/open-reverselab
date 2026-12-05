import assert from "node:assert/strict";
import { after, afterEach, test } from "node:test";
import { mkdtemp, readFile, writeFile, rm, realpath } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";
import { spawnSync } from "node:child_process";

const temporary = await mkdtemp(path.join(tmpdir(), "reverselab-extension-transport-"));
const compile = source => ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText;
for (const name of ["health", "execution"]) {
  await writeFile(path.join(temporary, `${name}.mjs`), compile(await readFile(new URL(`../src/core/contracts/${name}.ts`, import.meta.url), "utf8")));
}
await writeFile(path.join(temporary, "network.mjs"), "export const proxyPool = { routes: () => [{mode:'system'}] }; export const nativeRoute = route => route; export const usesNativeNetwork = () => false;");
const bridge = compile(await readFile(new URL("../src/services/native/nativeBridge.ts", import.meta.url), "utf8"))
  .replaceAll('"../../core/contracts/health"', '"./health.mjs"')
  .replaceAll('"../../core/contracts/execution"', '"./execution.mjs"')
  .replaceAll('"../network/networkService"', '"./network.mjs"')
  .replaceAll('"@tauri-apps/api/core"', JSON.stringify(import.meta.resolve("@tauri-apps/api/core")));
await writeFile(path.join(temporary, "bridge.mjs"), bridge);
const { nativeBridge } = await import(pathToFileURL(path.join(temporary, "bridge.mjs")).href);
const originalWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
afterEach(() => { if (originalWindow) Object.defineProperty(globalThis, "window", originalWindow); else delete globalThis.window; });
after(async () => { assert.ok(path.resolve(temporary).startsWith(path.resolve(tmpdir()) + path.sep)); await rm(temporary, { recursive: true, force: true }); });
function native(invoke) { Object.defineProperty(globalThis, "window", { value: { __TAURI_INTERNALS__: { invoke, transformCallback: () => 1, unregisterCallback() {} } }, configurable: true }); }

test("a new native workspace opens with no history and later restores saved goals without HTTP", async t => {
  const http = t.mock.method(globalThis, "fetch", async () => new Response("<!doctype html><html></html>"));
  native(async (command, { request }) => {
    assert.equal(command, "workspace_operation");
    const result = spawnSync("python", [fileURLToPath(new URL("../../scripts/misc/desktop_workspace.py", import.meta.url))], {
      input: JSON.stringify(request), encoding: "utf8",
      env: { ...process.env, REVERSELAB_DATA_DIR: path.join(temporary, "registry") },
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
    return JSON.parse(result.stdout);
  });
  const root = path.join(temporary, "workspace-新建");
  const created = await nativeBridge.workspace({ action: "create", root });
  const canonicalRoot = await realpath(root);
  assert.equal(created.root, canonicalRoot);
  assert.equal(await nativeBridge.workspace({ action: "load", root }), null);
  assert.equal((await nativeBridge.workspace({ action: "open", root })).id, created.id);
  assert.equal(await nativeBridge.workspace({ action: "load", root }), null);
  const snapshot = { sessions: [{ id: "draft", title: "新任务" }], records: {} };
  await nativeBridge.workspace({ action: "save", root, snapshot });
  assert.deepEqual(await nativeBridge.workspace({ action: "load", root }), snapshot);
  const report = { workspaceRoot: root, target: "sample.txt", summary: "fixture", script: "print(1)" };
  const legacy = await nativeBridge.saveReport(report);
  assert.equal(path.dirname(path.dirname(legacy.report_path)), path.join(canonicalRoot, ".reverselab", "reports", "legacy"));
  const bound = await nativeBridge.saveReport({ ...report, goalId: "draft" });
  assert.equal(bound.report_path, path.join(canonicalRoot, ".reverselab", "reports", "draft", "blue-1", "analysis.md"));
  assert.equal(http.mock.callCount(), 0);
});

test("native workspace failures do not retry through HTTP", async t => {
  const http = t.mock.method(globalThis, "fetch", async () => assert.fail("Unexpected HTTP fallback"));
  native(async () => { throw new Error("Workspace is busy"); });
  await assert.rejects(nativeBridge.workspace({ action: "open", root: "fixture" }), /Workspace is busy/);
  assert.equal(http.mock.callCount(), 0);
});

test("native close waits for sample imports and report writes and prevents new ones", async t => {
  const releases = new Map();
  native(async (_command, { request }) => {
    if (request.action === "save") return { status: "saved" };
    await new Promise(resolve => releases.set(request.action, resolve));
    return { status: "saved" };
  });
  const active = ["import", "report"].map(action => nativeBridge.workspace({ action, root: "fixture" }));
  nativeBridge.setWorkspaceClosing(true);
  t.after(() => nativeBridge.setWorkspaceClosing(false));
  let finished = false;
  const drained = nativeBridge.waitForWorkspaceWrites().then(() => { finished = true; });
  await assert.rejects(nativeBridge.workspace({ action: "import", root: "fixture" }), /关闭/);
  assert.equal((await nativeBridge.workspace({ action: "save", root: "fixture" })).status, "saved");
  releases.get("import")();
  await active[0];
  assert.equal(finished, false);
  releases.get("report")();
  await Promise.all([...active, drained]);
  assert.equal(finished, true);
});

test("an absent native knowledge document is also a valid null result", async t => {
  t.mock.method(globalThis, "fetch", async () => assert.fail("Unexpected HTTP fallback"));
  native(async command => { assert.equal(command, "read_kb_doc"); return null; });
  assert.equal(await nativeBridge.readKb("missing.md"), null);
});

test("browser workspace transport accepts empty history and explains a missing JSON service", async t => {
  delete globalThis.window;
  t.mock.method(globalThis, "fetch", async () => Response.json(null));
  assert.equal(await nativeBridge.workspace({ action: "load", root: "fixture" }), null);
  t.mock.method(globalThis, "fetch", async () => new Response("<!doctype html><html></html>"));
  await assert.rejects(nativeBridge.workspace({ action: "load", root: "fixture" }), /工作区服务响应无效/);
});

test("browser extension requests preserve Unicode, credentials and an omitted deadline", async t => {
  delete globalThis.window;
  const request = { operation: "configure", connection: { name: "本地工具", headers: { Authorization: "synthetic-secret" } } };
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, "/api/mcp");
    assert.deepEqual(JSON.parse(options.body), { request });
    return Response.json({ ok: true, connection: { id: "fixture" } });
  });
  assert.deepEqual(await nativeBridge.mcp(request), { ok: true, connection: { id: "fixture" } });
});

test("classified tool failure retains unknown outcome so callers cannot silently replay", async t => {
  delete globalThis.window;
  t.mock.method(globalThis, "fetch", async () => Response.json({ ok: false, error: { code: "connection-lost", message: "Response lost", outcome: "unknown" } }, { status: 400 }));
  await assert.rejects(nativeBridge.mcp({ operation: "call" }), { code: "connection-lost", message: "Response lost", outcome: "unknown" });
});

test("native commands receive the same JSON and only explicit budgets", async () => {
  const calls = [];
  native(async (command, args) => { calls.push({ command, args }); args.onStarted.onmessage({ kind: "started" }); return { entries: [] }; });
  await nativeBridge.extensions({ operation: "list" });
  await nativeBridge.mcp({ operation: "connect", connectionId: "fixture" }, { timeoutMs: 180000 });
  assert.equal(calls[0].command, "extensions_operation");
  assert.deepEqual(calls[0].args.request, { operation: "list" });
  assert.equal(calls[0].args.timeoutMs, undefined);
  assert.equal(calls[1].command, "mcp_operation");
  assert.equal(calls[1].args.timeoutMs, 180000);
});

test("cancellation before native registration is reasserted and waits for termination", async () => {
  const controller = new AbortController();
  let acknowledge, finish, markStarted;
  const started = new Promise(resolve => { markStarted = resolve; });
  const cancellations = [];
  native(async (command, args) => {
    if (command === "cancel_python_execution") { cancellations.push(args.executionId); return true; }
    acknowledge = () => args.onStarted.onmessage({ kind: "started" });
    markStarted(); return new Promise((_, reject) => { finish = reject; });
  });
  const result = nativeBridge.mcp({ operation: "connect" }, { signal: controller.signal });
  const rejected = assert.rejects(result, { name: "AbortError" });
  await started; controller.abort(); acknowledge();
  assert.equal(cancellations.length, 2);
  assert.equal(cancellations[0], cancellations[1]);
  finish("Operation cancelled"); await rejected;
});

test("pre-aborted extension operations never invoke the native process", async () => {
  native(async () => assert.fail("Request was dispatched"));
  await assert.rejects(nativeBridge.extensions({ operation: "install" }, { signal: AbortSignal.abort() }), { name: "AbortError" });
});
