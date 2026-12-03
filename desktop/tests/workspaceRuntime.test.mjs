import assert from "node:assert/strict";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { createServer } from "vite";

const server = await createServer({
  root: fileURLToPath(new URL("../", import.meta.url)),
  configFile: false, envDir: false, appType: "custom",
  server: { middlewareMode: true, ws: false, watch: null },
  optimizeDeps: { noDiscovery: true, include: [] },
});
after(() => server.close());
const { nativeBridge } = await server.ssrLoadModule("/src/services/native/nativeBridge.ts");
const { loadWorkspaceRuntime } = await server.ssrLoadModule("/src/services/goals/workspaceRuntime.ts");

test("only the configured default imports browser history when its disk snapshot is missing", async t => {
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  t.after(() => descriptor ? Object.defineProperty(globalThis, "localStorage", descriptor) : delete globalThis.localStorage);
  const history = { sessions: [{ id: "previous", track: "blue", status: "completed" }], records: {} };
  Object.defineProperty(globalThis, "localStorage", { configurable: true, value: {
    getItem: key => key === "reverselab_goals_v2" ? JSON.stringify(history) : null,
  } });
  t.mock.method(nativeBridge, "workspace", async request => {
    assert.equal(request.action, "load");
    return request.root === "existing" ? { sessions: [], records: {} } : null;
  });
  for (const [root, isDefault, expected] of [["configured", true, 1], ["namesake", false, 0], ["existing", true, 0]]) {
    const { manager } = await loadWorkspaceRuntime({ root, name: "默认工作区", isDefault });
    assert.equal(manager.getSnapshot().sessions.length, expected);
  }
});

test("a slow workspace save retains the latest edit and a failed write can be retried", async t => {
  const waits = [];
  const saved = [];
  t.mock.method(nativeBridge, "workspace", async request => {
    if (request.action === "load") return null;
    assert.equal(request.root, "slow-disk");
    saved.push(request.snapshot.sessions[0].title);
    await new Promise((resolve, reject) => waits.push({ resolve, reject }));
  });
  const { manager, waitForWrites } = await loadWorkspaceRuntime({ root: "slow-disk" });
  const id = manager.create("blue");
  manager.rename(id, "first");
  await new Promise(resolve => setImmediate(resolve));
  manager.rename(id, "intermediate");
  manager.rename(id, "latest");
  waits[0].resolve();
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(saved, ["first", "latest"]);
  const failed = waitForWrites();
  waits[1].reject(new Error("disk unavailable"));
  await assert.rejects(failed, /disk unavailable/);
  assert.equal(manager.getSnapshot().persistenceError, "disk unavailable");
  manager.flush();
  await new Promise(resolve => setImmediate(resolve));
  waits[2].resolve();
  await waitForWrites();
  assert.deepEqual(saved, ["first", "latest", "latest"]);
  assert.equal(manager.getSnapshot().persistenceError, undefined);
});

test("native close waits for every workspace, rejects duplicate requests and allows retry after disk failure", async t => {
  const lifecycle = await server.ssrLoadModule("/src/services/goals/workspaceRuntime.ts?close");
  const waits = new Map();
  t.mock.method(nativeBridge, "workspace", async request => {
    if (request.action === "load") return null;
    await new Promise((resolve, reject) => waits.set(request.root, { resolve, reject }));
  });
  const a = await lifecycle.loadWorkspaceRuntime({ root: "a" });
  const b = await lifecycle.loadWorkspaceRuntime({ root: "b" });
  a.manager.create("blue"); b.manager.create("blue");
  let close;
  let destroyed = 0;
  let prevented = 0;
  const messages = [];
  await lifecycle.protectWindowClose({
    onCloseRequested: handler => { close = handler; return Promise.resolve(() => {}); },
    destroy: async () => { destroyed++; },
  }, (...status) => messages.push(status));
  const event = { preventDefault: () => { prevented++; } };
  const first = close(event);
  await close(event);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(prevented, 2);
  assert.equal(destroyed, 0);
  assert.deepEqual(messages, [[true]]);
  await assert.rejects(lifecycle.loadWorkspaceRuntime({ root: "c" }), /关闭/);
  waits.get("a").reject(new Error("disk full"));
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(messages, [[true]], "still waiting for workspace b");
  waits.get("b").resolve();
  await first;
  assert.equal(destroyed, 0);
  assert.deepEqual(messages.at(-1), [false, "a：disk full"]);
  a.manager.create("blue");
  const retry = close(event);
  await new Promise(resolve => setImmediate(resolve));
  waits.get("a").resolve();
  await retry;
  assert.equal(destroyed, 1);
  assert.equal(prevented, 3);
});

test("a close during credential storage waits and preserves the window on failure", async t => {
  const lifecycle = await server.ssrLoadModule("/src/services/goals/workspaceRuntime.ts?credentials");
  const { llmService } = await server.ssrLoadModule("/src/services/llm/llmService.ts");
  const { proxyPool } = await server.ssrLoadModule("/src/services/network/networkService.ts");
  let rejectWrite;
  const inFlight = new Promise((_, reject) => { rejectWrite = reject; });
  t.mock.method(llmService, "waitForCredentialWrites", () => inFlight);
  t.mock.method(proxyPool, "waitForCredentialWrites", () => Promise.resolve());
  let handleClose;
  let destroyed = false;
  const messages = [];
  await lifecycle.protectWindowClose({
    onCloseRequested: handler => { handleClose = handler; return Promise.resolve(() => {}); },
    destroy: async () => { destroyed = true; },
  }, (...args) => messages.push(args));
  const pending = handleClose({ preventDefault() {} });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(destroyed, false);
  assert.deepEqual(messages, [[true]]);
  rejectWrite(new Error("synthetic fixture error"));
  await pending;
  assert.equal(destroyed, false);
  assert.deepEqual(messages.at(-1).slice(0, 1), [false]);
  assert.match(messages.at(-1)[1], /模型设置保存失败/);
});
