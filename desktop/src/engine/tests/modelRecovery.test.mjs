import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import ts from "typescript";

const directory = await mkdtemp(join(tmpdir(), "reverselab-recovery-"));
const files = [
  ["health", "../../core/contracts/health.ts"],
  ["healthMonitor", "../../services/health/healthMonitor.ts"],
  ["modelRecovery", "../pipeline/modelRecovery.ts"],
];
for (const [name, source] of files) {
  const text = await readFile(new URL(source, import.meta.url), "utf8");
  const compiled = ts.transpileModule(text, {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 },
  }).outputText.replace(/(["'])[^"']*\/contracts\/health(?:\.ts)?\1/g, '"./health.mjs"')
    .replace(/(["'])[^"']*\/health\/healthMonitor\1/g, '"./healthMonitor.mjs"');
  await writeFile(join(directory, `${name}.mjs`), compiled);
}
const { recoverModelRequest } = await import(pathToFileURL(join(directory, "modelRecovery.mjs")));
test.after(() => rm(directory, { recursive: true, force: true }));

function fixture(t) {
  const previous = Object.getOwnPropertyDescriptor(globalThis, "window");
  const events = new EventTarget();
  Object.defineProperty(globalThis, "window", { configurable: true, value: events });
  t.after(() => previous ? Object.defineProperty(globalThis, "window", previous) : delete globalThis.window);
  const controller = new AbortController();
  let authorized = true;
  const ctx = {
    sessionId: "cooldown-fixture", track: "blue", signal: controller.signal,
    state: { modelSnapshot: {
      model: "primary-model", provider: { id: "primary", name: "Primary", baseUrl: "https://primary.example.test/v1", apiKey: "fixture-primary" },
      fallback: { model: "backup-model", provider: { id: "backup", name: "Backup", baseUrl: "https://backup.example.test/v1", apiKey: "fixture-backup" } },
      fallbackGuard: () => authorized,
    } },
    budget: { maxTokens: Infinity, tokensUsed: 0, monotonicDeadline: performance.now() + 5000 },
  };
  return { ctx, controller, events, revoke: () => { authorized = false; } };
}
const node = { id: "inference", title: "Planning", agentId: "planner" };
const unavailable = (retryAfterMs, status = 503) => Object.assign(new Error("temporarily unavailable"), { status, retryAfterMs });

for (const status of [429, 503]) {
  test(`backup failure cannot bypass primary HTTP ${status} Retry-After`, async t => {
    const { ctx, controller, events } = fixture(t);
    const calls = [];
    let cooldownObserved = false;
    await assert.rejects(recoverModelRequest(ctx, {
      onStepNode: step => {
        if (step.detail.startsWith("提供商要求等待")) {
          cooldownObserved = true;
          controller.abort();
        } else if (step.detail.includes("秒后重试")) {
          queueMicrotask(() => events.dispatchEvent(new Event("online")));
        }
      },
    }, async (_signal, target) => {
      calls.push(target.provider.id);
      if (calls.length > 2) throw new Error("primary retried before its cooldown");
      throw target.provider.id === "primary" ? unavailable(60_000, status) : unavailable(undefined, 502);
    }, node), { name: "AbortError" });
    assert.deepEqual(calls, ["primary", "backup"]);
    assert.equal(cooldownObserved, true);
  });
}

test("revoking fallback preserves primary cooldown and cancellation", async t => {
  const { ctx, controller, revoke } = fixture(t);
  const calls = [];
  await assert.rejects(recoverModelRequest(ctx, {
    onStepNode: step => {
      if (step.detail.includes("已切换至备用提供商")) revoke();
      if (step.detail.startsWith("提供商要求等待")) controller.abort();
    },
  }, async (_signal, target) => {
    calls.push(target.provider.id);
    if (calls.length > 1) throw new Error("revocation bypassed primary cooldown");
    throw unavailable(60_000);
  }, node), { name: "AbortError" });
  assert.deepEqual(calls, ["primary"]);
});

test("primary retries successfully once its own cooldown has elapsed", async t => {
  let now = 0;
  t.mock.method(performance, "now", () => now);
  t.mock.method(globalThis, "setTimeout", (callback, delay) => {
    queueMicrotask(() => { now += delay; callback(); });
    return 1;
  });
  t.mock.method(globalThis, "clearTimeout", () => {});
  const { ctx } = fixture(t);
  ctx.budget.monotonicDeadline = Infinity;
  const calls = [];
  const result = await recoverModelRequest(ctx, {}, async (_signal, target) => {
    calls.push([target.provider.id, now]);
    if (calls.length === 1) throw unavailable(6000);
    if (calls.length === 2) throw unavailable(undefined, 502);
    return "primary recovered";
  }, node);
  assert.deepEqual(calls, [["primary", 0], ["backup", 0], ["primary", 6000]]);
  assert.equal(result, "primary recovered");
});

test("a primary cooldown does not delay the separately authorized backup", async t => {
  const { ctx } = fixture(t);
  const calls = [];
  const result = await recoverModelRequest(ctx, {}, async (_signal, target) => {
    calls.push(target.provider.id);
    if (target.provider.id === "primary") throw unavailable(60_000);
    assert.equal(target.model, "backup-model");
    assert.equal(target.provider.apiKey, "fixture-backup");
    return "backup result";
  }, node);
  assert.deepEqual(calls, ["primary", "backup"]);
  assert.equal(result, "backup result");
});
