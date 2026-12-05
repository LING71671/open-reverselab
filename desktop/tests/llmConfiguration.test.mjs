import assert from "node:assert/strict";
import { test } from "node:test";
import { readFile } from "node:fs/promises";
import ts from "typescript";

const source = await readFile(new URL("../src/services/llm/llmService.ts", import.meta.url), "utf8");
const protectionSource = await readFile(new URL("../src/services/settings/protectedSettings.ts", import.meta.url), "utf8");
let importId = 0;
async function load(t, env = {}, saved = [], { denyStorage = false, windows = false } = {}) {
  const values = new Map(saved);
  const faults = { read: false, write: false, seal: false };
  const vault = new Map();
  const previousWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
  const previousInvoke = Object.getOwnPropertyDescriptor(globalThis, "fixtureProtectInvoke");
  Object.defineProperty(globalThis, "window", { configurable: true, value: windows
    ? { __TAURI_INTERNALS__: {}, navigator: { userAgent: "Windows" } } : { navigator: { userAgent: "Browser" } } });
  Object.defineProperty(globalThis, "fixtureProtectInvoke", { configurable: true, value: async (command, args) => {
    assert.equal(args.purpose, "model");
    if (command === "protect_settings") {
      if (faults.seal) throw new Error("Fixture protection unavailable");
      const id = vault.size + 1;
      vault.set(id, args.plaintext);
      return [id];
    }
    assert.equal(command, "unprotect_settings");
    if (faults.read || !vault.has(args.ciphertext[0])) throw new Error("Fixture locked");
    return vault.get(args.ciphertext[0]);
  } });
  t.after(() => {
    if (previousWindow) Object.defineProperty(globalThis, "window", previousWindow); else delete globalThis.window;
    if (previousInvoke) Object.defineProperty(globalThis, "fixtureProtectInvoke", previousInvoke); else delete globalThis.fixtureProtectInvoke;
  });
  const original = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", { configurable: true, value: {
    getItem: key => { if (denyStorage) throw new Error("Storage disabled"); return values.get(key) ?? null; },
    setItem: (key, value) => { if (denyStorage || faults.write) throw new Error("Storage disabled"); values.set(key, value); },
    removeItem: key => values.delete(key),
  } });
  t.after(() => original ? Object.defineProperty(globalThis, "localStorage", original) : delete globalThis.localStorage);
  const compilerOptions = { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext };
  const protection = ts.transpileModule(protectionSource, { compilerOptions }).outputText
    .replaceAll('await import("@tauri-apps/api/core")', "{ invoke: globalThis.fixtureProtectInvoke }");
  const compiled = ts.transpileModule(source, { compilerOptions }).outputText
    .replace('"../settings/protectedSettings"', JSON.stringify(`data:text/javascript;base64,${Buffer.from(protection).toString("base64")}`))
    .replace(/import .* from "\.\.\/network\/networkService";/, `
      export const requests = [];
      const usesNativeNetwork = () => false;
      const modelFetch = async (url, init) => { requests.push({ url, ...init }); return new Response(JSON.stringify({ data: [{ id: "fixture-model" }], choices: [{ message: { content: "ok" } }] })); };
    `)
    .replaceAll("import.meta.env", JSON.stringify(env));
  const module = await import(`data:text/javascript;base64,${Buffer.from(compiled + `\n//${++importId}`).toString("base64")}`);
  await module.llmService.initializeCredentials();
  return { ...module, values, faults };
}

test("startup discards malformed provider records and keeps usable saved providers", async t => {
  const valid = { id: "valid", baseUrl: "https://fixture.test/v1", apiKey: "fixture" };
  const saved = [null, "invalid", { ...valid, id: "bad-key", apiKey: {} }, valid];
  const { llmService } = await load(t, {}, [["reverselab_providers", JSON.stringify(saved)]]);
  assert.deepEqual(llmService.getProviders(), [{ ...valid, name: "fixture" }]);
  assert.equal(llmService.getActiveProviderId(), "valid");
});

test("startup accepts an unexpected saved configuration shape", async t => {
  const { llmService } = await load(t, {}, [["reverselab_providers", "{}"]]);
  assert.deepEqual(llmService.getProviders(), []);
});

const fixtureProvider = { id: "fixture", name: "Fixture", baseUrl: "https://fixture.test/v1", apiKey: "synthetic-provider-credential" };
const pref = "reverselab_providers";

test("Windows migrates plaintext, restores protected credentials on restart and preserves unreadable settings", async t => {
  const { llmService, LlmService, values, faults } = await load(t, {}, [[pref, JSON.stringify([fixtureProvider])]], { windows: true });
  const protectedRecord = values.get(pref);
  assert.equal(JSON.parse(protectedRecord).format, "reverselab.dpapi.v1");
  assert.ok(!protectedRecord.includes(fixtureProvider.apiKey));
  assert.equal(llmService.getApiKey(), fixtureProvider.apiKey);
  const reopened = new LlmService();
  faults.read = true;
  await reopened.initializeCredentials();
  assert.equal(reopened.getCredentialIssue(), "locked");
  await assert.rejects(reopened.addProvider({ ...fixtureProvider, id: "another" }));
  assert.equal(values.get(pref), protectedRecord);
  faults.read = false;
  await reopened.initializeCredentials();
  assert.equal(reopened.getCredentialIssue(), null);
  assert.deepEqual(reopened.getActiveProvider(), fixtureProvider);
});

test("browser keeps keys for this session while removing the legacy secret from saved metadata", async t => {
  const { llmService, LlmService, values } = await load(t, {}, [[pref, JSON.stringify([fixtureProvider])]]);
  assert.equal(llmService.getApiKey(), fixtureProvider.apiKey);
  await llmService.initializeCredentials();
  assert.equal(llmService.getApiKey(), fixtureProvider.apiKey);
  assert.ok(!values.get(pref).includes(fixtureProvider.apiKey));
  const reopened = new LlmService();
  await reopened.initializeCredentials();
  assert.equal(reopened.getActiveProviderId(), fixtureProvider.id);
  assert.equal(reopened.getApiKey(), "");
});

test("failed protection leaves old settings intact and a retry completes the migration", async t => {
  const { LlmService, values, faults } = await load(t, {}, [], { windows: true });
  const original = JSON.stringify([fixtureProvider]);
  values.set(pref, original);
  const reopened = new LlmService();
  faults.seal = true;
  await reopened.initializeCredentials();
  assert.equal(reopened.getCredentialIssue(), "migration");
  assert.equal(values.get(pref), original);
  faults.seal = false;
  await reopened.initializeCredentials();
  assert.equal(reopened.getCredentialIssue(), null);
  assert.equal(JSON.parse(values.get(pref)).format, "reverselab.dpapi.v1");
});

test("serialized provider changes preserve concurrent saves and reject unsuccessful edits", async t => {
  const { llmService, LlmService, values, faults } = await load(t, {}, [], { windows: true });
  await Promise.all([llmService.addProvider(fixtureProvider), llmService.addProvider({ ...fixtureProvider, id: "second" })]);
  const initial = values.get(pref);
  faults.write = true;
  await assert.rejects(llmService.setApiKey("replacement"));
  assert.equal(llmService.getApiKey(), fixtureProvider.apiKey);
  assert.equal(values.get(pref), initial);
  faults.write = false;
  const restarted = new LlmService();
  await restarted.initializeCredentials();
  assert.deepEqual(restarted.getProviders().map(p => p.id), ["fixture", "second"]);
  assert.equal(restarted.getActiveProviderId(), "second");
});

test("clearing an unreadable envelope requires explicit recovery and leaves other preferences intact", async t => {
  const damaged = JSON.stringify({ format: "reverselab.dpapi.v1", ciphertext: [-1] });
  const { llmService, values } = await load(t, {}, [[pref, damaged], ["reverselab_model", "fixture-model"]], { windows: true });
  assert.equal(llmService.getCredentialIssue(), "locked");
  assert.equal(values.get(pref), damaged);
  await llmService.clearUnreadableProviders();
  await llmService.addProvider(fixtureProvider);
  assert.equal(llmService.getCredentialIssue(), null);
  assert.equal(values.get("reverselab_model"), "fixture-model");
});

test("an older settings window cannot overwrite credentials saved by another window", async t => {
  const { llmService, LlmService, values } = await load(t, {}, [], { windows: true });
  const second = new LlmService();
  await second.initializeCredentials();
  await llmService.addProvider(fixtureProvider);
  const current = values.get(pref);
  await assert.rejects(second.addProvider({ ...fixtureProvider, id: "stale" }), /其他窗口/);
  assert.equal(values.get(pref), current);
});

test("unavailable local storage allows startup with environment defaults", async t => {
  const { llmService } = await load(t, { VITE_LLM_BASE_URL: "https://fixture.test/v1", VITE_LLM_MODEL: "local" }, [], { denyStorage: true });
  assert.equal(llmService.getBaseUrl(), "https://fixture.test/v1");
  assert.equal(llmService.getModel(), "local");
  assert.equal(llmService.getEvidenceFallbackProviderId(), "");
  assert.equal(llmService.getExecutionFallbackProviderId(), "");
  assert.equal(llmService.getExecutionFallback(), undefined);
});

test("unconfigured installs do not invent a model or send a request", async t => {
  const { llmService, requests, values } = await load(t);
  assert.equal(llmService.getModel(), "");
  assert.equal(values.has("reverselab_model"), false);
  assert.deepEqual(llmService.getProviders(), []);
  assert.equal((await llmService.checkHealth()).ok, false);
  await assert.rejects(llmService.complete([{ role: "user", content: "fixture" }]), /模型 ID/);
  assert.equal(requests.length, 0);
});

test("explicit model configuration is respected without sharing provider credentials", async t => {
  const { llmService, requests } = await load(t, {
    VITE_LLM_BASE_URL: "https://env.example.test/v1", VITE_LLM_MODEL: "env-model", VITE_LLM_API_KEY: "fixture-env-key",
  });
  assert.equal(llmService.getModel(), "env-model");
  assert.equal(llmService.getApiKey(), "fixture-env-key");
  await llmService.addProvider({ id: "local", name: "Local", baseUrl: "http://localhost:1234/v1" });
  assert.equal(llmService.getApiKey(), "");
  await llmService.fetchModels();
  assert.equal(requests.at(-1).headers.Authorization, undefined);
  llmService.setActiveProviderId("env-provider");
  await llmService.fetchModels("local");
  assert.equal(requests.at(-1).headers.Authorization, undefined);
  await llmService.complete([{ role: "user", content: "fixture" }], { provider: { id: "local", name: "Local", baseUrl: "http://localhost:1234/v1" } });
  assert.equal(requests.at(-1).headers.Authorization, "Bearer ");
  assert.ok(!JSON.stringify(requests).includes("fixture-env-key"));
});

test("a saved model takes precedence over build environment configuration", async t => {
  const { llmService } = await load(t, { VITE_LLM_MODEL: "env-model" }, [["reverselab_model", "saved-model"]]);
  assert.equal(llmService.getModel(), "saved-model");
});

test("model catalogs are shared with the composer but isolated by provider, endpoint and credentials", async t => {
  const { llmService, requests, values } = await load(t);
  await llmService.addProvider({ id: "first", name: "First", baseUrl: "https://first.example.test/v1", apiKey: "fixture-key" });
  assert.deepEqual(llmService.getCachedModels(), []);
  await llmService.fetchModels();
  assert.deepEqual(llmService.getCachedModels(), ["fixture-model"]);
  llmService.getCachedModels().push("must-not-mutate-cache");
  assert.deepEqual(llmService.getCachedModels(), ["fixture-model"]);
  await llmService.setModel("fixture-model");
  assert.equal(values.get("reverselab_model"), "fixture-model");
  assert.equal(requests.length, 1, "choosing a cached model does not send a completion");
  await llmService.addProvider({ id: "second", name: "Second", baseUrl: "https://second.example.test/v1" });
  assert.deepEqual(llmService.getCachedModels(), []);
  llmService.setActiveProviderId("first");
  assert.deepEqual(llmService.getCachedModels(), ["fixture-model"]);
  await llmService.setBaseUrl("https://changed.example.test/v1");
  assert.deepEqual(llmService.getCachedModels(), []);
  await llmService.fetchModels();
  await llmService.setApiKey("changed-fixture-key");
  assert.deepEqual(llmService.getCachedModels(), []);
  await llmService.fetchModels();
  await llmService.removeProvider("first");
  await llmService.addProvider({ id: "first", name: "First", baseUrl: "https://changed.example.test/v1", apiKey: "changed-fixture-key" });
  assert.deepEqual(llmService.getCachedModels(), []);
});

test("the dev proxy receives credentials only for its configured provider endpoint", async t => {
  const { llmService, requests, resolveModelUrl } = await load(t, { DEV: true });
  for (const base of ["https://tokenrhythm.studio/v1/", "/api/llm"]) {
    assert.equal(resolveModelUrl(base, "/chat/completions"), "/api/llm/v1/chat/completions");
  }
  for (const baseUrl of ["https://other.example/tokenrhythm.studio", "https://tokenrhythm.studio.example/v1", "https://tokenrhythm.studio:8443/v1", "https://tokenrhythm.studio/private"]) {
    await llmService.addProvider({ id: "custom", name: "Custom", baseUrl, apiKey: "fixture-key" });
    await llmService.fetchModels();
    assert.equal(requests.at(-1).url, baseUrl + "/models");
    assert.equal(requests.at(-1).headers.Authorization, "Bearer fixture-key");
  }
});
test("editing, testing and syncing a different provider preserves the active model across reloads", async t => {
  const initial = [{ id: "first", name: "First", baseUrl: "https://first.example.test/v1" }];
  const { llmService, LlmService, requests } = await load(t, {}, [
    ["reverselab_providers", JSON.stringify(initial)], ["reverselab_model", "old-model"],
  ]);
  const second = { id: "second", name: "Second", baseUrl: "https://second.example.test/v1", apiKey: "fixture-second", model: "second-model" };
  await llmService.addProvider(second, false);
  await llmService.addProvider({ ...second, model: "" }, false);
  assert.equal((await llmService.checkHealth(undefined, second.id)).ok, true);
  assert.equal(requests.at(-1).method, "GET");
  assert.equal(requests.at(-1).url, second.baseUrl + "/models");
  await llmService.addProvider(second, false);
  await llmService.fetchModels(second.id);
  assert.equal((await llmService.checkHealth(undefined, second.id)).ok, true);
  assert.equal(requests.at(-1).url, second.baseUrl + "/chat/completions");
  assert.equal(requests.at(-1).headers.Authorization, "Bearer fixture-second");
  assert.equal(JSON.parse(requests.at(-1).body).model, "second-model");
  const restored = new LlmService();
  await restored.initializeCredentials();
  assert.equal(restored.getActiveProviderId(), "first");
  assert.equal(restored.getModel(), "old-model");
  restored.setActiveProviderId(second.id);
  assert.equal(restored.getModel(), second.model);
  assert.deepEqual(restored.getCachedModels(), ["fixture-model"]);
  await restored.setModel("fixture-model");
  restored.setActiveProviderId("first");
  assert.equal(restored.getModel(), "old-model");
  assert.equal(restored.getModel(second.id), "fixture-model");
});

test("a model catalog response is discarded when the provider credentials changed during sync", async t => {
  const { llmService } = await load(t);
  await llmService.addProvider({ id: "first", name: "First", baseUrl: "https://first.example.test/v1" });
  const inFlight = llmService.fetchModels();
  const update = llmService.setApiKey("changed-fixture-key");
  await update;
  assert.deepEqual(await inFlight, []);
  assert.deepEqual(llmService.getCachedModels(), []);
});

test("evidence fallback requires a saved, explicitly selected alternative and uses its own model", async t => {
  const { llmService, LlmService, requests } = await load(t, { DEV: true });
  const first = { id: "first", name: "First", baseUrl: "https://first.example.test/v1", model: "first-model", apiKey: "fixture-first" };
  const second = { id: "second", name: "Second", baseUrl: "https://second.example.test/tokenrhythm.studio/v1", model: "second-model" };
  await llmService.addProvider(first);
  await llmService.addProvider(second, false);
  assert.equal(llmService.getEvidenceFallbackProviderId(), "");
  assert.throws(() => llmService.setEvidenceFallbackProviderId(first.id));
  assert.throws(() => llmService.setEvidenceFallbackProviderId("missing"));
  llmService.setEvidenceFallbackProviderId(second.id);
  const restored = new LlmService();
  await restored.initializeCredentials();
  assert.equal(restored.getEvidenceFallbackProviderId(), second.id);
  assert.equal(restored.getActiveProviderId(), first.id);
  const messages = [{ role: "user", content: "fixture" }];
  await restored.complete(messages, { providerId: second.id, model: first.model });
  assert.equal(requests.at(-1).url, second.baseUrl + "/chat/completions");
  assert.equal(requests.at(-1).headers.Authorization, "Bearer ");
  assert.equal(JSON.parse(requests.at(-1).body).model, second.model);
  restored.setActiveProviderId(second.id);
  assert.equal(restored.getEvidenceFallbackProviderId(), "");
  restored.setActiveProviderId(first.id);
  assert.equal(restored.getEvidenceFallbackProviderId(), "");
  restored.setEvidenceFallbackProviderId(second.id);
  await restored.removeProvider(second.id);
  assert.equal(restored.getEvidenceFallbackProviderId(), "");
  await assert.rejects(restored.complete(messages, { providerId: second.id }), /不存在/);
  await assert.rejects(restored.complete(messages, { providerId: "" }), /不存在/);
  assert.equal(requests.length, 1);
});

test("failed activation or removal preserves the active provider and both fallback selections", async t => {
  const { llmService, values, faults } = await load(t, {}, [], { windows: true });
  const first = { ...fixtureProvider, id: "first", model: "first-model" };
  const second = { id: "second", name: "Second", baseUrl: "https://second.example.test/v1", model: "second-model", apiKey: "fixture-second" };
  await llmService.addProvider(first);
  await llmService.addProvider(second, false);
  llmService.setEvidenceFallbackProviderId(second.id);
  llmService.setExecutionFallbackProviderId(second.id);
  const snapshot = () => ({
    providers: llmService.getProviders(),
    active: llmService.getActiveProviderId(),
    evidence: llmService.getEvidenceFallbackProviderId(),
    execution: llmService.getExecutionFallback(),
    preferences: [...values],
  });
  const before = snapshot();
  faults.write = true;
  assert.throws(() => llmService.setActiveProviderId(second.id), /Storage disabled/);
  assert.throws(() => llmService.setExecutionFallbackProviderId(""), /Storage disabled/);
  assert.deepEqual(snapshot(), before);
  faults.write = false;
  for (const fault of ["seal", "write"]) {
    faults[fault] = true;
    for (const id of [first.id, second.id]) {
      await assert.rejects(llmService.removeProvider(id));
      assert.deepEqual(snapshot(), before, `failed ${fault} must not change ${id} or its selections`);
    }
    faults[fault] = false;
  }
  await llmService.removeProvider(first.id);
  assert.equal(llmService.getActiveProviderId(), second.id);
  assert.equal(llmService.getApiKey(), second.apiKey);
  assert.equal(llmService.getModel(), second.model);
  assert.equal(llmService.getEvidenceFallbackProviderId(), "");
  assert.equal(llmService.getExecutionFallbackProviderId(), "");
  assert.equal(values.get("reverselab_evidence_fallback_provider"), "");
  assert.equal(values.get("reverselab_execution_fallback_provider"), "");
});

for (const windows of [false, true]) {
  test(`execution fallback keeps provider credentials ${windows ? "protected across restarts" : "in the browser session only"} and clears on activation or removal`, async t => {
    const { llmService, LlmService, values, requests } = await load(t, {}, [], { windows });
    const first = { id: "first", name: "First", baseUrl: "https://first.example.test/v1", model: "first-model", apiKey: "fixture-first" };
    const second = { id: "second", name: "Second", baseUrl: "https://second.example.test/v1", model: "", apiKey: "fixture-second" };
    await llmService.addProvider(first);
    await llmService.addProvider(second, false);
    assert.equal(llmService.getExecutionFallbackProviderId(), "");
    assert.equal(llmService.getExecutionFallback(), undefined);
    assert.throws(() => llmService.setExecutionFallbackProviderId(first.id));
    assert.throws(() => llmService.setExecutionFallbackProviderId("missing"));
    llmService.setExecutionFallbackProviderId(second.id);
    assert.equal(llmService.getExecutionFallbackProviderId(), second.id);
    assert.equal(llmService.getExecutionFallback(), undefined, "backup without model is not dispatched");
    await llmService.addProvider({ ...second, model: "second-model" }, false);
    assert.equal(llmService.getApiKey(), first.apiKey);
    assert.equal(llmService.getExecutionFallback().provider.apiKey, second.apiKey);
    assert.ok(!values.get(pref).includes(first.apiKey));
    assert.ok(!values.get(pref).includes(second.apiKey));
    if (windows) assert.equal(JSON.parse(values.get(pref)).format, "reverselab.dpapi.v1");

    const restored = new LlmService();
    await restored.initializeCredentials();
    assert.equal(restored.getActiveProviderId(), first.id);
    assert.equal(restored.getApiKey(), windows ? first.apiKey : "");
    assert.equal(restored.getExecutionFallbackProviderId(), second.id);
    assert.deepEqual(restored.getExecutionFallback(), {
      model: "second-model",
      provider: { id: second.id, name: second.name, baseUrl: second.baseUrl, apiKey: windows ? second.apiKey : "" },
    });
    await restored.complete([{ role: "user", content: "fixture" }], restored.getExecutionFallback());
    assert.equal(requests.at(-1).url, second.baseUrl + "/chat/completions");
    assert.equal(requests.at(-1).headers.Authorization, `Bearer ${windows ? second.apiKey : ""}`);
    assert.equal(JSON.parse(requests.at(-1).body).model, "second-model");
    restored.setActiveProviderId(second.id);
    assert.equal(restored.getExecutionFallbackProviderId(), "");
    restored.setActiveProviderId(first.id);
    assert.equal(restored.getExecutionFallbackProviderId(), "");
    restored.setExecutionFallbackProviderId(second.id);
    await restored.removeProvider(second.id);
    assert.equal(restored.getExecutionFallbackProviderId(), "");
    assert.equal(restored.getExecutionFallback(), undefined);
    assert.equal(values.get("reverselab_execution_fallback_provider"), "");
  });
}
