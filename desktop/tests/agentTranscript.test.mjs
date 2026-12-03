import assert from "node:assert/strict";
import test from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";

test("stopped transcripts preserve partial text and distinguish sources and verification outcomes", async t => {
  const messages = [
    { id: "system", role: "system", content: "System notice" },
    { id: "partial", role: "assistant", content: "Proposed count: 3" },
    { id: "evaluated", role: "assistant", content: "Earlier output", deliverables: {
      goalVerification: { status: "failed", assertions: [] }, executionOutput: { success: true, stdout: "observed" },
    } },
    { id: "legacy", role: "assistant", content: "Older output", deliverables: { goalVerification: { status: "verified" } } },
  ].map(message => ({ timestamp: 1, isRunning: false, ...message }));
  const stateId = "\0fixture:transcript-state";
  const vite = await createServer({
    configFile: false,
    server: { middlewareMode: true, hmr: false, ws: false, watch: null },
    optimizeDeps: { noDiscovery: true },
    plugins: [{ name: "fixture-transcript-state", enforce: "pre",
      resolveId(id) { if (id === "../../state") return stateId; },
      load(id) { if (id === stateId) return `export const useHarness = () => (${JSON.stringify({ messages, isRunning: false })});`; },
    }],
  });
  t.after(() => vite.close());
  const { AgentChatView } = await vite.ssrLoadModule("/src/views/chat/AgentChatView.tsx");
  const html = renderToStaticMarkup(createElement(AgentChatView));
  assert.match(html, /<span>系统<\/span>/);
  assert.equal(html.split("Agent 输出 · 未核验").length - 1, 1);
  assert.match(html, /Proposed count: 3/);
  assert.match(html, /目标核验<\/h3><span data-status="failed">未通过/);
  assert.match(html, /目标核验<\/h3><span data-status="healthy">已通过/);
  assert.match(html, /执行输出<span data-status="healthy">成功/);
  assert.doesNotMatch(html, /正在运行|loading-spinner|最新进展/);
});
