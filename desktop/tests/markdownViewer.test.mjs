import assert from "node:assert/strict";
import test from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";

test("reading Markdown does not request embedded images", async t => {
  const vite = await createServer({
    configFile: false,
    server: { middlewareMode: true, hmr: false, ws: false, watch: null },
    optimizeDeps: { noDiscovery: true },
  });
  t.after(() => vite.close());
  const { MarkdownViewer } = await vite.ssrLoadModule("/src/views/kb/MarkdownViewer.tsx");
  const content = "![Diagram](https://images.example.test/diagram.png)\n\n[Read more](https://example.test/)";
  for (const docPath of [undefined, "general/notes.md"]) {
    const html = renderToStaticMarkup(createElement(MarkdownViewer, { content, docPath }));
    assert.doesNotMatch(html, /<img\b|images\.example\.test/);
    assert.match(html, /<button[^>]*>加载图片 · Diagram<\/button>/);
    assert.match(html, /<a href="https:\/\/example\.test\/"/);
  }
});
