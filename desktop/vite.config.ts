import { defineConfig, loadEnv, Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import process from "node:process";
import { execFile, spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { isIP } from "node:net";
import { executionTimeout } from "./src/core/contracts/execution.ts";

const host = process.env.TAURI_DEV_HOST;
const repoRoot = resolve(import.meta.dirname, "..");

function isLoopback(address: string) {
  const ip = address.toLowerCase().replace(/^::ffff:/, "");
  return ip === "::1" || (isIP(ip) === 4 && ip.startsWith("127."));
}

function executePython(args: string[], timeoutMs: number | undefined, res: import("node:http").ServerResponse, complete: (result: { success: boolean; stdout: string; stderr: string; durationMs: number; executionTimeMs: number; stopped: boolean }) => void, input?: string) {
  const limit = executionTimeout(timeoutMs);
  const start = performance.now();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let stopped = false;
  let finished = false;
  let termination: Promise<void> | undefined;
  const child = spawn("python", args, {
    cwd: repoRoot, windowsHide: true, detached: process.platform !== "win32",
    env: { ...process.env, PYTHONIOENCODING: "utf-8" },
  });
  let stdout = "", stderr = "", spawnError = "";
  child.stdout.setEncoding("utf8").on("data", chunk => { stdout += chunk; });
  child.stderr.setEncoding("utf8").on("data", chunk => { stderr += chunk; });
  child.once("error", error => { spawnError = error.message; });
  child.once("close", async (code, signal) => {
    finished = true;
    if (timer !== undefined) clearTimeout(timer);
    await termination;
    if (res.destroyed) return;
    const durationMs = Math.round(performance.now() - start);
    const success = code === 0 && !stopped && !spawnError;
    if (stopped) stderr += "\nExecution cancelled or time budget exhausted";
    if (!success && !stderr) stderr = spawnError || `Python exited with ${signal || code}`;
    complete({ success, stdout, stderr, durationMs, executionTimeMs: durationMs, stopped });
  });
  child.stdin?.on("error", () => { /* Process completion reports stdin failures. */ });
  child.stdin?.end(input);
  const terminate = () => {
    if (stopped || finished) return;
    stopped = true;
    if (timer !== undefined) clearTimeout(timer);
    if (process.platform === "win32" && child.pid) {
      termination = new Promise(resolve => {
        execFile("taskkill", ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true }, () => { child.kill(); resolve(); });
      });
    } else {
      try { if (child.pid) process.kill(-child.pid, "SIGKILL"); } catch { child.kill("SIGKILL"); }
    }
  };
  if (limit !== undefined) {
    const checkDeadline = () => {
      if (finished || stopped) return;
      const remaining = limit - (performance.now() - start);
      if (remaining <= 0) terminate();
      else timer = setTimeout(checkDeadline, Math.min(remaining, 2147483647));
    };
    checkDeadline();
  }
  res.on("close", () => { if (!res.writableEnded) terminate(); });
}

function reverseLabNativePlugin(): Plugin {
  return {
    name: "reverselab-native-backend",
    configureServer(server) {
      // These handlers run before Vite's own host and CORS middleware.
      server.middlewares.use("/api", (req, res, next) => {
        const authority = req.headers.host;
        const scheme = server.config.server.https ? "https" : "http";
        const expectedOrigin = `${scheme}://${authority}`;
        let localHost = false;
        try {
          const url = new URL(expectedOrigin);
          localHost = url.origin === expectedOrigin && (url.hostname === "localhost" || isLoopback(url.hostname.replace(/^\[|\]$/g, "")));
        } catch { /* Reject malformed authorities. */ }
        const origin = req.headers.origin;
        const site = req.headers["sec-fetch-site"];
        if (!localHost || !isLoopback(req.socket.remoteAddress || "") ||
            (origin !== undefined && origin !== expectedOrigin) || (site !== undefined && site !== "same-origin" && site !== "none")) {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Local same-origin requests only" }));
          return;
        }
        if (req.method === "POST" && req.headers["content-type"]?.split(";")[0].trim().toLowerCase() !== "application/json") {
          res.writeHead(415, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Expected application/json" }));
          return;
        }
        next();
      });
      for (const service of ["extensions", "mcp"]) {
        server.middlewares.use(`/api/${service}`, (req, res, next) => {
          if (req.method !== "POST") return next();
          req.setEncoding("utf8");
          let body = "";
          let oversized = false;
          req.on("data", chunk => {
            if (oversized) return;
            body += chunk;
            if (body.length > 192 * 1024 * 1024) { oversized = true; body = ""; res.statusCode = 413; res.end(JSON.stringify({ error: "ZIP 文件超过上传大小限制" })); }
          });
          req.on("end", () => {
            if (oversized || res.destroyed) return;
            res.setHeader("Content-Type", "application/json; charset=utf-8");
            try {
              const { request, timeoutMs } = JSON.parse(body || "{}");
              if (!request || typeof request !== "object" || Array.isArray(request)) throw new Error("Invalid request");
              executePython([resolve(repoRoot, `scripts/misc/desktop_${service}.py`)], timeoutMs, res, result => {
                if (result.stopped) { res.statusCode = 408; res.end(JSON.stringify({ error: { code: "execution-stopped", message: "操作已停止，执行结果未知；请查看当前状态", outcome: "unknown" } })); return; }
                try { const payload = JSON.parse(result.stdout); if (!result.success) res.statusCode = 400; res.end(JSON.stringify(payload)); }
                catch { res.statusCode = 500; res.end(JSON.stringify({ error: result.success ? "扩展服务响应无效" : "扩展服务失败或操作已取消" })); }
              }, JSON.stringify(request));
            } catch (error) { res.statusCode = 400; res.end(JSON.stringify({ error: error instanceof Error ? error.message : "Invalid request" })); }
          });
        });
      }
      for (const endpoint of ["/api/workspace", "/api/system/save-report"]) {
        const legacyReport = endpoint === "/api/system/save-report";
        server.middlewares.use(endpoint, (req, res, next) => {
          if (req.method !== "POST") return next();
          req.setEncoding("utf8");
          let body = "";
          req.on("data", chunk => { body += chunk; if (!legacyReport && body.length > 32 * 1024 * 1024) req.destroy(); });
          req.on("end", () => {
            try {
              const input = JSON.parse(body);
              if (legacyReport) body = JSON.stringify({ action: "legacy-report", root: input.workspaceRoot, report: input });
            } catch { res.statusCode = 400; res.end(JSON.stringify({ error: "Invalid request" })); return; }
            const child = execFile("python", [resolve(repoRoot, "scripts/misc/desktop_workspace.py")], { cwd: repoRoot, timeout: 120000, maxBuffer: 32 * 1024 * 1024, windowsHide: true }, (err, stdout, stderr) => {
              res.setHeader("Content-Type", "application/json; charset=utf-8");
              if (err) res.statusCode = 400;
              try { res.end(JSON.stringify(JSON.parse(stdout))); }
              catch { res.statusCode = 500; res.end(JSON.stringify({ error: stderr || err?.message || "Workspace unavailable" })); }
            });
            child.stdin?.on("error", () => { /* The child callback reports startup and input errors. */ });
            child.stdin?.end(body);
          });
        });
      }
      const serveKnowledge = (args: string[], res: import("node:http").ServerResponse) => {
        execFile(
          "python",
          [resolve(repoRoot, "scripts/misc/desktop_kb.py"), ...args],
          { cwd: repoRoot, timeout: 15000, maxBuffer: 16 * 1024 * 1024, windowsHide: true },
          (err, stdout, stderr) => {
            res.setHeader("Content-Type", "application/json; charset=utf-8");
            try {
              const payload = JSON.parse(stdout);
              if (err) res.statusCode = payload.status || 400;
              res.end(JSON.stringify(payload));
            } catch {
              res.statusCode = 500;
              res.end(JSON.stringify({ error: stderr || err?.message || "Invalid knowledge base response" }));
            }
          },
        );
      };

      server.middlewares.use("/api/kb/techniques", (req, res, next) => {
        if (req.method !== "GET") return next();
        const url = new URL(req.url || "", "http://localhost");
        serveKnowledge(["list", "--track", url.searchParams.get("track") || "both"], res);
      });

      server.middlewares.use("/api/kb/doc", (req, res, next) => {
        if (req.method !== "GET") return next();
        const url = new URL(req.url || "", "http://localhost");
        serveKnowledge(["read", "--path", url.searchParams.get("path") || ""], res);
      });

      // 1. Live Triage endpoint: POST /api/system/triage
      server.middlewares.use("/api/system/triage", (req, res, next) => {
        if (req.method !== "POST") return next();
        req.setEncoding("utf8");
        let body = "";
        req.on("data", (chunk) => (body += chunk));
        req.on("end", () => {
          try {
            const { target, timeoutMs } = JSON.parse(body || "{}");
            if (typeof target !== "string" || !target.trim()) throw new Error("A target is required");
            const script = resolve(repoRoot, "scripts/misc/triage_target.py");
            executePython([script, target], timeoutMs, res,
              ({ success, stdout, stderr }) => {
                res.setHeader("Content-Type", "application/json");
                if (!success) {
                  res.statusCode = 500;
                  res.end(JSON.stringify({ error: stderr }));
                } else {
                  res.end(stdout);
                }
              }
            );
          } catch (e: any) {
            res.statusCode = 400;
            res.end(JSON.stringify({ error: e.message }));
          }
        });
      });

      // 2. Real Diagnostics endpoint: GET /api/system/diagnostics
      server.middlewares.use("/api/system/diagnostics", (req, res, next) => {
        if (req.method !== "GET") return next();
        const pyCode = `
import sys, json, shutil
results = []
results.append({'id': 'diag-py', 'category': 'toolchain', 'name': 'Python 3 逆向运行时', 'status': 'pass', 'detail': f'Python {sys.version.split()[0]} ({sys.executable})'})
for mod, name in [('pefile', 'Pefile PE解析引擎'), ('capstone', 'Capstone 反汇编引擎'), ('frida', 'Frida 动态插桩驱动'), ('yara', 'Yara 威胁特征匹配')]:
    try:
        m = __import__(mod)
        ver = getattr(m, '__version__', 'ready')
        results.append({'id': f'diag-{mod}', 'category': 'toolchain', 'name': name, 'status': 'pass', 'detail': f'{mod} {ver} 已就绪'})
    except Exception:
        results.append({'id': f'diag-{mod}', 'category': 'toolchain', 'name': name, 'status': 'warn', 'detail': f'{mod} 缺失'})
for tool, cat in [('git', 'system'), ('node', 'system'), ('java', 'system'), ('adb', 'toolchain')]:
    loc = shutil.which(tool)
    if loc:
        results.append({'id': f'diag-{tool}', 'category': cat, 'name': f'{tool.upper()} 命令行工具', 'status': 'pass', 'detail': loc})
    else:
        results.append({'id': f'diag-{tool}', 'category': cat, 'name': f'{tool.upper()} 命令行工具', 'status': 'warn', 'detail': '未安装或不在 PATH'})
print(json.dumps(results))
`;
        execFile("python", ["-c", pyCode], { cwd: repoRoot, timeout: 8000 }, (err, stdout, stderr) => {
          res.setHeader("Content-Type", "application/json");
          if (err) {
            res.statusCode = 500;
            res.end(JSON.stringify({ error: stderr || err.message }));
          } else {
            res.end(stdout);
          }
        });
      });

      // 3. Real Script Execution endpoint: POST /api/system/exec-python
      server.middlewares.use("/api/system/exec-python", (req, res, next) => {
        if (req.method !== "POST") return next();
        req.setEncoding("utf8");
        let body = "";
        req.on("data", (chunk) => (body += chunk));
        req.on("end", () => {
          try {
            const { script, timeoutMs } = JSON.parse(body || "{}");
            if (typeof script !== "string" || !script.trim()) throw new Error("A Python script is required");
            executePython(["-c", script], timeoutMs, res, result => {
              res.setHeader("Content-Type", "application/json");
              res.end(JSON.stringify(result));
            });
          } catch (e: any) {
            res.statusCode = 400;
            res.end(JSON.stringify({ error: e.message }));
          }
        });
      });

      // 4. Real Knowledge Base document reading: GET /api/system/kb
      server.middlewares.use("/api/system/kb", (req, res, next) => {
        if (req.method !== "GET") return next();
        const urlObj = new URL(req.url || "", "http://localhost:1420");
        const relPath = urlObj.searchParams.get("path");
        res.setHeader("Content-Type", "application/json");
        if (relPath) {
          serveKnowledge(["read", "--path", relPath], res);
        } else {
          const boards = ["pe-reverse", "apk-reverse", "ctf-website", "general"];
          const list = boards.map((b) => ({
            board: b,
            attackNetwork: `kb/${b}/techniques/attack-network.md`,
            exists: existsSync(resolve(repoRoot, `kb/${b}/techniques/attack-network.md`)),
          }));
          res.end(JSON.stringify({ list }));
        }
      });

      // 6. Autonomous Headless Harness Execution endpoint: POST /api/harness/run
      server.middlewares.use("/api/harness/run", (req, res, next) => {
        if (req.method !== "POST") return next();
        req.setEncoding("utf8");
        let body = "";
        req.on("data", (chunk) => (body += chunk));
        req.on("end", () => {
          try {
            const { target, prompt, model } = JSON.parse(body || "{}");
            const script = resolve(repoRoot, "scripts/misc/run_harness.py");
            const args = [
              script,
              "--target",
              target || "target.bin",
              "--prompt",
              prompt || "深度静态排查与反调试/注册表行为分析",
              "--output-json",
            ];
            if (model) {
              args.push("--model", model);
            }
            execFile("python", args, { cwd: repoRoot, timeout: 60000 }, (err, stdout, stderr) => {
              res.setHeader("Content-Type", "application/json");
              if (err && !stdout) {
                res.statusCode = 500;
                res.end(JSON.stringify({ error: stderr || err.message }));
              } else {
                try {
                  const jsonStr = stdout.slice(stdout.indexOf("{"));
                  res.end(jsonStr);
                } catch {
                  res.end(stdout);
                }
              }
            });
          } catch (e: any) {
            res.statusCode = 400;
            res.end(JSON.stringify({ error: e.message }));
          }
        });
      });
    },
  };
}

// https://vite.dev/config/
export default defineConfig(({ command, mode }) => ({
  // Production builds may include the public diagnostics DSN. Model settings
  // (including private credentials from .env.local) belong to the local install.
  envPrefix: command === "build" ? [] : "VITE_",
  define: command === "build" ? {
    "import.meta.env.VITE_SENTRY_DSN": JSON.stringify(loadEnv(mode, import.meta.dirname, "VITE_SENTRY_DSN").VITE_SENTRY_DSN || ""),
  } : undefined,
  plugins: [react(), tailwindcss(), reverseLabNativePlugin()],
  preview: { proxy: {} },

  // Vite options tailored for Tauri development and only applied in `tauri dev` or `tauri build`
  //
  // 1. prevent Vite from obscuring rust errors
  clearScreen: false,
  // 2. tauri expects a fixed port, fail if that port is not available
  server: {
    port: 1420,
    strictPort: true,
    host: host || false,
    hmr: host
      ? {
          protocol: "ws",
          host,
          port: 1421,
        }
      : undefined,
    proxy: {
      "^/api/llm(?:/|$)": {
        target: "https://tokenrhythm.studio",
        changeOrigin: true,
        secure: true,
        rewrite: (path) => path.replace(/^\/api\/llm/, ""),
        configure: (proxy) => {
          proxy.on("proxyReq", (proxyReq) => {
            // Strip origin and referer headers to prevent TokenRhythm CSRF_INVALID rejection
            proxyReq.removeHeader("origin");
            proxyReq.removeHeader("referer");
          });
        },
      },
    },
    watch: {
      // 3. tell Vite to ignore watching `src-tauri`
      ignored: ["**/src-tauri/**"],
    },
  },
}));
