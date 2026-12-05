# Changelog

[简体中文](CHANGELOG.zh-CN.md)

Notable changes to Open ReverseLab.

## [2.0.0-beta5] - 2026-12-05

- Goals can use an explicitly selected backup model provider, with separate credentials and per-provider Retry-After cooldowns. Thanks to zooqueen for #32.
- Model-blocked Goals can continue from a persisted planning or verification boundary using current model settings. Successful tools and completed peer branches are not replayed; persistence, cancellation, and accumulated budgets guard continuation (#29).
- Knowledge-bound actions check method prerequisites, conditions, evidence states, and discovered tools before dispatch. Observations retain provenance and conflicts; version-bound successful outputs can be reused without repeating tools (#24).
- Knowledge schema metadata and website indexes use the validated v1 package contract. Legacy Markdown/index migration remains covered separately from synthetic cross-domain and defense-composition regressions.
- Added regression coverage for per-probe exit codes, output assertions, argument overrides, large output, and normalized markers (#33).

### Validation scope

- Automated regression tests use synthetic targets and model/tool adapters. Live provider behavior, BLA/REA benchmarks, and installed-version upgrade acceptance are separate evaluations.
- The new provider and continuation controls have not completed interactive browser acceptance because the test browser's visible viewport was unavailable.

## [2.0.0-beta4] - 2026-12-03

- Windows encrypts model keys and proxy passwords with the current user's DPAPI and migrates older settings on startup.
- Closing the window saves work across open workspaces and stops active tasks. Goal history retains partial observations and usage when a run stops. Reports display the recorded verification status.
- The model connection test validates the answer and can be cancelled. Loopback endpoints receive up to 60 seconds for cold starts.
- The Windows packager verifies the installer contents and signed release version before generating updater metadata.
- Tool readiness probes can specify accepted exit codes, required or forbidden output, and a probe-specific argument list. Thanks to fengye102 for the contribution in #33.

## [2.0.0-beta3] - 2026-11-26

### Desktop

- Planning and verification now wait and retry after temporary model connection failures. Reconnection retains the Goal and completed tool evidence, replaces incomplete responses, respects provider retry intervals and explicit budgets, and remains cancellable.
- Switch provider profiles from the Goal composer. Each profile keeps its own models and catalog while configuring, testing, and switching.
- Review saved observations from a blocked Goal through an explicitly selected alternative.
- The canvas groups steps by tool session and keeps dependency order when a session is re-entered.
- Target discovery inventories nested samples and stops when a target is missing or empty.
- The workspace and settings headers now support native window dragging.

### MCP server and analysis scripts

- Added tool profiles (`legacy`, `common`, `ctf`, `pe`, `apk`, `general`) with `--profile-report` and `--list-tools`. `legacy` remains the default and is unchanged; track and knowledge tools stay in every profile.
- Added a shared result envelope (`reverselab.envelope.v1`) with findings, coverage, unknowns, and structured errors. A missing external tool returns `missing_engine` instead of an empty result.
- Added native .NET, PCAP, and WebAssembly adapters through ilspycmd, tshark, and WABT, and an IDAPython static-analysis adapter. `static_headless_analyze` prefers IDA and falls back to Ghidra.
- Partial results are kept when an analyzer times out. Ghidra runs are isolated and validate the target SHA-256; IDA summaries publish only after parent validation. Default workups no longer overwrite existing output, and `--strict-tools` enforces optional tools.
- `docs/capability-matrix.md` is generated from the operation registry. Added `verify_engines.py` and `tools/bin` wrappers; `lab_healthcheck.py` reports profiles and optional tool availability.

### Validation scope

- Regression tests cover model reconnection, provider profile switching, canvas sessions, evidence review, MCP profiles, format fallbacks, analyzer failures, and the static-analysis backend policy.
- Replacement of an installed beta1 or beta2 by this version has not been validated. BLA/REA evaluation is outside this release's validation scope.

## [2.0.0-beta2] - 2026-11-15

- Fixed creation and opening of empty workspaces in the installed app. A native response with no saved history no longer falls through to a browser endpoint and produces an HTML/JSON parse error.
- Added the official knowledge repository to extension Sources. Browse and install it from the app; existing profiles receive the source address, and removing it is remembered. Knowledge content remains a separate download.
- Added direct model selection in the Goal composer for providers with a model catalog. Selection is shared with Settings and retained after restart; the provider button still opens configuration.
- Aligned the target label and input text and refined the model controls in light and dark themes.

## [2.0.0-beta1] - 2026-11-15

### Desktop and extension distribution

- Windows x64 installer and portable ZIP contain the desktop runtime without bundled knowledge articles or MCP server sources. Python 3.11+, WebView2, and external analysis tools remain separate dependencies.
- Official knowledge is maintained in [open-reverselab-knowledge](https://github.com/LING71671/open-reverselab-knowledge). Import it from the application's Extensions page; the main repository links its source through the `kb` submodule.
- Extension protocol v1 supports knowledge packs and MCP descriptors imported from GitHub repositories, catalogs, local folders, or ZIP files. Packs can be enabled, disabled, removed, and exported; MCP connections support stdio and Streamable HTTP.
- Multiple knowledge packs retain separate installation identities, document and method references, and attack/defense networks. GitHub installations support update checks. Running Goals keep their pinned content versions; selected-network exports include referenced documents and methods.
- Added bilingual extension authoring documentation and a reusable creation skill.

### Execution and usability

- Both strategies exchange tool evidence during execution. New peer evidence can reopen a blocked branch, while repeated observations do not restart an unchanged route. Verification and action reuse track the measured target content version.
- Goal and ready-action concurrency remain unlimited by default, with optional time and token budgets. Running Goals accept revised requirements while retaining their history and evidence.
- Per-workspace and per-Goal drafts, selected strategies, and selected tasks survive navigation and reload. Improved long Chinese titles, keyboard operation, composition handling, responsive layout, canvas expansion, and cursor stability.
- Health reporting follows the responsible failure across Goal, Agent, model, tool, knowledge, and storage layers. Optional local performance warnings and Sentry diagnostics remain off by default.
- Proxy configuration and connection checks use consistent validation and failure reporting. Application updates recognize installed editions without a bundled knowledge directory, isolate download retries, and verify signed download contents and versions.

### Validation scope

- Regression checks cover execution and evidence handoffs, workspace persistence, proxy routing, update states and signed downloads, and diagnostics. Browser checks cover drafts, concurrent local SHA256 Goals, health views, themes, resizing, and keyboard use.
- Full replacement and restart between installed desktop versions has not yet been validated. BLA/REA evaluation is outside this release's validation scope.

## [2.0.0-beta.1] - 2026-11-13 (withdrawn)

Withdrawn on 2026-11-14 while desktop and knowledge-base distribution were separated. Superseded by `v2.0.0-beta1`.

### Desktop and Agent execution

- Windows x64 desktop installer and portable ZIP, with a live flow canvas, readable analysis progress, expandable evidence, and full-page Settings.
- Independent red and blue strategies. Both can plan multiple actions, run independent work concurrently, exchange evidence across branches, and verify the combined Goal.
- Generated action DAGs with dependency validation, parallel execution, joins, cancellation, and recorded input bindings. The canvas uses actual dependencies and evidence links.
- Concurrent Goals and ready actions without a default count cap. Time and token budgets are optional. Running Goals accept revised requirements while retaining their identity, history, and evidence.
- Independent verification separates process success from Goal completion. Failed routes, repeated actions, and missing evidence feed into further planning.
- Triage and Python execution have no default timeout or 4 MiB output cutoff. Configured remaining time budgets propagate to execution; stopping or expiry terminates the Python process tree.
- Workspaces retain samples, original and working copies, Goals, reports, and observation scripts. Background execution remains bound to its originating workspace.

### Configuration and knowledge

- Model selection uses saved configuration or an explicit environment model ID. Provider credentials stay associated with their configured provider.
- Native streaming model transport and independent model/Python proxy routing, with proxy pools, connection checks, cancellation, and failure classification.
- Separate `kb/red/`, `kb/blue/`, and `kb/shared/` collections, attack and defense networks, related-document navigation, and indexed knowledge access.
- Optional sustained performance warnings and optional Sentry diagnostics, both off by default. Diagnostics sanitize errors and timings, exclude restored history, and cancel in-flight submissions when disabled.
- Stable and Beta update channels use actual GitHub Release assets and SemVer ordering. Installer updates verify the package signature and wait for all workspaces' tasks and writes.
- English and Chinese architecture, Agent runtime, workspace, network, diagnostic, update, development, and error-code guides.
- Project-owned code uses Apache-2.0. Third-party components retain their original licenses; earlier published versions retain their original terms.

### Fixes and validation scope

- Improved canvas layout, expansion stability, cursor behavior, viewport following, and transitions; raw plans and scripts are available in details instead of filling the transcript.
- Regression coverage includes Goal revisions and isolation, DAG dependencies and cancellation, evidence provenance, update-channel selection, proxy behavior, diagnostics, and workspace persistence.
- Windows process cancellation and large-output handling were checked with real subprocesses. Synthetic model and release records cover orchestration and update state transitions.
- This beta targets Windows x64 and requires Python 3.11+ and WebView2. External analysis tools are installed separately. User task evaluation and full installed-version upgrade acceptance remain separate from the regression checks. BLA/REA evaluation is not included in this release's validation.

## [2.0.0] - 2026-11-13 (withdrawn)

### Added

- Windows x64 desktop with independent red/blue strategies, parallel both branches, target-bound Goals, a queue, workspaces, and original/working sample copies.
- Live flow canvas, execution evidence, verification, repeat detection, error codes, and health monitoring. This withdrawn revision used time-bounded Python observations.
- Application updates with optional daily checks, release notes, skipped versions, download progress, and signature/version checks. Installation waited for all workspace tasks and persistence, with single-instance protection.
- Windows installer, portable ZIP, signatures, and update manifest. This revision did not include Authenticode signing.

### Changed

- Unified light/dark desktop and website styling, typography, spacing, controls, and transitions, with retained drafts, filters, and reading positions.
- Website desktop screenshots, bilingual installation/update instructions, tool search, and removal of obsolete counts and development links.
- Reworked README and product/developer documentation, with Agent, workspace, health, release, and update contracts. Knowledge documents used domain organization and `track`/`defends` relationships.
- Fixed indexed article links, standardized website builds on pnpm, and retained migration entries for old documentation pages.

### Scope

The binary target was Windows x64. Python and external reverse-engineering tools were separate dependencies. Model-assisted analysis sent context and evidence to the configured endpoint. BLA/REA acceptance and native debugger adapters remained outstanding.

## [Unreleased]

### Fixed — review feedback on profiles, adapters, and static analysis

- `fix(mcp)`：各 profile 可查询当前轨道状态。修改服务轨道属于完整工具集，尚未分类的新工具只出现在 `legacy`。
- `fix(pcap)`：协议层级统计应用 `display_filter`；超时与 `capinfos` 失败返回结构化 / 部分结果。
- `fix(dotnet)`：解析前校验数据目录数量与可选头边界；`ilspycmd` 超时返回可重试信封。
- `fix(static)`：Ghidra/IDA 摘要按运行隔离并以目标 SHA256 校验；失败或超时的 IDA 运行不再发布摘要；默认 workup 不覆盖已有项目。
- `fix(check)`：`--strict-tools` 真正要求全部注册工具；探针清理有超时和后备终止；语法扫描重新排除嵌套依赖目录。

### Added — tool profiles, native format fallbacks, and IDA-first static analysis

- `feat(mcp)`：新增操作注册表与工具 profile（`legacy` / `common` / `ctf` / `pe` / `apk` /
  `general`），通过 `REVERSELAB_PROFILE` 或 `--profile` 选择；`legacy` 保持旧目录不变。
  新增 `--profile-report` 与 `--list-tools` 用于离线查看。
- `feat(mcp)`：新增统一结果信封（`reverselab.envelope.v1`）：`findings` / `coverage` /
  `unknowns` / 结构化 `error`。
- `feat(fallback)`：新增原生 `.NET`（`dotnet_metadata` 无依赖解析 CLI 元数据，
  `dotnet_list_types` / `dotnet_decompile_type` 走 ilspycmd）、PCAP（`pcap_summary` /
  `pcap_extract_http` 走 tshark）、WASM（`wasm_info` 走 WABT）工具。
- `feat(static)`：新增 IDAPython 适配器与 `static_headless_analyze`，默认 IDA 优先、
  失败回退 Ghidra；新增统一的 `static_summary_*` 读取接口，保留 `ghidra_summary_*`
  兼容名。IDA 使用独立数据库目录，不覆盖原样本。
- `feat(scripts)`：新增 `scripts/misc/gen_capability_matrix.py`（生成
  `docs/capability-matrix.md`）、`scripts/misc/install_engines.ps1` 与
  `scripts/misc/verify_engines.py`；`lab_healthcheck.py` 输出 profile 与可选工具摘要。
- `docs`：新增 `docs/static-analysis-backends.md`。
- `fix(healthcheck)`：`lab_healthcheck.py` 仅对源码目录做 Python 语法检查，忽略
  `tmp/`、`runs/`、`exports/`、`cases/` 等工作区产物，避免本地案例被误报为发布失败。
- `test(mcp)`：新增 `tests/test_reverselab_registry.py`、`test_reverselab_fallbacks.py`
  与 `test_static_analysis.py`。
- `feat(cli)`：新增 `tools/bin/verify_engines`、`capability_matrix` wrapper；
  `tools/ai-tool-registry.json` 增加 tshark/ilspycmd/WABT 条目（标记 `optional`），
  `ai_toolcheck.py` 对可选工具记 SKIPPED/WARN 而非 FAIL，并固定子进程输出为 UTF-8。

## [1.2.1] - 2026-09-07

A single `v1.2.1` release tag. Documentation and branding changes did not alter platform artifacts or require reinstalling the toolchain.

### Changed

- Redesigned the README with a centered introduction, Docs/Discord/DeepWiki/License/Sponsor badges, project purpose, audience guidance, and separate human/AI-agent quick starts with collapsible commands.
- Added the Sponsored by Sentry placement and light/dark wordmarks, a dedicated Sponsors section, and links to `SPONSORS.md`.
- Used the “180+ articles” knowledge-base description and linked the generated documentation site as the catalog reference.
- Added `assets/sponsors/sentry-wordmark-light.svg` and `sentry-wordmark-dark.svg`.
- Made Chinese the README default for that revision, moved English to `README.en.md`, removed the then-redundant `README.zh.md`, and added language links.
- Replaced sponsor Markdown tables with full-width HTML tables and logos. Updated the public sponsor contact to **belloshehubz@gmail.com**.

### Fixed

- Checked README references against tracked entry points, contribution documents, code of conduct, and sponsor files.

## [1.2.0] - 2026-09-06

A single `v1.2.0` tag with no platform-specific artifact differences.

### Added

- VitePress documentation on Cloudflare Pages, tool pages, FAQ, custom 404, social preview images, and automated `deploy-site.yml` deployment.
- Cross-platform social-preview generation with committed PNG output; board badges used color dots.
- VMP virtualization/devirtualization coverage, a license/keygen section with 10 categories and 31 articles, and reverse-skills workflows.
- English-default and separate Chinese README versions for that revision; DeepWiki badge, Sentry acknowledgments, Contributor Covenant, and the then-current noncommercial statement.
- The local `env.md` environment-snapshot protocol and 22 gradient themes.
- Replaced the QQ group link with Discord, repaired links, restored the upstream JSHookLocal reference, and added platform-aware installation prompts.

### Fixed

- Set `PYTHONIOENCODING=utf-8` and UTF-8 output for `ai_context` and `ai_toolcheck` to repair CJK JSON output.
- Returned POSIX-style paths from `kb_router` and repaired POSIX command fallback.
- Increased tool-check failure details to 1,500 characters.
- Addressed Windows first-run issue #13 and ignored local `.reasonix` data and generated preview files.

### Notes

The English website was still in progress and was not included in that release.

## [1.1.0] - 2026-07-08

Platform tags: `v1.1.0-macos-linux` for the POSIX core and `v1.1.0-windows` for the Windows toolchain.

### Added

- `START_HERE.sh`, `scripts/misc/bootstrap.sh`, and extensionless POSIX `ai_context`, `ai_tool`, `ai_finding`, and `ai_toolcheck` wrappers.
- Platform-aware registry paths, `.bat/.cmd` fallbacks, current-interpreter fallback, and MCP routing for Ghidra, Rizin, adb, and CTF tools.
- Cross-platform quick-start documentation and explicit handling of Windows-only tools.

### Release notes

- **macOS/Linux:** run `./START_HERE.sh`, then `./scripts/misc/bootstrap.sh`, and add `tools/bin` and `tools/ctf-website/bin` to PATH. The release focused on Python/MCP, wrappers, and installed native CLI tools.
- **Windows:** use `START_HERE.bat`, `scripts/misc/bootstrap.ps1`, and `scripts/misc/install_tools.ps1` for the full GUI/PE toolchain.

## [1.0.0] - 2026-06-25

### Initial public release

- 197 technical articles across Web/CTF, APK, PE, General, and Windows. Articles linked scenarios, signals, methods, paths, and MCP tools.
- Four Mermaid attack-network maps and a Web/CTF checklist covering test matrices and evidence collection.
- More than 100 MCP tools for Web/CTF, Android, PE/Windows, general analysis, and sample operations.
- CTF and sample-analysis workflows, including discovery, static/dynamic analysis, verification, reporting, IOC/rule generation, and patch workflows.
- Release checks for publication privacy, environment health, tool availability, knowledge documents, and pytest.
- Folder conventions for local artifacts, five-board routing, and the AI context chain `CLAUDE.md → AGENTS.md → AI-USAGE.md → boards/<board>/AI-USAGE.md`.
- Publication rules, contribution guidance, security policy, and the GPL-3.0-only license used by that initial version.
