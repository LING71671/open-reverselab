# 更新日志

[English](CHANGELOG.md)

Open ReverseLab 的主要版本变更。

## [2.0.0-beta5] - 2026-12-05

- Goal 可使用显式选择的备用模型提供商，各自使用独立凭据并遵守各自的 Retry-After 等待时间。感谢 zooqueen 在 #32 中的贡献。
- 模型故障阻塞的 Goal 可从持久化的规划或核验边界继续，使用当前模型设置，不重放已成功的工具或已完成的另一方分支；保存、取消和累计预算共同约束续跑（#29）。
- 绑定知识方法的动作在发送前检查前置条件、证据状态和实际发现的工具。观察保留来源与冲突，绑定目标内容版本的成功输出可直接复用，避免重复调用（#24）。
- 知识 Schema 元数据与官网索引使用验证后的 v1 包契约；旧 Markdown/索引迁移、合成跨域示例和防御组合分别回归验证。
- 补齐工具探针退出码、输出断言、参数覆盖、大输出与归一化标记的回归覆盖（#33）。

### 验证范围

- 自动化回归使用合成目标及模型/工具适配器；真实提供商行为、BLA/REA 基准与已安装版本间升级验收属于独立评估。
- 新增备用提供商与继续控件尚未完成浏览器交互验收，因为测试浏览器的可见视口不可用。

## [2.0.0-beta4] - 2026-12-03

- Windows 使用当前用户的 DPAPI 加密模型密钥和代理密码，启动时迁移旧配置。
- 关闭窗口时保存已打开的工作区并停止运行中的任务。Goal 历史保留停止前的部分观察和用量，报告明确显示核验状态。
- 模型连接测试会检查回复内容并支持取消。本机回环端点最多等待 60 秒，给首次加载留出时间。
- Windows 发布打包器在生成更新元数据前验证安装包内容和签名绑定的版本。
- 工具自检支持指定允许的退出码、必须出现或禁止出现的输出，以及独立的探测参数。感谢 fengye102 在 #33 中提供的贡献。

## [2.0.0-beta3] - 2026-11-26

### 桌面端

- 分析与核验遇到临时模型连接故障时等待重连并重试，保留 Goal 和已有工具证据，重新生成未完成的响应。重试遵循提供商等待时间和显式预算，可随时停止。
- 支持在 Goal 输入区切换供应商配置。配置、测试和切换时，各配置的模型与目录相互独立。
- 阻塞的 Goal 可通过显式选择的备选方案查看已保存的观察记录。
- 画布按工具会话分组步骤，重新进入会话时保持依赖顺序。
- 目标发现会清点嵌套样本，遇到缺失或空目标时停止。
- 工作区与设置页的标题栏支持原生窗口拖动。

### MCP 服务与分析脚本

- 新增工具配置（`legacy`、`common`、`ctf`、`pe`、`apk`、`general`），支持 `--profile-report` 与 `--list-tools`。`legacy` 仍为默认且行为不变；路线与知识类工具保留在所有配置中。
- 新增统一结果封装（`reverselab.envelope.v1`），包含发现、覆盖范围、未知项和结构化错误。缺少外部工具时返回 `missing_engine`，不再返回空结果。
- 新增 .NET、PCAP 与 WebAssembly 原生适配器（通过 ilspycmd、tshark 与 WABT），以及 IDAPython 静态分析适配器。`static_headless_analyze` 优先使用 IDA，不可用时回退到 Ghidra。
- 分析器超时时保留已得的部分结果。Ghidra 运行相互隔离并校验目标 SHA-256；IDA 摘要仅在父级校验通过后发布。默认完整分析不再覆盖已有输出，`--strict-tools` 会强制检查可选工具。
- `docs/capability-matrix.md` 由操作注册表生成。新增 `verify_engines.py` 与 `tools/bin` 包装脚本；`lab_healthcheck.py` 报告配置与可选工具的可用性。

### 验证范围

- 回归测试覆盖模型重连、供应商配置切换、画布会话、证据查看、MCP 配置、格式回退、分析器失败与静态分析后端策略。
- 尚未验证已安装的 beta1 或 beta2 替换为本版本的过程。BLA/REA 评测不在本版本的验证范围内。

## [2.0.0-beta2] - 2026-11-15

- 修复安装版新建与打开空工作区时的报错。原生接口返回“尚无历史”后，不再误请求浏览器接口并产生 HTML/JSON 解析错误。
- 在扩展“市场源”中预置官方知识库，可直接浏览并安装；已有配置会补充该入口，移除后保留用户选择。知识内容仍单独下载。
- 支持在 Goal 输入区直接选择供应商提供的模型。选择同步到设置并在重启后保留；点击供应商名称仍可打开配置。
- 对齐目标标签与输入文字，调整亮色和深色主题下的模型控件。

## [2.0.0-beta1] - 2026-11-15

### 桌面与扩展独立分发

- Windows x64 安装包与便携 ZIP 只包含桌面运行时，不内置知识文档或 MCP 服务源码。Python 3.11+、WebView2 与外部分析工具仍需单独安装。
- 官方知识库在 [open-reverselab-knowledge](https://github.com/LING71671/open-reverselab-knowledge) 独立维护，可从应用“扩展”页面导入；主仓库通过 `kb` 子模块关联知识源码。
- 扩展协议 v1 支持从 GitHub 仓库、目录清单、本地文件夹和 ZIP 导入知识包与 MCP 描述包。知识包支持启停、移除和导出；MCP 连接支持 stdio 与 Streamable HTTP。
- 多个知识包分别保留安装标识、文档与方法引用、攻击网和防御网。GitHub 安装支持检查更新，运行中的 Goal 固定所用内容版本；按网络导出会包含引用的方法与文档。
- 增加中英文扩展创建说明与可复用的创建 skill。

### 执行与操作体验

- both 两方在执行中交换工具证据。另一方的新证据可重新激活阻塞分支，重复观察不会重新启动未变化的路线；核验与动作复用关联已测得的目标内容版本。
- Goal 与就绪动作默认不设并发数量上限，时间和 Token 预算可选。运行中补充要求保留原有历史与证据。
- 按工作区和 Goal 保存草稿、策略与任务选择，切换页面或刷新后可恢复。改善中文长标题、键盘操作、输入法处理、窄屏布局、画板展开和鼠标样式稳定性。
- 健康状态沿 Goal、Agent、模型、工具、知识库和存储追踪实际故障来源。本地性能异常提醒与 Sentry 诊断仍分别可选，默认关闭。
- 代理配置与连接检查使用一致的校验与失败提示。应用更新能识别不含知识库目录的安装版，隔离下载重试进度，并校验下载内容及版本签名。

### 验证范围

- 回归检查覆盖执行与证据交接、工作区持久化、代理路由、更新状态与签名下载，以及诊断逻辑。浏览器检查覆盖草稿、并行本地 SHA256 Goal、健康页面、主题、窗口调整和键盘操作。
- 已安装桌面版本之间的完整替换与重启尚未验证。本版验证范围不包含 BLA/REA 评测。

## [2.0.0-beta.1] - 2026-11-13（已撤下）

2026-11-14 撤下桌面包，调整为桌面端与知识库独立分发。现由 `v2.0.0-beta1` 替代。

### 桌面与 Agent 执行

- Windows x64 桌面安装包与便携 ZIP，提供实时流程画板、可读分析进展、可展开证据和整页设置。
- red 与 blue 独立维护策略。both 两方可规划多个动作、并行执行独立工作、跨分支交换证据，并核验完整 Goal。
- 动态生成动作 DAG，支持依赖校验、并行、汇合、取消和输入绑定记录；画板展示真实依赖与证据连线。
- Goal 与就绪动作默认不设并发数量上限，时间和 Token 预算可选。运行中可补充要求，保留同一 Goal 的身份、历史与证据。
- 独立核验区分进程成功和目标完成，失败路线、重复动作和证据缺口参与后续规划。
- 初筛与 Python 执行不再附加默认超时或 4 MiB 输出截断；显式剩余预算传到执行层，停止或到期时终止 Python 子进程树。
- 工作区保留样本、原件与工作副本、Goal、报告和观察脚本，后台运行始终绑定原工作区。

### 配置与知识库

- 模型使用已保存配置或明确设置的环境变量 ID；提供商凭据与对应提供商配置关联。
- 原生流式模型传输，模型与 Python 独立代理路由，支持代理池、连接检查、取消和错误分类。
- 知识库分为 `kb/red/`、`kb/blue/`、`kb/shared/`，提供攻击网、防御网、关联阅读和索引检索。
- 持续性能异常提醒与 Sentry 诊断分别可选，均默认关闭。诊断对错误和耗时脱敏，不补传历史，关闭会取消在途发送。
- “稳定版”和“测试版”更新渠道使用实际 GitHub Release 资产及 SemVer 比较；安装更新核对包签名，等待所有工作区任务结束并完成保存。
- 补齐中英文架构、Agent 运行机制、工作区、网络、诊断、更新、开发及错误码文档。
- 项目自有代码采用 Apache-2.0，第三方组件保留原许可证，已发布旧版本保留当时许可条款。

### 修复与验证范围

- 改善画板布局、卡片展开稳定性、鼠标样式、视口跟随与过渡；原始计划和脚本移到详情中阅读。
- 回归覆盖 Goal 修订与隔离、DAG 依赖与取消、证据来源、更新渠道选择、代理、诊断和工作区持久化。
- Windows 进程取消与大输出处理已使用真实子进程检查；模拟模型和发布记录覆盖编排与更新状态转换。
- 本测试版提供 Windows x64 包，需要 Python 3.11+ 与 WebView2；外部分析工具另行安装。用户任务验收和真实已安装版本间的完整升级验收与上述回归检查分开，本版验证范围不包含 BLA/REA 评测。

## [2.0.0] - 2026-11-13 (withdrawn)

### Added

- Windows x64 桌面端：独立 red / blue 策略、both 并行分支与结果汇合、目标绑定 Goal、队列、工作区和样本原件／副本。
- 实时流程画板、执行证据、核验、重复动作控制、错误码和健康监控；当前执行适配器为有界 Python 观察。
- 应用更新模块：可选每日检查、版本说明、跳过版本、下载进度、签名与版本校验。安装前等待所有工作区任务结束与记录保存，单实例保护避免并行安装。
- Windows 安装包、便携 ZIP、签名与更新清单。更新签名与 Authenticode 代码签名是不同机制；本次未做 Authenticode 签名。

### Changed

- 桌面和官网统一黑白视觉与深浅主题，优化字号、间距、控件和切换过渡，保留草稿、筛选和阅读位置。
- 官网使用真实桌面截图，增加中英文安装与更新说明、工具搜索，清理旧统计和开发版链接。
- 重写项目入口、README、产品与开发说明；补充 Agent、工作区、健康、发布和更新协议。知识库保持按领域组织，通过 track 与 defends 关联分析和防御文档。
- 修复 LLM 索引文章链接，站点构建统一 pnpm，旧 docs 页面保留迁移入口。

### Scope

本次二进制平台为 Windows x64。运行分析仍需要 Python 3.10+；外部逆向工具单独安装。模型辅助分析会发送上下文和证据到配置的端点。BLA / REA 对抗验收与原生调试器执行适配器仍属于文档中的待验证范围。

## [1.2.1] - 2026-09-07

单一 release 标签 `v1.2.1`。本版本为纯文档 / 品牌变更，无分平台产物差异，也不需要重新下载工具链。

### Changed — README 重设计

- `docs(readme)`：重写 `README.md` 与 `README.zh.md`，对用户 / 赞助者 / 维护者三类受众都更友好：
  - 顶部居中 hero + 一句话定位 + 5 个浅色徽章（Docs / Discord / DeepWiki / License / Sponsor）
  - **新增「Sponsored by Sentry」赞助位**，紧跟 hero，使用 `<picture>` 暗 / 亮双 wordmark 显著展示
  - 新增「What is ReverseLab / 这是什么」「Who is this for / 适合谁」定位与受众说明
  - 「快速开始」按角色拆分为「For humans / 给真人」与「For AI Agents / 面向 AI Agent」两段，长命令用 `<details>` 折叠
  - 知识库统计改为「180+ 篇文章」口径，避免每次新增文章都要改单元格
  - 链接到文档站作为权威信息源（站点是每次部署重新生成的）
  - 「Sponsors」独立区块，二次露出 Sentry 并附赞助入口（`SPONSORS.md` + 邮箱）
- `feat(assets)`：新增 `assets/sponsors/sentry-wordmark-light.svg` 与 `sentry-wordmark-dark.svg`（Sentry 品牌色 `#362D59` + 自适配暗色）
- `docs(readme)`：**中文改为默认语言** —— `README.md` 现为中文版，英文版移至 `README.en.md`，原 `README.zh.md` 移除（与 v1.2.0「后续以中文为主 + EN/ZH 双版并存」的方向一致）；两版顶部均加语言切换行（`简体中文 · English`）
- `docs(sponsors)`：赞助方表格由 markdown 表格改为 `<table width="100%">` HTML 表格并新增 Logo 列（Sentry wordmark 直接入表），解决宽屏下表格不撑满、内容单薄的问题；`README.md` / `README.en.md` / `SPONSORS.md` 三处同步
- `docs(sponsors)`：赞助联系邮箱更新为 **belloshehubz@gmail.com**（原 `lingmoumou53@gmail.com`），`README.md` / `README.en.md` / `SPONSORS.md` 三处同步

### Fixed

- README 中所有引用文件均已对照 git 索引（`START.md` / `START_HERE.bat` / `START_HERE.cmd` / `START_HERE.sh` / `.github/CONTRIBUTING.md` / `.github/CODE_OF_CONDUCT.md` / `SPONSORS.md`），不再有指向不存在文件的链接

## [1.2.0] - 2026-09-06

单一 release 标签 `v1.2.0`（本版本无分平台产物差异）。

### Added — 文档站点与知识库

**VitePress 站点上线（Cloudflare Pages）**
- `feat(site)`：站点部署上线，含工具页、FAQ、自定义 404 与社交预览图
- CI 自动部署（`deploy-site.yml`）；social preview 生成脚本跨平台化，PNG 直接入库
- 板块徽章移除 emoji，改用色点标识

**知识库扩充**
- `feat(kb)`：新增 VMP 虚拟化与反虚拟化技术覆盖
- 新增 license-keygen 技术分类（10 分类 / 31 篇）
- 集成 reverse-skills workflows

**项目文档**
- English README 设为默认、中文版移至 `README.zh.md`（后续以中文为主 + EN/ZH 双版并存）
- 新增 DeepWiki badge、`SPONSORS.md`（Sentry 致谢）、Contributor Covenant Code of Conduct、非商业声明
- AI 环境快照协议（首次运行 `env.md` 探测）
- Discord 风格 22 主题渐变切换器
- 清理：移除 QQ 群、仅保留 Discord 邀请链接；修复死链并恢复 JSHookLocal 上游
- prompts：平台感知的 AI 安装提示，并忽略嵌套项目

### Fixed — Windows CI / 中文输出

- 全局设置 `PYTHONIOENCODING=utf-8`；`ai_context` / `ai_toolcheck` 强制 UTF-8 stdout（修复 CJK 上下文 JSON 异常）
- `kb_router` 返回 POSIX 风格路径（Windows CI 测试修复）
- toolcheck 失败详情截断上限提升至 1500 字符（便于 CI 排障）
- 处理 Windows 首次运行 UX 建议（issue #13）
- 忽略本地 `.reasonix` 目录与生成的社交预览图

### Notes

- 英文站点（`site/en`）工作仍在进行中，未纳入本版本。

## [1.1.0] - 2026-07-08

分平台 release 标签：

- `v1.1.0-macos-linux` — POSIX 核心版（macOS 与 Linux 共用）
- `v1.1.0-windows` — Windows 完整工具链版

### Added — macOS/Linux core release (`v1.1.0-macos-linux`)

**POSIX 入口与 wrapper**
- `START_HERE.sh` — macOS/Linux 首次运行检查入口
- `scripts/misc/bootstrap.sh` — 生成 `tools/bin/ai_*` shell wrapper
- `tools/bin/ai_context` / `ai_tool` / `ai_finding` / `ai_toolcheck` — 无扩展名 POSIX wrapper

**跨平台工具路由**
- `ai_tool.py` / `ai_toolcheck.py` — 注册表反斜杠路径归一化、`.bat/.cmd` POSIX fallback、`python` → 当前解释器 fallback
- `tools/ai-tool-registry.json` — `path_bootstrap_unix`、Windows GUI 工具 `platforms: ["windows"]`
- MCP：`config.py` / `toolbox.py` / `web_ctf.py` / `android_mumu.py` — Ghidra/Rizin/adb/CTF 工具平台感知；Windows-only 工具链明确降级

**文档**
- README / README.zh / tools/bin / scripts/misc — macOS/Linux quick start 与分平台 release 说明

### Release notes

- **macOS/Linux**（`v1.1.0-macos-linux`）：clone 后运行 `./START_HERE.sh`，再执行 `./scripts/misc/bootstrap.sh` 并 `export PATH="$PWD/tools/bin:$PWD/tools/ctf-website/bin:$PATH"`。本 release 聚焦 Python/MCP core、shell wrapper 与 PATH 中已安装的 native CLI 工具。
- **Windows**（`v1.1.0-windows`）：双击 `START_HERE.bat`，运行 `scripts/misc/bootstrap.ps1` 与 `scripts/misc/install_tools.ps1` 安装完整 GUI/PE 工具链。

## [1.0.0] - 2026-06-25

### Added — 首次公开发布

**知识库（Knowledge Base）**
- 197 篇逆向工程技术文章，覆盖 5 个板块
  - CTF Website: 23 分类 97 篇 — Web 攻击全表面（JWT/SQLi/SSRF/XSS/CSRF/CORS/OAuth/CVE/DoS/Payment/签名攻击/Paywall 绕过等）
  - APK Reverse: 8 分类 17 篇 — DEX/Java、Native（IL2CPP/UE4）、加密破解、网络协议、动态 Hook、脱壳、重打包
  - PE Reverse: 8 分类 18 篇 — Triage、PE 结构、静态分析（Ghidra）、动态分析（x64dbg/Frida）、加密脱壳、IOC 提取、YARA/Sigma、Patch、免杀
  - General: 12 篇 — Linux 内核利用、加密算法识别、PRNG 破解、游戏作弊/反作弊、协议逆向、Protobuf、方法论
  - Windows: 1 篇 — notepad++ 配置注入
- 每篇文章包含：场景→输入信号→方法→攻击链→MCP 工具映射
- 4 个 attack-network.md Mermaid 攻击图谱
- CTF Website checklist（攻击矩阵、证据收集、30 分钟速查）

**MCP 工具生态（100+ MCP 工具）**
- CTF/Web 工具族: `http_probe`, `run_ctf_tool`, `kb_router`, `kb_read_file`, `kb_catalog`
- Android 工具族: `android_app_baseline`, `android_crypto_unpack_recipe`, `android_frida_*`, `android_http_observation_recipe`, `android_package_*`, `android_adb_*`
- PE/Windows 工具族: `triage_pe`, `ghidra_headless_analyze`, `ghidra_summary_*`, `make_x64dbg_breakpoint_script`, `make_pe_crypto_unpack_plan`, `sample_full_workup`
- 通用工具族: `die_scan`, `rizin_*`, `solve_crypto_from_evidence`, `make_crypto_replay_scaffold`, `python_re_tool_*`
- 运维工具: `copy_sample`, `patch_bytes`, `quarantine_sample`, `hash_file`, `search_pattern`, `carve_payloads_from_dump`

**自动化工作流**
- CTF 全链路流水线: 资产发现 → DoS 攻击面评估 → 全面漏洞挖掘 → 漏洞逐条验证 → 综合报告
- 样本全流程分析: triage → Ghidra 无头分析 → IOC/YARA/Sigma → patch → 免杀
- CI/CD: `release-check.yml` — 发布前隐私扫描、健康检查、工具状态、KB 文档审计、pytest

**框架与约定**
- 目录即约定的项目结构（samples/exports/patches/notes/reports/scripts/projects/templates/kb/tools/cases）
- 5 板块路由架构: ctf-website / apk-reverse / pe-reverse / general / windows
- Agent 原生上下文链: CLAUDE.md → AGENTS.md → AI-USAGE.md → boards/<board>/AI-USAGE.md
- 公开/私有边界约定: `PUBLICATION.md`
- 代码共献指南: `.github/CONTRIBUTING.md`
- 安全策略: `SECURITY.md`
- GPL-3.0-only 许可证
