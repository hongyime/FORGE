# 仓库结构

本文件按工作检出（working checkout）的实际状态描述仓库：每个顶层条目是什么、git 是否跟踪它、哪些产物只留在本地。在根目录新增文件或接入构建步骤之前先读它，以免运行时数据和参考语料悄悄进入版本控制。下面的目录树是清理后的状态；重复的运行时根目录与散落的构建产物已经移除，保留的路径都是有意为之。

## 顶层条目

| 路径 | 是什么 | 纳入版本控制 | 说明 |
| --- | --- | --- | --- |
| `.git/` | 本次检出的 Git 元数据 | 否 | 不属于树内容。不参与下文的产物讨论。 |
| `.omo/` | 本地智能体运行状态：计划、草稿、证据日志、运行续接 | 否 | 通过 `.git/info/exclude` 忽略，故仅存在于此机器，永不共享。 |
| `.playwright-mcp/` | 浏览器自动化会话缓存 | 否 | 被 `.gitignore` 忽略；可随时丢弃。 |
| `agent/` | Go 包：LLM 智能体角色、prompt、压缩、工具接线 | 是 | 70 个受跟踪文件。 |
| `cmd/` | Go 入口 | 是 | 仅有 `cmd/forge`，内含 `main.go` 与 `main_test.go`。 |
| `config/` | Go 包：从 JSON 加载运行时配置，支持环境变量覆盖 | 是 | 5 个受跟踪文件。它读取的根目录 `config.json` 仅存在于本地。 |
| `data/` | 运行时数据目录（流量抓包、进程文件） | 否 | 由 compose 以 bind mount 挂载，容器重建后抓包仍在。 |
| `db/` | Go 包：PostgreSQL schema、迁移、持久化 | 是 | 100 个受跟踪文件。 |
| `detections/` | 检测内容：Sigma、Suricata、指标、研判笔记 | 是 | 58 个受跟踪文件。是对已观察行为的文档化，不是运行时输入。 |
| `dist/` | 预构建的服务器二进制目录，当前为 `dist/amd64/forge` | 否 | 由文档化的构建命令产出，随后由 Dockerfile 复制。 |
| `docs/` | 设计与集成文档 | 是 | 10 个受跟踪文件。 |
| `enrich/` | Go 包：非 AI 资产富化 worker（DNS、HTTP 探测） | 是 | 1 个受跟踪文件。 |
| `evidence/` | Go 包：持久化发现证据存储 | 是 | 5 个受跟踪文件。 |
| `extract/` | 参考语料流水线的生成输出 | 否 | 由 `scripts/` 下的脚本生成，已被 `/extract/` 规则忽略。从不是构建输入。 |
| `guard/` | Go 包：安全边界、审计日志、失败归因 | 是 | 2 个受跟踪文件。 |
| `intercept/` | Go 包：用户可配置的工具调用拦截（allow、deny、ask） | 是 | 9 个受跟踪文件。 |
| `internal/` | 内部 Go 包 | 是 | 103 个受跟踪文件。`internal/norma/` 是 vendored 的智能体 SDK。 |
| `llmpool/` | Go 包：LLM 提供方池与健康策略 | 是 | 5 个受跟踪文件。 |
| `llmrec/` | Go 包：LLM 提供方调用的记录装饰器 | 是 | 4 个受跟踪文件。 |
| `mcphttp/` | Go 包：远程 Streamable HTTP 与 SSE MCP 客户端 | 是 | 2 个受跟踪文件。 |
| `notify/` | Go 包：通知渠道（邮件、钉钉、飞书、企业微信） | 是 | 32 个受跟踪文件。 |
| `pg/` | 本地 PostgreSQL 二进制：`bin/`、`lib/`、`share/` | 否 | 仅用于本地开发实例。 |
| `pgdata/` | 本地 PostgreSQL 数据目录 | 否 | 端口 5433 上的活动集群。含凭据，绝不能提交。 |
| `references/` | 只读研究语料 | 否 | 2.26 GB。见“仅本地与被忽略”下的明确规定。 |
| `report/` | Go 包：从探索图渲染 Markdown 报告 | 是 | 3 个受跟踪文件。 |
| `screenshots/` | 带独立 README 的 UI 截图库 | 否 | 文档的源素材；不随产品分发。 |
| `scripts/` | 文档链接、外部链接、CJK 文本的维护检查器 | 是 | 4 个受跟踪文件（Python 加一份允许清单）。 |
| `server/` | Go 包：HTTP API、认证、管理端点、嵌入式 UI 服务 | 是 | 149 个受跟踪文件。`server/webui/dist/` 为生成物且被忽略。 |
| `sidequestion/` | Go 包：带上下文预算的副问题服务 | 是 | 14 个受跟踪文件。 |
| `skills/` | 烘焙进镜像的运行时技能 | 是 | 21 个受跟踪文件，分布在 `api-recon`、`playwright-cli`、`scopesentry`。 |
| `traffic/` | Go 包：记录型代理、归档树、SQLite 索引 | 是 | 10 个受跟踪文件。 |
| `web/` | Next.js 前端 | 是 | 228 个受跟踪文件。`node_modules/`、`.next/`、`out/` 为本地。 |
| `.dockerignore` | Docker 构建上下文排除项 | 是 | 由 `docker build` 应用。 |
| `.env` | 本地操作者环境变量值 | 否 | 通过 `*.env` 规则忽略。含密钥，故永不提交。 |
| `.env.example` | 文档化的环境模板 | 是 | 复制为 `.env` 供本地运行。 |
| `.gitattributes` | 行尾与 diff 属性 | 是 | 1 个受跟踪文件。 |
| `.gitignore` | 仅本地路径的规范清单 | 是 | 本文所有忽略声明的真相源。 |
| `.pre-commit-config.yaml` | 预提交钩子配置 | 是 | 1 个受跟踪文件。 |
| `scripts/add-cli-i18n.mjs` | 追加 CLI i18n 条目的 Node 辅助脚本 | 是 | 维护脚本。 |
| `AGENTS.md` | 本仓库中智能体的工作规则 | 是 | 1 个受跟踪文件。 |
| `build-cloud.sh` | 云端构建脚本 | 是 | 先导出静态前端，再构建二进制。 |
| `build.sh` | 跨平台发布构建器 | 是 | 默认单目标，`--release` 打包全部目标。 |
| `config.example.json` | 示例运行时配置 | 是 | 复制为 `config.json`，后者被忽略。 |
| `dev.sh` | 开发启动器 | 是 | 运行后端与 Next.js 开发服务器。 |
| `docker-compose.bench.yml` | 用于基准测试的 compose 叠加文件 | 是 | 1 个受跟踪文件。 |
| `docker-compose.yml` | 主 compose 栈：`postgres` 与 `forge` | 是 | 声明 `forge-pgdata` 卷。 |
| `Dockerfile` | Go 二进制的镜像构建 | 是 | 复制 `dist/${TARGETARCH}/forge`、`start.sh` 与 `skills/`。 |
| `go.mod` | Go 模块定义 | 是 | 1 个受跟踪文件。 |
| `go.sum` | Go 依赖校验和 | 是 | 1 个受跟踪文件。 |
| `install.sh` | 基于 Docker 的安装器 | 是 | 首次安装入口。 |
| `INTEGRATION_NOTES.md` | 集成审计笔记与候选工作包 | 是 | 仅为提案。不构成实施授权。 |
| `jwt.key` | 首次运行时生成的 JWT 签名密钥 | 否 | 被 `/jwt.key` 忽略。本地密钥，永不提交或复制。 |
| `LICENSE` | 许可证文本 | 是 | 1 个受跟踪文件。 |
| `README.md` | 项目概览、快速开始、配置 | 是 | 从这里开始了解安装。 |
| `reset-password.sh` | 管理员密码重置辅助脚本 | 是 | 经应用使用 bcrypt，而非明文更新。 |
| `stack-up.ps1` | PowerShell 冒烟栈启动脚本 | 是 | 幂等，但绑定在旧的本地路径上。不属于文档化的构建流程。 |
| `start-cloud.sh` | 适用于注入 `PORT` 的平台之容器启动脚本 | 是 | 1 个受跟踪文件。 |
| `start.bat` | Windows 启动包装器 | 是 | 先把控制台设为 UTF-8。 |
| `start.sh` | 容器启动脚本，同时也是 Docker ENTRYPOINT | 是 | 由 Dockerfile 复制进镜像。 |
| `update.sh` | Docker 重建与重启辅助脚本 | 是 | 重建镜像并重启栈。应用内没有自更新路径。 |

## 关键子目录

顶层目录下有几处子目录承载独立职责，值得单独列出，避免把它们当成父目录里的普通文件。

| 路径 | 是什么 | 纳入版本控制 | 说明 |
| --- | --- | --- | --- |
| `agent/cli/` | Go 包：宿主 CLI 适配器、就绪探测、发现与分派 | 是 | 21 个受跟踪文件。状态探针上限 3 秒，发现结果缓存 60 秒，未就绪的 CLI 拒绝分派。 |
| `agent/creds/` | Go 包：凭据发现、掩码与加密存储 | 是 | 14 个受跟踪文件。默认关闭，需要显式同意；落盘使用 DPAPI+AES-GCM。 |
| `agent/rules/` | 确定性规则的 YAML 与 Go 实现 | 是 | 6 个受跟踪文件，其中 3 份 `*.yaml`。命中后 `llm_calls=0`。 |
| `agent/recipes/` | 确定性配方的加载、匹配与执行 | 是 | 6 个受跟踪文件。失败即中止；`needs_llm` 步骤只交出一个 intent。 |
| `scripts/extract-references/` | 参考语料抽取脚本 | 是 | 2 个受跟踪文件。读取 `references/`，写出到 `extract/`。 |
| `scripts/classify-references/` | 参考语料的七类领域分类器 | 是 | 2 个受跟踪文件。纯关键词、确定性输出。 |
| `scripts/build-corpus-index/` | 参考语料的 BM25 索引构建器 | 是 | 2 个受跟踪文件。输入不变时重建结果字节一致。 |
| `skills/*-recipes/` | 七个运行时技能包：每个含 `SKILL.md` 与 `recipes/*.yaml` | 是 | 每包 2 个受跟踪文件，共 14 个；只对绑定了任务的 agent 可见。 |

`extract/` 不纳入版本控制。它是 `scripts/` 流水线根据 `references/` 生成的文本、分类结果与索引，已被 `.gitignore` 中的 `/extract/` 规则忽略；删除后可按流水线重新生成。

## 仅本地与被忽略

这些类别出现在工作检出中是正常的，也应当一直留在 git 之外。删除它们对版本控制总是安全的；忽略规则是契约，不是建议。

| 路径或模式 | 为何留在本地 |
| --- | --- |
| `pg/` | 本地实例解包后的 PostgreSQL 二进制。与平台相关且体积大。 |
| `pgdata/` | 活动数据库文件，含凭据与 WAL。提交会泄露真实集群。 |
| `data/` | 实际使用中累积的运行时状态：抓包、进程文件。 |
| `dist/` | 构建输出。由文档化的构建命令重新生成，随后被 Dockerfile 使用。 |
| `extract/` | 参考语料流水线生成的文本、分类与索引。没有溯源或许可跟踪，故不可分发。 |
| `references/` | 只读研究语料，约 2.26 GB。 |
| `screenshots/` | 本地截图与 UI 图库。按需重新生成，不是产品资产。 |
| `*.exe` | 本地编译的二进制。应重新构建而非保存。 |
| `*.png` | 截图与浏览器抓图，包括冒烟测试输出。 |
| `*.log` | 运行日志。会无限增长并带有本地路径。 |
| `*.zip` | 下载的包，例如数据库归档。 |
| `.omo/` | 智能体运行状态。通过 `.git/info/exclude` 排除，故按设计只存在于本机。 |

`references/` 需要一条明确规定，因为它是这里最大、也最诱人的目录。它是只读研究语料。绝不能提交，绝不能随产品或镜像分发，绝不能索引进产品仓库或其搜索，也绝不能编辑。构建、二进制与测试套件都不依赖它，这种隔离是有意为之。

## Windows 控制台 UTF-8

在代码页不是 UTF-8 的 Windows 控制台中，CJK 文本会显示为 `??`。这是**显示**问题，不是数据丢失：存储的字节、日志文件与 API 响应都是 UTF-8，在 Web UI 中能正确渲染。可按会话用以下任一方式修复：

- cmd 与 PowerShell：在启动服务器或读取日志前执行 `chcp 65001`。
- PowerShell：为当前会话设置 `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8`。

`start.bat` 已经为它启动的控制台选择了 UTF-8。

## 规范命令

| 命令 | 前置条件 |
| --- | --- |
| `go build ./...` | 在仓库根目录运行，Go 工具链版本与 `go.mod` 匹配。无需数据库。 |
| `go test -p 1 ./...` | `FORGE_PG_DSN` 必须指向一个全新的 PostgreSQL。各包共享状态，故 `-p 1` 是强制要求。 |
| `cd web && npm run check:i18n` | 已在 `web/` 中安装依赖（`npm ci`）。对消息文件做只读检查。 |
| `cd web && npm run test` | 已在 `web/` 中安装依赖。运行前端测试套件。 |
| `docker compose config` | Docker Compose 可用，且 `.env` 已设置 `POSTGRES_PASSWORD`，因为 compose 需要它。只渲染合并后的配置，不启动任何东西。 |
| `docker compose up -d --build` | `.env` 存在且含必需值，并且已先构建 `dist/<arch>/forge`，因为 Dockerfile 会复制它。 |

## 从哪里入手

- `cmd/forge` 是入口：参数、接线与启动。
- `server/` 是 HTTP API、认证、管理端点与嵌入式 UI 服务。
- `agent/` 是 LLM 角色、prompt 与智能体循环。
- `db/` 是资产图与发现图的 schema、迁移与持久化。
- `web/` 是 Next.js UI、消息目录与静态导出流水线。
- `guard/` 与 `intercept/` 是每次工具调用都要经过的审批与拦截闸门。
- `evidence/`、`report/` 与 `llmrec/` 是持久输出：发现证据、渲染后的报告、记录下来的模型调用。
- `internal/norma/` 是运行时赖以构建的 vendored 智能体 SDK。
- `skills/` 是随镜像分发的运行时技能。
- `references/` 是研究语料。就地阅读，永不导入。
