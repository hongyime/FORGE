# INTEGRATION_NOTES.md 集成计划 — 完成报告

日期:2026-10-24
状态:全部阶段(0–5)完成,含云枚举实现。

## 阶段完成情况

| 阶段 | 内容 | 状态 | 证据 |
|---|---|---|---|
| 0 — 批准 | §8 七项决策 + 拥有者逐包批准 | ✅ | 拥有者 2026-10-22 决策;后续 "i approve all phases" |
| 1 — 身份认证 | 移除 setup-token,本地首次运行无 token | ✅ | 生产代码零 `setup_token`;README 记录 password-only 初始化 |
| 2 — 引导式 provider | 现有 profile API 上的设置向导 | ✅ | `web/src/components/llm/provider-guide.tsx` |
| 3 — 单 CLI 原型 | Codex 适配器 + 进程生命周期 | ✅ | `agent/cli/codex.go` + `codex_test.go` |
| 4 — 扩展适配器 | claude/gemini/opencode/pi/agy/copilot;gh/ollama 标注不可用 | ✅ | `agent/cli/spec.go`/`textcli.go`/`probe.go`;11 张向导卡;i18n ×5 |
| 5 — 可选能力 | 设计记录 + 云枚举实现 | ✅ | `docs/phase5-{cairn,rea,asset-sync,cloud-enum}-design.md`;`server/cloudenum.go` |

## 本次(续接)新增工作

1. **云枚举器实现**(拥有者明确批准 "cloud enum shld be implemented"):
   - `server/cloudenum.go`:`aws_enum` host 工具(默认绑定 worker),`exec.LookPath` 发现 + 参数数组禁 shell + 有界输出 + ctx 取消 kills 进程树 + env 严格白名单注入 AWS 凭证。
   - 三态就绪(present/supported/ready)由 `cloudEnumProbe` 报告;凭证存系统设置 `aws_enum_creds`(仅提示,不回显/不落日志)。
   - `server/cloudenum_test.go`:假二进制测试(成功/认证失败/超时/无 shell/不泄密/env 白名单/掩码)7 项全绿。
   - 注册:经 `hostTools` 注入 + `seedCloudEnum` 播种。

2. **修复两处既有缺陷**(阻塞 `go test ./...` 全绿):
   - `evidence/store.go` 目录 fsync:POSIX 的 `os.Open(dir).Sync()` 在 Windows 上因 `FlushFileBuffers` 需要写句柄而报 "Access is denied"。新增 `evidence/syncdir_windows.go`(no-op)与 `syncdir_posix.go` 平台分派,保留文件级 `Sync()`。
   - `server/auth_init_db_test.go` `TestAuthLoginThrottledDB`:reset 用 `httptest.NewRequest` 默认 RemoteAddr(`192.0.2.1`),与登录请求来源(`127.0.0.1`)不符,导致 reset 清错 key。改为显式匹配来源。

## 验证(全绿)

- `go test ./...`:17 个包全部 `ok`(exit 0,含 db/evidence/server 集成测试)。
- `npx vitest run`:7 文件 29 用例全过。
- `npm run check`(biome):exit 0(仅既有 warning/info,无 error)。
- `npm run check:i18n`:5 语言键集一致(3050 键)。
- `npm run build:static`:静态导出成功(BUILD_EXIT=0)。

## 跳过项(及原因)

- **Cairn 调度 / REA MCP / 资产同步**:仅设计记录,未实现。依据 `INTEGRATION_NOTES.md` §7 Phase 5 定位为「设计记录 + 逐项批准后实施」;这三项未获拥有者点名的实现批准(仅云枚举获批准)。
- **`references/02–05` 语料导入**:`docs/killchain-corpus-scope-check.md` 已做范围核查,未导入(需拥有者选择沉置方案 A/B)。
- **gh / ollama CLI**:标注不可用(非通用 LLM 运行器 / 本地模型服务器),不猜测调用方式。

## 遗留

- 重命名 `forge` → `forge`(拥有者后续要求,全量 rebrand)。
- Docker 镜像自建 + CVE 修复(拥有者后续要求)。
