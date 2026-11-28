# FORGE CLI 提供方集成设计 -- Codex(工作包 C 设计记录)

状态:设计记录(不构成实现授权).落实拥有者已批准决策 4(首个 CLI = Codex)与 6(支持 CLI 可恢复会话).所有证据见 section 12.

负面清单:审计 section 9 的澄清清单逐条执行;不整包导入参考项目,不复制任何代码;行为学习仅限模式与语义记录.许可证状态:RETAINED(拥有者指令)---- 集成时凡获准复用的版权/LICENSE/NOTICE 文本原样保留,不得新增或改写许可(决策 7).

## 0. 概要

- 把"本地已安装的 CLI 可执行文件"确立为与 HTTP 兼容提供方并列的**显式提供方类别**,通过扩展现有 `llm_profiles` 配置模型实现,不新建第二套提供方配置系统.
- 首个适配器产品:Codex CLI 非交互路径 `codex exec`(一次性执行 + 可恢复会话).
- 适配器实现 norma SDK 的 `llm.Provider` 接口(`Stream(ctx, req) iter.Seq2[StreamEvent, error]` 与 `Complete(ctx, req) (Message, string, Usage, error)`).该接口文档明确 "hosts may implement this interface to plug in private RPC backends(FR-03.7)"----CLI 后端正是这类插件,主机侧与编排层无需改动.
- 子进程纪律全程强制:禁 shell 插值,有界 stdin/stdout/stderr,取消时整棵进程树终止,环境变量 allowlist/blocklist,不捕获不持久化凭证.
- 就绪度拆分三态:**命令存在 -> 适配器支持 -> 账户与模型就绪**,三态独立探测,独立呈现;CLI 的存在性与账户就绪是两个独立事实,严禁从可执行文件存在推断登录.

## 1. 目标与授权边界

- **目标**:实现工作包 C 首个 CLI 适配器(Codex),复用既有任务/对话绑定层与故障转移机制,并按 C 约束把进程托管,失败分类,就绪探测,审计落地.
- **边界**:
  - 不修改 HTTP/Anthropic/OpenAI/DeepSeek 既有路径的任何语义;HTTP 检测流程(ping,model list,test call)保持不变.
  - 不将 CLI 凭据配置伪装成 OpenAI 兼容的 base URL(审计 section 9 明示禁止的行为).
  - CLI 适配器不卷入 FORGE 授权范围之外的功能:CLI 只承担模型调用,不承载扫描/攻击执行面,沙箱强制只读(见 section 5).
  - 不读取浏览器,本地 CLI 或云端凭证存储,不将 CLI OAuth token / API key 写入 FORGE 存储(section 9).
  - 决策 6 的落地方式见 section 6:默认全量投影 + 确定性 resume 判定,绝不假设线程内上下文与 FORGE 上下文同源.

## 2. Profile 模型与持久化(显式 kind 类别)

### 2.1 `db.LLMProfile` 列扩展

```sql
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS kind        text NOT NULL DEFAULT 'http';
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS cli_adapter text NOT NULL DEFAULT '';
-- 可恢复会话线程锚点(决策 6)
CREATE TABLE IF NOT EXISTS llm_cli_threads (
  profile_id  <同 llm_profiles.id 类型>,
  session_key text NOT NULL,
  thread_id   text NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (profile_id, session_key)
);
```

- `profileCols`/`profileColsKey` 增补 `COALESCE(kind,'http') AS kind`,`COALESCE(cli_adapter,'') AS cli_adapter`,老库扫描零迁移成本.
- `kind` 合法值:`http`(默认/零值),`cli`.`cli_adapter` 在 `kind='cli'` 时必填且当前仅 `codex`.未知 kind/adapter 组合按校验失败拒绝入档,不改写语义.
- **服务端强制**(保存阵线 `pgSaveProfile`):对 `kind='cli'` 校验 `BaseURL` 必须为空,`APIKey` 必须为空(APIKeyHint 可置“由本机 CLI 账户持有”,由探测结果生成),`cli_adapter` 必须存在;HTTP kind 的既有校验链路原样保留.
- 故障转移链规则:CLI 档案允许进入 `pool.go` 故障转移链并参与任务级绑定;编排侧选择提供方实例时按 kind 分派:HTTP 走既有重试/流 climbing,CLI 走 section 6 的进程层重试(不嵌套 HTTP 连接层语义).工具型 worker 的池选优先 HTTP 档案(原生 tool-calls 需要);CLI 档案在收到带 Tools 的请求时以“能力未支持”失败,由链路穿透到下一档案----无需专用绑定代码.

### 2.2 `agent.Config` 扩展

- `agent.Config` 增 `Kind string`(零值视作 `http`);`ConfigFrom`(HTTP 路径)语义不变;kind=cli 时由 CLI 适配器工厂构造 `llm.Provider`(实现 `Stream`/`Complete`,`agentcore.Accumulator` 直接消费).`agent/provider.go` 的 `NewProvider(cfg)` HTTP 分支不动.

### 2.3 REST(挂 `requireAuth` 一致风格,server_mgmt.go pgListModels 旁)

- `POST /api/llm/cli-probe` body `{ name }`:三态探测见 section 3.响应示例:

```json
{
  "present": true, "version": "codex-cli 0.5x.x", "adapter": "codex",
  "supported": true, "ready": false, "hint": "codex not logged in (run: codex login)"
}
```

- 探测结果不入库,仅布尔与版本短串返回前端呈现.

## 3. 三态就绪探测

| 状态 | 判定命令 | 判据 |
|---|---|---|
| 命令存在 | `exec.LookPath("codex")` | PATH 解析成功;失败 -> `present=false`,后两态跳过 |
| 适配器支持 | `codex --version`(30s ctx) | 输出含 `codex-cli X(.Y)(.Z)` 可解析 semver;不可解析 -> `supported=false`(标记“未知版本,不可用”,按 C 的“不猜测调用方式”) |
| 账户就绪 | `codex login status` | exit 0 且输出含 `Logged in` -> ready;exit 1 / `Not logged in` -> ready=false,hint 建议手动 `codex login` |

探测要点:

- `codex login status` 只读账户状态,不读 `~/.codex/auth.json` 等凭证文件;**只取退出码 + 输出布尔判定**;输出可能含部分遮蔽键(`sk-proj-***ABCDE`)----探测不存储任何输出文本,仅布尔与版本号.
- 探测是**提示而非权威**:环境注入 `CODEX_API_KEY` 时 `login status` 可能仍报未缓存登录(该场景认证由 env 提供,与缓存登录是不同事实),而 exec 实际可用;探测失败不阻塞档案创建,真实认证失败在 exec 期分类(section 6)确认.
- 探测超时 30s,ctx 取消走 section 5 的进程树终止.
- 严禁以“可执行文件已安装”判定“账户已登录”(审计 section 9 原文禁止行为).

## 4. 适配器接口:实现 `llm.Provider`

实现在 `agent/cli` 新包(codex.go / runner.go / probe.go / session.go / jsonl.go):

- **`Complete()` 为原生路径**(CLI 无真流式):把 `CompletionRequest` 投影为单份有界 prompt(stdin 管道写满即关),进程是单请求有界交互(C 约束),整轮 JSONL 事件流解析后返回归一化 `Message` + 终止原因 + `Usage`.
- **`Stream()` 为合成事件(不伪造 token 节奏)**:按 `StreamEventType` 产出:`message_start`(空 usage)-> 少量大块 content 增量(按约 1KB 分块发出,明示 CLI 文本在进程结束时一次性到达)-> `message_delta`(终止原因 + usage)-> `message_stop`.`agentcore.Accumulator` 照常消费.绝不模拟逐 token 流,llmrec 不含捏造计量.
- **Usage 诚实计**:优先取 codex JSONL `turn.completed` usage 字段;缺失 -> Usage 零值,llmrec 仅记“CLI 未提供 usage”标记,不猜测计数.
- **Tools**:CLI 无 function-calling 界面;`req.Tools` 非空 -> 返回新失败类“能力未支持”(section 6 表),故障转移链穿透到 HTTP 档案.CLI 适配器第一类承接**文本回复型调用**(chat,摘要,直接问答);agentcore 原生 tool-loop 工作保持绑定 HTTP 档案.
- **生成参数**:codex exec 不携带 per-request 的 Temperature/Stop/MaxTokens;这些请求字段被忽略且 llmrec 备注忽略参数.`ThinkingType` 经映射在版本支持时追加 `-c model_reasoning_effort`(仅 fresh 路径适用;见 section 5 argv 注).

## 5. 进程调用规范(C 约束)

### 5.1 argv 结构化,禁 shell

| 模式 | argv(顺序既定) | 说明 |
|---|---|---|
| fresh | `codex exec --json --skip-git-repo-check -m <model> -s read-only [-c model_reasoning_effort="<effort>"] -C <workdir> -` | 模型/effort 来自档案;cwd 显式独立;行尾 `-` = prompt 从 stdin 读 |
| resume | `codex exec resume <thread_id> --json -c sandbox_mode="read-only" -` | resume 拒收 `-C`/`-s`/`--full-auto`(codex-cli 0.153.4 实测),沙箱经 config override 传入;`-m` 各版本支持不一,默认不追加 |

- prompt 经 `StdinPipe` 写满即关(EOF 触发);无 shell 调用,无字符串拼接进命令行(参数数组).
- **argv 漂移零猜测**(C:“不猜测调用方式”):若进程返回参数级拒绝(未知 flag/参数签名),将该档案标记“适配器与安装版本不相容(不可用)”,绝不静默删参重试.
- **只读沙箱强制**:CLI 定位 = 模型回复面,不是 FORGE 执行面;`read-only` 恒定,与 FORGE 内部代理/绕行语义零交集.
- **有界**:prompt <=4MB,stdout <=16MB,stderr <=4MB;超限 = 输出异常失败 + kill;stdout 逐行 parse JSONL.
- **cwd**:每次调用在 FORGE workspace 数据目录下开独立子目录,完成/取消后清理,不污染用户仓库.
- **env 白名单**:子进程 env = 白名单构建(PATH,HOME/USERPROFILE,APPDATA,SystemRoot,TEMP/TMP,LANG,TERM;`CODEX_HOME` 仅当档案显式提供),不整体继承宿主 env;`FORGE_*` 内部密钥,`*_API_KEY`,`*_TOKEN`,DB DSN 一律剥离.
- **取消 = 整棵进程树**:ctx deadline -> Windows `taskkill /T /F` 根 PID;POSIX 子进程自组(setpgid)+ pgid 负数 kill;等待回收完成.沿用 `agent/cancelcause.go` 语义与 `server/customtool.go` 先例(LookPath 解析,解释器解析链 user-set > auto-detect,双方均有专门测试).

### 5.2 JSONL 解析

- 首事件 `thread.started` -> 取 `thread_id` 并立即持久化锚点(先于轮次完成,进程中断也能 resume).
- 终端事件按版本容错字段解析(assistant 文本 / usage / 终止原因);解析失败或锚点缺失 = 输出异常(section 6).
- 不采用 `-o` 输出文件捕获(stdout JSONL 为唯一消费路径,减少接触面).

## 6. 上下文映射与可恢复会话(决策 6)

**单层上下文原则**:FORGE 的 agentcore 引擎自带完整上下文(含 compaction 重写),codex 线程内史是第二层事实.设计以**单层投影**避免双层重复:默认每次 fresh exec 把完整合并上下文喂给新线程(语义最诚实).

**resume(增量)仅在可判定时启用**:适配器记住上次投送的完整 `Messages`,本轮满足全部三个条件才走增量:

```
len(req.Messages) == len(prev.Messages)+1
&& prev 是本轮消息的严格前缀
&& System 段未变化
```

满足 -> `codex exec resume <thread_id>` 仅投送最后一条 user 消息;任一不满足(compaction 发生,边界标记,System 变化)-> fresh exec 全量投影并更新锚点.判定是确定性的,可测试的,失败面收敛.

**锚点持久化(Chorus 模式行为学习,不复制代码)**:首个有效 `thread_id` 出现即写入 `llm_cli_threads`(即使轮次尚未完成);持久化失败降级为内存缓存 + fresh thread;重启后跨会话可恢复.

**会话键**:session_key 取任务意图 ID / 对话 ID / agentcore 调用标识(实现期在 `agentcore.Session`/`Options` 结构中确认稳定来源);不同 session_key 之间绝不共享 thread.

## 7. 失败分类与重试(C 约束)

| 分类 | 触发示例 | 池/编排动作 |
|---|---|---|
| 认证失败 | exit!=0 且输出含未登录/unauthorized 签名 | 档案 paused(health 事件),穿透下一档案 |
| 拒绝 | 模型拒绝性回复(拒绝/免责语义) | 记类,任务级重试策略 |
| 超时 | ctx deadline 到期 | 档案不降分,任务级重试 |
| 限额到达 | token/usage quota 事件或错误表述 | 档案 paused,穿透 |
| 输出异常 | JSONL 破损 / 缺 thread.started / 空回复 / 超限 | 记类,穿透 |
| 进程失败 | LookPath 落空 / spawn 错误 / argv 漂移 | 档案标记适配不相容,穿透 |

- CLI 重试只落在 spawn 层:以 HTTP profile 重试配置的 connect 语义映射 spawn 重试;空回复/流中断 climbing 对进程路径不适用(编码时在 `pool.go` 分派处注释说明语义差异).
- llmrec 的 provider 字段记 `cli:codex`,与 HTTP 调用同管线,密钥/token 内容永不落盘(审计 section 9 总则).

## 8. UI 集成(决策 3 全表面的 Phase 3 扩展)

- **设置页(system/llm)**:列表 badge 增 "CLI/Codex";编辑抽屉按 kind 换字段(HTTP 字段隐藏,新增:可执行路径可选覆盖,CODEX_HOME 可选);测试按钮走 `cli-probe` 三态呈现.
- **向导 "已安装 CLI" 面板**(Phase 2 决议:不在 HTTP-only 向导里造假卡片;Phase 3 落地):三态卡 [未检测到 / 已检测未登录 / 已就绪],按钮 = 创建 CLI 档案(不引导凭证输入;提示“凭据由本机 codex 账户持有”).
- i18n:`messages/*` 增 `llmGuide.Cli*` 键组(5 语言),沿用现有 parity 测试.

## 9. 测试计划(fake executables)

- 注入:跨平台 Go helper 二进制由 TestMain 编译进临时目录,前置 PATH 使 `exec.LookPath("codex")` 命中;禁用 `.cmd/.bat` shim(Go 对隐式 shell 的安全限制),假体必须是真 .exe / 真 ELF.
- 场景矩阵(14 项):成功全流;缺 `thread.started`;thread_id 持久化(`llm_cli_threads` 断言);resume 只收增量(argv + stdin 断言);resume 拒参 -> 档案标记不可用;login status 未登录/已登录双分支;拒绝输出;挂起 -> 超时 -> 进程树被杀(断言无残留子进程);stdout 封顶触发;stderr 噪声;破损 JSONL;env 断言(fake exe 回显可见 env,断言 FORGE 密钥不在其中);两轮 + 中途压缩 -> 转 fresh 全量投影;Complete/Stream 双路径输出一致.

## 10. 验收清单(对齐 section 7 Phase 3)

- [ ] `go test ./...`;全 14 项 fake-exe 场景覆盖.
- [ ] 本地就绪人工校验:`codex --version` 与 `codex login status`(只看布尔,不打印/不读取任何账户凭证).
- [ ] db schema 幂等;HTTP 检测/存储既得行为零变化(仅新增).
- [ ] web npm run check / vitest / 静态构建全绿(仅 UI 增量).
- [ ] README:如引入 `CODEX_HOME` 透传或新 env 则更新 README 与配置示例;未引入则不动.
- [ ] 探测输出零持久化;llmrec 载荷无凭证(审计点).

## 11. 开放项

- codex JSONL 事件模式跨版本漂移:解析容错字段优先,以失败类处理兼容问题,不做版本枚举分派.
- Windows `.cmd` shim / PATHEXT 语义(LookPath 命中 .cmd 时的处理策略).
- codex 进程对 FORGE 出口代理的遵从(NO_PROXY 取舍)----实现期环境实验.
- agentcore 端 session_key 的稳定产生点(`Options`/`Session` 源码确认).
- `-o/--output-last-message` 文件捕获----不采用(section 5.2).

## 12. 证据

- 开发者文档:developers.openai.com/codex/cli/features(exec / resume / 非交互).
- issue openai/codex#10233:非交互 status/exit code 规范缺失,`codex login status` 仅账户态(`codex status` 子命令不存在,quota 无 machine-readable 输出).
- MIT 源码摘录(仅作证据):feiskyer/claude-code-settings,steipete/agent-scripts(resume flag 差异 0.153.4 实测,JSONL `thread.started`->thread_id,会话存于 `~/.codex/sessions/`).
- AGPL-3.0 Chorus 模式:锚点->thread_id 即时持久化 + 失败降级 fresh----行为学习仅记录,未复制代码.
- norma SDK:`go doc` 实探(`llm.Provider`/`CompletionRequest`/`StreamEvent`/`agentcore Run`).
- 本仓:`db/config.go`(LLMProfile / 列清单),`server/server_mgmt.go`(:1860/:1990/:2049),`server/server.go`(:1475/:1047),`server/customtool.go`(:188 LookPath / 解释器解析链),`agent/provider.go`(agent.Config),`agent/cancelcause.go`,`llmpool/pool.go`.
