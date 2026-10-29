
FORGE 是一套由多个 LLM 智能体自主执行渗透测试的系统：它们**自行拆解目标、调用真实工具，并在过程中把发现的资产与漏洞持续累积进一张图**。单个 Go 二进制内嵌 Next.js 前端，所有数据存储于 PostgreSQL。

## 快速开始（Docker Compose）

> **前置条件：** 需要 Docker 与 Docker Compose。数据库为 **PostgreSQL**，由 compose 启动。探查功能需要 **LLM**（`ANTHROPIC_API_KEY` 或 `OPENAI_API_KEY`；也可在 UI 中设置）。

> **镜像：** `docker-compose.yml` 中的 `forge` 服务**由本地 `Dockerfile` 构建**（不依赖外部镜像）。先构建静态前端与单个二进制，再执行 `docker compose up -d --build`：
>
> ```sh
> cd web && npm run build:static && cd ..
> mkdir -p server/webui && cp -r web/out server/webui/dist
> CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/forge ./cmd/forge
> docker compose up -d --build
> ```


镜像内置安全测试工具集（nmap、sqlmap、hydra、john、gobuster、nikto、wpscan、nuclei、ffuf 等），并保留 ripgrep、curl、npm。以 compose 启动时，`./skills` 与 `./data` 以 bind mount 挂载到宿主机，容器重建后仍然保留。

## 镜像与工具集

镜像的 runtime 阶段以 `kalilinux/kali-rolling` 为基础，其中不编译任何东西：Forge 本身仍是预构建的静态 Go 二进制，由 `Dockerfile` 复制进镜像。改用 Kali 基础的原因是 metasploit 依赖 glibc>=2.38、libstdc++6>=13.1 与 ruby>=3.3，旧的 Debian bookworm 基础无法满足。

默认镜像内置 `nmap`、`sqlmap`、`hydra`、`john`（jumbo）、`gobuster`、`nikto`、`wpscan`、`nuclei`、`ffuf`，以及 `dnsutils`、`iputils-ping`、`netcat-openbsd`。

metasploit 是**可选项**。不传构建参数时镜像仍然能构建，但 `msfconsole` 不存在，调用会以 127 退出：

```sh
# 不含 metasploit
docker build -t forge:local .

# 含 metasploit（构建更慢、镜像更大）
docker build --build-arg WITH_METASPLOIT=1 -t forge:local .
```

`docker-compose.yml` 已经传入 `WITH_METASPLOIT: "1"`，所以 compose 路径默认带上 metasploit：

```sh
docker compose up -d --build
docker compose exec forge sh -lc 'msfconsole --version'
```

## 参考语料与检索

参考语料流水线全部在 `scripts/` 下，输出写到 `extract/`。该目录是生成物，已被 gitignore，不进入版本控制，也不随产品或镜像分发。

```sh
# 1. 抽取纯文本，并在 extract/ 下写入 manifest.json
python scripts/extract-references/extract.py --src references --out extract

# 2. 按七类 killchain 领域分类
python scripts/classify-references/classify.py --manifest extract/manifest.json --extract-root extract --out extract/classification.json

# 3. 构建确定性 BM25 索引
python scripts/build-corpus-index/build_index.py --manifest extract/manifest.json --extract-root extract --out extract/index
```

抽取阶段共见到 1126 份文档：1086 份成功、6 份格式损坏、34 份按扩展名跳过。分类阶段把文档映射到 7 个能力领域（evasion、edr-interference、sandbox-detection、payload-generation、credential-export、privilege-escalation、tunneling），其中 114 份落入具体领域，**1012 份仍为 unclassified**。这是关键词分类器的真实覆盖率，不应理解为全量标注。索引阶段对约 1023 份可用文档建立 BM25 倒排，输入不变时重建结果字节一致。

运行时工具 `corpus_search` 只读检索这份索引：`k` 上限 20，单条片段不超过 400 字符，整体返回不超过 8 KB，每条命中都带 `references/...` 出处。该工具**只注册给绑定了任务的 agent**，并经过 ToolResolve 闸门，不是全局可用工具。

## CLI 就绪与凭据发现

`GET /api/system/cli/discover` 逐个给出 agent CLI 的就绪结论：`configured`、`verified`、`needs_probe`，以及修复建议 `remediation`。默认只做存在性、版本与配置检测；`?deep=1` 追加 3 秒上限的非交互状态探测（不消耗模型轮次），结果缓存 60 秒。未就绪的 CLI 不会被分派，错误信息带修复命令：

```
cli: CLI is not ready for dispatch: ...; run: <remediation>
```

npm 安装的 CLI 通过 argv 直接解析 shim，不经过 shell 插值。

凭据发现**默认关闭**。`credentials_discovery_enabled` 是总开关，打开浏览器密码库还需要独立的 `credentials_browser_consent`，两者都必须在 `config.json` 中显式打开：

```json
{
  "credentials_discovery_enabled": false,
  "credentials_browser_consent": false
}
```

```sh
# 把登录得到的 JWT 放进 shell 变量
export FORGE_TOKEN='<jwt>'

curl -s -H "Authorization: Bearer $FORGE_TOKEN" http://127.0.0.1:8787/api/system/cli/discover
curl -s -H "Authorization: Bearer $FORGE_TOKEN" http://127.0.0.1:8787/api/system/creds/discover
curl -s -X POST -H "Authorization: Bearer $FORGE_TOKEN" -H 'Content-Type: application/json' -d '{"value_hash":"<handle>","name":"found","provider":"openai","model":"gpt-4o"}' http://127.0.0.1:8787/api/system/creds/profile
```

`POST /api/system/creds/profile` 用一个 vault 句柄（`value_hash`）换取 LLM profile，原始密钥不会回显。发现接口只返回掩码提示，落盘时使用 DPAPI+AES-GCM 加密，从不保存明文；遇到不认识的加密方案（例如 Chrome 的 app-bound v20）会明确报 unsupported，而不是猜测解密。

## 确定性规则、配方与预算

`agent/rules/*.yaml` 是确定性规则：命中后记录 `decision_source=rule` 与 `rule_id`，该轮 `llm_calls=0`。`agent/recipes/` 包按 YAML 步骤顺序执行配方（配方文件位于各技能包的 `recipes/*.yaml`），任何一步失败即中止（除非该步声明了继续），全程 `llm_calls=0`；遇到 `needs_llm` 步骤时只交出一个 intent，由正常 planner/worker 接手。

**LLM 何时介入。** 每一个规划轮先跑确定性规则层：命中即生成确定性 intent，本轮 `llm_calls=0`，不会调用模型；只有未命中规则时才进入 planner。因此 LLM 只用于补足规则覆盖不到的判断，不作为整个任务的启动器。`/api/intake` 的每次运行都会在 `data/runs/` 写一份可复现清单（输入、目标、版本、结果），便于重放。
**配方与技能的区别。** `skills/*/SKILL.md` 是给人和 agent 阅读的方法论文档；同一技能包里的 `recipes/*.yaml` 才是机器可执行的版本：它按顺序声明要调用的工具与参数，由 recipe runner 直接执行，不经过模型。前者回答“怎么做”，后者是“现在按这个顺序跑这些命令”。

```sh
ls agent/rules/*.yaml
ls skills/*-recipes/recipes/*.yaml
```

`llm_budget_per_task` 是每个任务的 AI 调用预算：

```json
{
  "llm_budget_per_task": -1
}
```

`-1`（默认）不限制；`0` 表示 planner 不再发起 LLM 调用，但确定性规则与配方仍会继续执行；正整数 N 表示每任务最多 N 次调用。预算耗尽时记录 `decision_source=budget` 与 `reason="llm budget exhausted"`，确定性工作不受影响。

hunt loop 会把本轮 finding 反馈给下一轮 planner，并按 finding 去重：同一 finding 只注入一次，重复出现的不会再次注入。凭据类 fact 只以掩码形式进入 planner 上下文、探索图与活动日志，原始值不会泄露。

## HTTP realism and canary discipline

OPSEC defaults are always on. Nothing here needs an enable flag; the `behavior` thresholds remain the only tunable part of human emulation.

- **Scanner profile.** Every recipe step that runs `curl`, `nuclei` or `ffuf` through the Bash tool has a human-like request profile injected into the command: a current desktop-Chrome `User-Agent`, `Accept`, `Accept-Language`, `Upgrade-Insecure-Requests` and `Sec-Fetch-*` headers in a fixed order. Tool-default user agents are replaced — nuclei's default UA is a known indicator of compromise. `curl` also receives `--compressed`; nuclei and ffuf are Go clients that sort headers themselves and decompress gzip only when they own `Accept-Encoding`, so they get the values but not that header.
- **Operator override wins.** A recipe that already sets a user agent with `-A`, `--user-agent` or a `User-Agent` header is left untouched. Applying the profile twice is idempotent, and quoted arguments are preserved byte-for-byte.
- **Canary discipline.** URLs, tokens and links discovered on a target are observations, never fetches. Discovered URLs go through a guard that refuses redirects (`http.ErrUseLastResponse`) and refuses hosts matching canary/honeytoken patterns (`canary`, `honeytoken`, `honeypot`, `tripwire`, `decoy`, `canarytokens`, `dnslog`, `oast`, `interact.sh`, …). The decision is purely local: no DNS lookup, so the check itself cannot fire a DNS canarytoken. Recipe commands are checked the same way before the shell runs.
- **Portal flows use real Chromium.** Authenticated portal work goes through the shipped `playwright-cli` skill, not header spoofing. The scanner profile deliberately does not pretend to be a browser session.

## Capability program (toolset, metadata, objectives, containment)

The full reference is [`docs/capability-program.md`](docs/capability-program.md). The short version:

**Image toolset.** The runtime image ships cloud, directory, and network tools alongside the existing scanner set: `aws`, `gcloud`, `az`, `kubectl`, `cloudfox`, `cloud_enum`, `pacu`, `roadrecon`, `certipy`, `kube-hunter`, `interactsh-client`, `smbclient`, `ldap-utils`, `enum4linux-ng`, `netexec`, the impacket scripts, `xfreerdp`, `redis-cli`, `mongosh`, `snmpwalk`, `showmount`, `socat`, `swaks`, `onesixtyone`, `ssh-audit`, `chisel`, and `jwt_tool`. A build-time `RUN` loop checks `command -v` for every binary the shipped recipes invoke and fails the build if one is missing. Metasploit remains optional behind `WITH_METASPLOIT=1`.

**Capability metadata.** Rules and recipes carry `noise` (0 silent to 5 loud, default 3), `entry` (`none`, `ssrf`, `code-exec`, `low-priv-creds`, `admin`), `produces` (`creds`, `foothold`, `data`, `persistence`), `reversible`, and `preconditions`. The frontier sorts passive work first: intents order by noise ascending, then priority descending, then id ascending, with `depends_on` respected. LLM intents carry no metadata, so they default to noise 3 and never outrank deterministic passive steps at noise 0 to 2.

**Objectives.** Each task stores a machine-checkable stop condition. `GET /api/tasks/{id}/objective` returns the objective and its evaluation; `PUT` accepts `kind`, `min_severity`, and `per_asset`. The default predicate is one confirmed high-or-critical finding per asset, evaluated in Go with no LLM call. The engine stops only when the objective is met and no intent remains open, and it fails open. See also `diminishing_returns_rounds` in the configuration section.

**Containment.** A credential fact requires an on-list `origin_target`. Recording one with a missing or off-list origin is refused, and only a masked hint is stored. Asset tripwire state moves forward only: `normal` -> `tripwire_suspect` -> `excluded`, and both halted states refuse autonomous action.

**New tools.** `ptr_correlate` (bounded reverse and forward DNS), `banner_cve` (banner to nuclei CVE candidates, no network), `ssh_brute` (lockout-safe SSH spray with masked hints), `egress_probe` (outbound TCP verdict and tunnel mode), `aws_capabilities` / `gcp_capabilities` / `azure_capabilities` (CloudFox and CloudPEASS permission maps), `k8s_review` (kube-hunter plus `kubectl auth can-i`), and the cloud enumeration adapters `aws_enum` / `gcp_enum` / `azure_enum`. The Kubernetes capability tool is `k8s_review`; there is no `k8s_capabilities`.

**Recipe packs.** The shipped packs are `recon-recipes`, `service-attack-recipes`, `web-attack-recipes`, `cloud-recipes-aws`, `cloud-recipes-gcp`, `cloud-recipes-azure`, `cloud-recipes-k8s`, `lateral-recipes-ad`, `persistence-recipes`, `privesc-recipes`, `credential-recipes`, `cleanup-recipes`, and `exfil-recipes`. Each is deterministic and LLM-free until its explicit planner handoff.

**OPSEC defaults.** Always on: human-emulation pacing (`behavior`), HTTP scanner realism and the canary guard, honeypot and honeytoken heuristics, and tripwire containment. Opt-in only: `allow_log_tampering` and `allow_destructive_data_ops`, both default `false`.

**Boundary.** Per operator policy, the target list is an auditable record, not an enforcement boundary. Traffic to a target absent from the list is not blocked and does not require operator or guard approval, and FORGE adds discovered targets autonomously. Containment is enforced at credential facts and at the asset gates. See `docs/cairn-autonomy.md`.

## 配置

**数据库**（`config.json`，或用环境变量 `FORGE_PG_DSN` 覆盖）：

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "forge", "password": "yourpass",
    "dbname": "forge", "sslmode": "disable"
  }
}
```

**LLM：** `export ANTHROPIC_API_KEY=sk-...`（或 `OPENAI_API_KEY`），也可在 UI 的“LLM 设置”页面填写。可选环境变量：`FORGE_LLM_PROVIDER` / `FORGE_LLM_MODEL` / `FORGE_LLM_BASE_URL` / `FORGE_LLM_PROXY`。要使用国内或开源模型，把 `FORGE_LLM_BASE_URL` 指向兼容 OpenAI 的端点。

**输出语言：** 本版本会把面向用户的输出强制为所选语言（默认英语），做法是在每个角色的 system prompt 后追加一段由代码固定的小指令（它不会翻译推理主体）。可在“设置”中切换语言，或改写 `agent/prompt.go` 中的该指令（`langDirective`）。

**并发度：** 每个任务启动的 worker 智能体数量可在“系统设置”中调整（默认 3）。

**Human-emulation pacing (`behavior`).** Recipe steps and tool invocations are paced by the default-on `agent/behavior` profile so traffic resembles a person rather than a bot: sampled dwell/think/type delays with jitter, a local-time work-hours window, a bounded concurrency level, inter-host pauses, and randomised port/target order. Only thresholds are configurable. There is no off switch, and any field you omit keeps its built-in default.

```json
{
  "behavior": {
    "dwell_min_ms": 400,
    "dwell_max_ms": 1800,
    "think_min_ms": 900,
    "think_max_ms": 3500,
    "type_min_ms": 120,
    "type_max_ms": 650,
    "inter_host_pause_min_ms": 3000,
    "inter_host_pause_max_ms": 10000,
    "work_hours_start": 9,
    "work_hours_end": 18,
    "max_concurrency": 2
  }
}
```

Durations are milliseconds. `work_hours_start` and `work_hours_end` are local-time hours (`0`–`23`): a start greater than the end crosses midnight (for example `22`–`6`), equal non-zero values mean activity is allowed all day, and an all-zero or omitted pair uses the default `9`–`18` window. `max_concurrency` caps simultaneous target operations (default `2`); a `min` greater than its `max` is clamped so no negative delay can be sampled. Outside the work-hours window the profile throttles activity (an extra inter-host pause per step) instead of blocking the task, so a long engagement is never stalled for hours. The window is checked against the process-local clock; there is no timezone setting.
**Tripwire threshold (`tripwire_suspect_threshold`).** The tripwire is always on; only its escalation threshold is configurable. Unset, zero or negative keeps the built-in default of `2`, where the first suspect fact halts the asset (`tripwire_suspect`) and the second excludes it terminally. Set it to `1` to exclude an asset on the first suspect fact.

```json
{
  "tripwire_suspect_threshold": 2
}
```

**Cloud log tampering (`allow_log_tampering`).** The gate is off by default. While it is off, every cloud tamper recipe reports the gate and emits no provider command at all. Set it to `true` only when the rules of engagement explicitly authorize stopping or disabling audit trails; the recipe then disables only reversible switches (AWS CloudTrail logging, GCP logging sinks, Azure activity-log alerts) and records one machine-readable `inverse_json` line per changed resource so the cleanup pass can restore it. Restoring is never gated.

```json
{
  "allow_log_tampering": false
}
```

**Destructive data operations (`allow_destructive_data_ops`).** Exposing target data to the public is off by default. While the gate is off, the public snapshot share, public bucket ACL and RDS public endpoint helpers emit no command at all and return a typed refusal; the default is a verified no-op, not a config read with no effect. Set it to `true` only when the rules of engagement explicitly authorize publishing data.

```json
{
  "allow_destructive_data_ops": false
}
```

**Diminishing returns (`diminishing_returns_rounds`).** An optional planner stop condition: after N consecutive rounds with no new fact, finding or asset the run may stop on diminishing returns. Unset or `0` disables it, which is the default.

```json
{
  "diminishing_returns_rounds": 0
}
```


**IOC 图 CDN 排除：** IOC 图默认不展开 CDN / 共享托管节点（cloudflare、akamai、fastly、cloudfront、github.io、vercel、herokuapp、alicdn、qiniu 等），被排除的节点会作为 rejected pivot 记录并说明原因。若目标本身确实部署在这些平台上，用逗号分隔的域名白名单强制保留：`export FORGE_IOC_CDN_ALLOW=www.mysite.cloudflare.com,assets.example.github.io`（子域自动匹配）。

**IOC 富化（TLS 证书 / RDAP）：** 任务登记域名时会异步抓取目标 443 端口真实证书（直连，不经记录代理，因此拿到的是目标证书而不是 MITM CA），并对其 IP 做 RDAP 查询（ASN/机构、注册商）。RDAP 为公开协议，限速 1 rps、超时 6s，失败只记 rejected pivot，不重试风暴。需要镜像或替换端点时：`export FORGE_IOC_RDAP_IP_BASE=https://rdap.example/registry`、`export FORGE_IOC_RDAP_DOMAIN_BASE=https://rdap.example`。

**常用参数：** `./start.sh -addr :8787 -proxy :8788`，其中 `-addr` 是前端与 API，`-proxy` 是流量记录代理端口。`-addr` 默认 `127.0.0.1:8787`（仅允许本机连接）；如需服务其他机器，传入显式绑定地址，例如 `:8787`（见下文“首次运行防护”）。

### 模型选择与输出语言

输出语言的约束**由 prompt 指令驱动（`agent/prompt.go` 中的 `langDirective()`），并不是硬编码的上限。** 因此输出能否稳定保持在所选语言，取决于模型能力、角色与上下文。下面的验证数据是在韩语为默认语言时以韩语输出测得的；其他语言呈现同样的趋势。

- **使用能力足够的前沿模型。** 在一轮短验证中，仅对本地隔离沙箱应用生产指令，默认模型 `claude-opus-4-8` 在全部四个角色上都把面向用户的输出保持在韩语，且没有出现拒答。这四个角色是 planner、worker、reporter，以及一次授权沙箱规划请求。`gpt-4o` 在相同场景下同样保持韩语。相比之下，更便宜、更小的模型（例如 `gpt-4o-mini`）会让报告回退到原语言。输出语言质量与模型能力直接相关，因此凡是有人阅读报告的场景，都应使用能力足够的模型。
- **仍存在部分与角色、上下文相关的漂移。** 差异更多体现在角色与输出格式上，而不是语言本身。尤其是 worker 最后那句单句总结这类短输出，可能原样暴露模型的英语思维链；`report_finding` 的结构化字段也可能偏向英语，因为要对应目标应用及其术语。在更早的一轮运行中，`gpt-4o` 的 planner 态势摘要有时也会回退到原语言。在任务指令中明确写出“使用所选语言撰写”，可以提高保真度。
- **为推理模型留出充裕的 `max_tokens`。** 使用独立思考通道的推理模型可能把很小的响应 token 预算全部花在内部推理上，导致面向用户的最终答案为空。这种情况下消失的是答案本身，而不是语言，因此要把该 LLM profile 的 `max_tokens` 设得足够高。

> **OpenAI 兼容路径的 token 上限陷阱。** `gpt-4o` 等 OpenAI 系列模型把响应 token 上限设为 16,384。但 OpenAI 兼容请求带有更大的默认输出上限（32,768），若保持不变，每次调用都会因 `400 (max_tokens is too large)` 失败。此时应**在 LLM 设置页面把该 profile 的 `max_tokens` 调到 16,384 或更低。** Anthropic 系列模型（含默认的 `claude-opus-4-8`）允许 32,768，不会触发该问题。

### 首次运行管理与绑定地址

系统只有一个管理员账户（`FORGE`），其密码可在 `/setup` 创建，也可在启动时通过操作者本地被忽略的 `.env` 文件初始化。

- **密码设置。** `POST /api/auth/init` 只接受密码，首个成功且合法的请求即确立账户。不存在 setup token。无人值守安装时，只在操作者本地被忽略的 `.env` 文件中设置 `FORGE_ADMIN_PASSWORD`（8 个字符以上）；它会在浏览器设置可用之前初始化账户。
- **默认绑定 127.0.0.1。** `forge` 的 `-addr` 默认值以及 `docker-compose.yml` 中的端口发布都只打开回环接口。要从其他机器访问，可使用 `-addr :8787` 或 `.env` 中的 `FORGE_BIND=0.0.0.0`，但应先完成初始设置，并优先采用下文的反向代理布局。在非回环地址上无密码启动会记录一条警告，因为任何来源都能确立首个密码。
- **更改密码会结束所有会话。** token 签名密钥与密码哈希绑定，因此在更改之前签发的 token（来自 UI、`reset-password.sh` 或直接改库）会在数秒内失效。从账户被入侵中恢复时，改完密码后还应检查自定义工具、MCP、LLM 与通知设置。
- **CORS。** `/api` 只应答来自 `FORGE_CORS_ORIGINS`（逗号分隔）中所列来源的跨源浏览器调用。嵌入式 UI 是同源的，所以该值通常为空；默认只允许 `dev.sh` 启动的 `next dev`（`http://localhost:5173`）。

### 反向代理部署（HTTPS / 只暴露 443）

前端与 API/SSE 都由同一个后端端口提供（默认 `:8787`），实时活动流默认**同源**连接。因此无需单独设置 `NEXT_PUBLIC_SSE_BASE`：只向公网暴露 443，把 8787 留在内网即可。

SSE 维持长连接并持续推送事件，所以**必须在反向代理中关闭缓冲**。否则浏览器虽然能连上，却收不到任何事件（活动流会一直显示加载中）。

---

## 系统架构

架构图、用户流程、数据流与证据流见 [`docs/architecture.md`](docs/architecture.md)。启动后在回环地址上会自动打开仪表盘（`FORGE_NO_BROWSER=1` 可关闭）；关闭标签页不会停止任务，重新打开页面即可继续。

FORGE 是一套**由 LLM 多智能体驱动的自主渗透系统。** 它使用单个 Go 后端（内嵌 Next.js 前端）配合 PostgreSQL，智能体能力由 [`norma`](internal/norma) SDK 提供（vendored 版本 v0.4.3）。核心是**双图结构**以及围绕它的两项自主机制：worker 之间的进程级信息交换，以及 planner 的多轮共享 todolist。

### 整体分层

```mermaid
flowchart TB
  subgraph FE["Frontend Next.js (embedded in the single binary via go:embed)"]
    UI["Dashboard · Tasks · Assets · Coverage graph · Traffic · Workspace · System settings"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/*　JWT auth　SSE"]
    ENG["engine scheduling loop"]
    MGR["Manager　task/engine/store lifecycle"]
  end
  subgraph AG["agent (norma SDK)"]
    GO["goals　goal decomposition + scope extraction"]
    PL["planner　the only intent producer"]
    WK["worker　executor ×N"]
    MA["mainagent　human-in-the-loop"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["Asset graph　assets / companies / task_scope"]
    EGRAPH["Exploration graph　exploration_nodes / anchors / activity"]
  end
  subgraph SUB["Supporting subsystems"]
    PROXY["traffic-recording proxy　MITM + CA recording"]
    GUARD["guard / intercept　tool approval gate"]
    ENR["enrich　async DNS / HTTP enrichment"]
    EXT["MCP · skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"records the full Bash / HTTP process"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

- **前端**：Next.js 静态构建产物通过 `go:embed` 嵌入单个二进制。它可视化任务、资产、探索链与覆盖图，并提供 human-in-the-loop 对话。
- **server**：处理 `net/http` 路由、JWT 认证与 SSE；`Manager` 掌管任务、engine 与 DB store 的生命周期。
- **engine**：每个任务运行一个 `plannerLoop` 与 N 个 worker goroutine，负责 intent 分派、超时、暂停与排空。
- **agent**：分为 goals / planner / worker / mainagent；`ToolSet` 把双图暴露为 LLM 工具。
- **db**：用 PostgreSQL（pgx）存储双图；通过 `go:embed` 嵌入的 schema 在每次启动时幂等地建表。
- **support**：记录型 MITM 代理、审批闸门、异步富化，以及 MCP / skills / memory / report。

### 双图：探索图 + 资产图

系统把“目标是什么”与“测到哪一步”拆成两张相互独立、又由锚点连接的图。

- **资产图（全局共享）**：跨任务共享的真相源资产库。节点为 `root_domain / subdomain / ip / service / app / endpoint`，归属于某个 company。父子关系（domain → subdomain → service → endpoint）与去重键全部由程序计算；智能体只提交原始信息。
- **探索图（每任务独立）**：单个任务的“思考与进度”。节点为 `goal / intent / fact / finding / hint`，通过 `spawns / derived_from / yields / proves` 等边连成谱系链。
- **两张图由锚点连接**：`exploration_anchors(node_id, asset_id)` 把 intent、fact、finding 钉到具体资产上。由此既可从探索侧查询某个方向在打哪个资产，也可反查某个资产在本任务中被哪些 intent 测过、产出了哪些 fact，两个方向都通。

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per task · progress chain)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (globally shared · source of truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

> 角色分工：**planner** 读取探索图状态并判断目标，只有在出现尚未覆盖的新方向时才向前沿发出 **intent**。**worker** 接下一个 **intent**，用真实工具执行，把新的资产/fact/finding 写入两张图，然后停止。资产图是共享真相；探索图是每任务的进度链。

### engine 与 intent 生命周期（一个封闭的探索循环）

engine 是**事件驱动**的闭环。图发生变化时唤醒 planner；planner 发出 intent 后，worker 认领并执行，写回结果；这次写入又触发下一轮。循环持续到某个目标被证明（`prove_goal`）。

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as dual graph + activity

  EV-->>P: wake
  P->>DB: read state (graph_overview prefetch + coverage/scope)
  P->>FR: assign 0..N intents (with asset_ids)
  Note over P,FR: most wakes assign 0 — if there is no new direction, it ends
  W->>FR: claimNext to receive one intent
  W->>DB: fetch the intent's asset_ids source assets as initial info
  W->>PX: execute real tools (Kali / Bash / HTTP)
  PX-->>W: response (full process recorded + CA verification)
  W->>DB: record fact / asset / finding + step-by-step activity
  DB-->>EV: graph changed
  EV-->>P: wake again (closed loop)
```

### worker 之间的进程级信息交换

在深度探索中，有价值的观察（某个报错、一段响应片段、一个隐藏参数）常常出现在某个 worker 的**执行过程**里，却没有被记成正式 fact。为避免重复劳动、让后来的 worker 能建立在先前观察之上，worker 可以**检索其他 worker 的进程。**

- `search_all_worker_traces(q)`：按关键词检索同一任务中其他 worker 的执行过程（会自动排除该 worker 自己的 intent 步骤）。命中项带 `intent_id`。
- `list_worker_traces` / `get_worker_trace(intent_id, step_ids=[…])`：先看有哪些 worker 跑过，再拉取指定 worker 特定步骤的完整内容以交换细节。

这样一来，即使探索图里还没有对应的 fact，后来的 worker 也能复用他人进程中的观察。信息在“执行过程”层面于 worker 之间流动，而边界仍然完整（每个 worker 依旧只执行自己那一个 intent）。

```mermaid
flowchart LR
  WA["worker A (intent #12)"] -->|"per-step activity"| ACT[("exploration graph · activity process store")]
  WB["worker B (intent #34)"] -->|"per-step activity"| ACT
  WC["worker C (intent #56)"] ==>|"① search_all_worker_traces(q)"| ACT
  ACT ==>|"② hits in A/B's steps (self excluded)"| WC
  WC ==>|"③ get_worker_trace(intent_id, step_ids)"| ACT
  ACT ==>|"④ return full process content"| WC
```

### planner 的多轮共享 todolist → 稳定的攻击链

真实攻击链往往是一串相互依赖的有序步骤（例如：找到注入点 → 获取凭据 → 横向移动 → 提权），一次性并行派发会把它们搅乱。因此 planner 持有一份**按任务持久化、跨唤醒共享的规划 todolist。**

- planner 是事件驱动的，图一变就唤醒，但**每次唤醒都是全新会话。** 共享 todolist 把串行攻击链**记录一次**，之后各轮**按依赖顺序一次只派发一步 intent**（不会在一轮里提前展开整条链）。
- 每轮只给“前置条件已完成、所依赖的 fact 已存在”的下一步派发 intent，并同步更新列表（把 fact 已满足的步骤标记为完成）。

```mermaid
flowchart TB
  subgraph TODO["shared todolist (persists per task · resident across wakes)"]
    direction LR
    T1["1 injection point　[done]"]
    T2["2 obtain credentials　[in progress]"]
    T3["3 lateral movement　[awaiting prereq]"]
    T4["4 privilege escalation　[awaiting prereq]"]
    T1 -. prereq satisfied .-> T2 -.-> T3 -.-> T4
  end
  R1["round 1 wake　dispatch intent ①"] --> T1
  R2["round 2 (① yields fact)　dispatch intent ②"] --> T2
  R3["round 3 (② yields fact)　dispatch intent ③"] --> T3
```

即使处在“事件驱动 + 无状态会话”的环境中，攻击链也能可靠推进：不重复，也不乱序。这正是 FORGE 自主完成多步攻击链的核心。

---

## 开发

本地开发与测试：

```bash
./dev.sh    # backend (:8787) + traffic proxy (:8788) + frontend next dev (:5173) → http://localhost:5173
```

- 后端：`go run ./cmd/forge`（不加 `-tags embedui` 时前端不嵌入）
- 前端：`cd web && npm run dev`（把 `/api` 代理到后端，支持热重载）
- 测试：`go test ./...`
- Mock 预览（无需后端）：`cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

## Windows 控制台 UTF-8

在代码页不是 UTF-8 的 Windows 控制台中，CJK 文本会显示为 `??`。这是**显示**问题，不是数据丢失：存储的字节、日志文件与 API 响应都是 UTF-8，在 Web UI 中能正确渲染。可按会话用以下任一方式修复：

- cmd 与 PowerShell：在启动服务器或读取日志前执行 `chcp 65001`。
- PowerShell：为当前会话设置 `[Console]::OutputEncoding = [System.Text.Encoding]::UTF8`。

`start.bat` 已经为它启动的控制台选择了 UTF-8。

## 引导包装脚本(bootstrap)

`bootstrap.sh` / `bootstrap.ps1` 只是 `forge bootstrap` 的薄封装:所有参数原样透传,脚本本身不解析任何 flag。

`forge bootstrap` 依次执行 7 个阶段:`preflight`、`web`、`embed`、`binary`、`discovery`、`config`、`start`。`preflight` 检查 Go 与 npm,并在未设置 `FORGE_PG_DSN` 时检查 `docker compose`。

```sh
# POSIX sh
./bootstrap.sh --dry-run
```

`--dry-run` 只打印计划,**不写入任何文件**,也不构建、不启动。其余可用参数:`--skip-web`、`--skip-build`、`--no-start`、`--addr`、`--proxy`。

```sh
# 只打印 7 个阶段的计划
./bootstrap.sh --dry-run

# 只重建前端与嵌入,跳过二进制构建,不启动
./bootstrap.sh --skip-build --no-start

# 构建完成后不启动服务
./bootstrap.sh --no-start
```

```powershell
# PowerShell 7:参数经 @args 原样透传
pwsh -File bootstrap.ps1 -dry-run     # Go flag 单横线写法
pwsh -File bootstrap.ps1 --dry-run    # 双横线等价
```

> 注意:`-DryRun` 这种驼峰写法不是有效 flag,Go 的 flag 解析区分大小写。

二进制查找顺序:`FORGE_BIN` → `dist/<GOARCH>/forge(.exe)` → 仓库根目录 `forge.exe`(sh 还会查 `forge`)→ PATH 中的 `forge` → 本机装有 Go 时回退到 `go run ./cmd/forge bootstrap`。因此全新检出无需预先构建任何二进制;`binary` 阶段会自行编译。`npm ci` 也由 `web` 阶段执行,不要求已有的 `node_modules`。可用 `FORGE_BIN` 覆盖查找结果:

```sh
FORGE_BIN=/opt/forge/bin/forge ./bootstrap.sh --dry-run
```

```powershell
$env:FORGE_BIN = 'C:\tools\forge.exe'
pwsh -File bootstrap.ps1 --dry-run
```

既没有二进制、也没有 Go 时以退出码 2 结束,并提示先构建 `dist/<arch>/forge`。

在 Windows 上,`binary` 阶段写出的是 `dist/<arch>/forge.exe`(例如 `dist/amd64/forge.exe`),包装脚本按 `.exe` 后缀查找。

全新检出的端到端流程是:构建前端与二进制、写入种子配置、启动服务,然后 `/api/health` 返回 200。`start` 阶段会占用前台,健康检查请在另一个终端执行:

```sh
./bootstrap.sh
# 另开终端
curl -fsS http://127.0.0.1:8787/api/health
```

PowerShell 下把第一条命令换成 `pwsh -File bootstrap.ps1`。
