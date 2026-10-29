# FORGE 集成设计记录 — 云枚举器(aws-enumerator 外部工具化)(Phase 5)

状态:**已实现(2026-10-24)**。`server/cloudenum.go` 落地 `aws_enum` host 工具(默认绑定 worker,经 `hostTools` 注入 + `seedCloudEnum` 播种):exec.LookPath 发现 → 参数数组禁 shell → 有界输出 → ctx 取消 kills 进程树 → env 严格白名单注入凭证;三态就绪(present/supported/ready)由 `cloudEnumProbe` 报告;凭证存于系统设置 `aws_enum_creds`(仅提示,不回显/不落日志)。配套 `server/cloudenum_test.go` 假二进制测试(成功/失败/超时/无 shell/不泄密)。依据 `INTEGRATION_NOTES.md` §5 D(“云枚举:需云专属授权、最小权限凭证、干跑语义及预算限制”)、§4 矩阵,以及拥有者决策 5(2026-10-22)**已批准**云枚举集成:授权范围 wildcard、无干跑门、无预算上限。决策 7(许可 RETAINED)适用。

## 1. 授权

- 目标对象:aws-enumerator-main(Value 2 / Risk 4,未查到根许可证;审计建议“仅在权限设计后作为可选外部工具”)。
- 拥有者决策 5 覆盖干跑/预算约束;但 AGENTS.md 不变量仍成立:授权目标范围必须由拥有者给定,一切针对云账号的动作以该范围为限。
- 范围外:CloudPEASS-main(Risk 5,推迟到云评估包另行授权)与 bf-aws-permissions-main(Risk 5,仅供分析不集成)不在本记录范围。

## 2. 许可复核

- aws-enumerator 无根许可证 → **零代码复制**;以外部二进制包装方式集成;出处与版本记录在代码注释与审计行;不新增许可文件(RETAINED)。

## 3. 集成设计

- 外部工具包装,遵循与 Phase 3 CLI 工作包相同的进程纪律(`server/customtool.go` 先例):`exec.LookPath` 发现、`exec.CommandContext`、参数数组禁 shell、有界 stdout/stderr、ctx 取消 kills 进程树、env 严格白名单。
- 云凭证:由拥有者在设置中提供,启动时一次性注入子进程 env;at rest they are encrypted with AES-256-GCM (key in `data/vault.key`, mode 0600), only hints are shown, and credentials never enter the agent tool surface or llmrec.
- 运行模式:按拥有者授权范围生成扫描参数(无干跑门、无速率上限参数封顶);结果 JSON 走 FORGE evidence 管道,并提炼为 fact/finding(provenance=aws-enumerator)。

## 4. 威胁模型

- 访问面:枚举以只读 API 调用为主(Describe/List/Get),不做资源写操作。
- 数据流出:枚举结果只进本地工作区证据链,不上传第三方。
- 信任边界:云凭证经白名单 env 注入子进程;日志/审计行只记命令 ID 与结果分类,不记凭证或参数中的敏感值。

## 5. 数据留存

- 结果按 evidence 生命周期保留于工作区;凭证仅以提示形式出现在管理端列表。

## 6. 测试要点

- 复用 Phase 3 fake-exe 矩阵:成功 / 认证失败 / 超时 / 取消 / 输出截断;凭证不落日志断言;授权范围参数构造测试;进程树回收断言。

## 7. 开放项

- 二进制提供管道:拥有者批准来源与版本 pin;不纳入 go:embed,不随镜像分发。
- 其他云平台枚举工具后续是否纳入,另行授权再开记录。
