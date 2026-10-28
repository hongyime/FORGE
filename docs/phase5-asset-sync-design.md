# FORGE 集成设计记录 — 资产同步(ScopeSentry 方向)(Phase 5)

状态:设计记录(文档 only),待拥有者逐项批准后实施。依据 `INTEGRATION_NOTES.md` §5 D(“需先定义资产同步契约及来源”)与 §4 矩阵(ScopeSentry Value 3 / Risk 4,仅有前端 license、根许可未明;scopeweaver-dev Value 4 / Risk 4,缺根许可证,Go 模块明示上游 FORGE)。

## 1. 授权

- 方向:FORGE 资产图(全局共享真相源)与外部资产平台(ScopeSentry 系)的增量同步。
- 硬界(审计 §9):不得替换 FORGE 双图;资产图保持唯一真相源;同步只做增量搬运,不改写去重语义。
- 数据离开本机需要拥有者授权;默认禁用,直到拥有者在设置中显式开启。

## 2. 许可复核

- ScopeSentry:仅有前端 license、根源未明 → **不复制任何代码**,仅做行为/契约研究。
- scopeweaver-dev:缺根许可、Go 模块明示上游 FORGE → 仅行为对比,来源待拥有者澄清前不集成。
- 决策 7(RETAINED)下不新增许可文件;未来若获准引入 MIT 组件,NOTICE 原样保留。

## 3. 同步契约(待批准草稿)

- 方向二选一(建议先做单向出站,最小面):
  - **出站推送**:FORGE 资产图变更 → ScopeSentry API 资产写入;
  - (二期再评)双向拉取:ScopeSentry 发现 → FORGE,经 enrich 管道去重后以外部来源入图。
- 键与去重:沿用资产图程序计算的父子关系与去重键;外部 ID 仅作 provenance 元数据,不参与去重判定。
- 冲突:字段级 last-write + provenance 优先级(FORGE 内部事实 > 外部来源);同步失败不回写损坏数据。
- 传输:同步客户端具备限速与失败重试(复用 HTTP profile 重试配置的 connect 语义,不嵌 LLM 流重试)。

## 4. 凭证与配置

- ScopeSentry 系凭证仅存 FORGE 服务器端(既有 setting 存储管线,列表仅暴露提示),不进入 agent 工具面;不读取浏览器/CLI/云凭证库。
- 凭证或端点变更 → 缓存失效,热应用(与现有 settings 语义一致)。

## 5. 威胁模型

- 同步是受控只读监听 + 有限写入,不执行远程指令,不创建远端资源(仅资产记录)。
- 网络出站仅指向拥有者配置的同步端点;记录源域名与时段,便于事后审计。

## 6. 数据留存

- 同步批次日志(端点、batch id、计数、错误分类)入 server 日志;资产入图标 provenance=sync:<平台>。
- 对端凭证绝不写入日志或 llmrec。

## 7. 测试要点

- 契约 fixture 单测(对象映射 / 去重 / 冲突 / provenance);限速与退避;凭证不落日志断言;开关关闭时零出站断言。

## 8. 开放项

- ScopeSentry 后端 API 摸底(其 Go 侧服务与鉴权)未做,需来源确认后启动。
- 拥有者决定:单向/双向、默认开关状态、同步频率与批量上限。
