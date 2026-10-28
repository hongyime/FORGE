# FORGE 集成设计记录 — REA(逆向工程)MCP 互操作(Phase 5)

状态:设计记录(文档 only),待拥有者在 Phase 5 按项目逐项批准后实施。依据 `INTEGRATION_NOTES.md` §5 D、§7 Phase 5 与 §4 参考矩阵(rea-main 行)。许可复核:MIT。

## 1. 授权

- 审计定位:rea-main = 本地逆向工程 CLI/MCP 与证据来源(Value 3 / Risk 3,MIT,审计建议“偏好 MCP 互操作,可选代码导入”)。
- 拥有者 7 项决策(2026-10-22)未显式点名 REA;按工作包 D “每项单独批准”的约定,本记录只立项,不实施。
- 逆向目标必须落在拥有者给定的授权目标范围内(仓库不变量:攻击能力需明确书面授权与隔离目标范围)。

## 2. 许可复核

- MIT:允许引入适配层代码,但须保留原 LICENSE/NOTICE 文本(决策 7 “RETAINED. DO NOT ADD LICENSE.”),不得新增或改写许可文件。
- 首选**零代码复制**:通过 MCP 协议互操作,而不是复制 rea 运行时(与审计建议一致)。

## 3. 集成设计(最小暴露面)

- `rea` 以外部可执行/MCP 服务器接入 FORGE 现有 MCP 客户端配置(自定义 tool 注册路径),工具面最小化:只开放分析型工具(反汇编、strings、函数枚举、证据导出),不开放写入/执行型工具。
- 三态就绪(与 CLI 工作包同一语义):可执行文件存在 → MCP server 可启动 → 分析引擎自检通过。探测结果不持久化、不读凭证,UI 三态呈现。
- 进程纪律复用 Phase 3 设计(§5)与 `server/customtool.go` 先例:`exec.LookPath` 发现、`exec.CommandContext`、参数数组禁 shell、有界 stdout/stderr、ctx 取消 kills 进程树、env 白名单。
- 分析结果作为证据线索进入探索图(fact/finding),来源标注 provenance=rea。

## 4. 威胁模型

- 本地进程,无云副作用;网络出站仅限拥有者授权目标;MCP 工具结果进入 FORGE 图谱前走 evidence 管道。
- 不读取浏览器/CLI/云凭证库;不持久化任何 token;凭证不入 agent 可见面。

## 5. 数据留存

- 逆向产物(反汇编文本、函数清单、注释、导出的证据物)按 evidence 生命周期保留于工作区;不是 LLM 调用,不进 llmrec。

## 6. 测试要点

- MCP 连接与工具 schema 校验;超时/取消;输出截断上限;results 入图 provenance 断言;假二进制冒烟(reuse Phase 3 fake-exe 手法)。

## 7. 开放项

- `rea` 二进制的提供与版本 pin(拥有者批准安装方式;`references/` 保持只读,其内副本不安装)。
- rea 自身引擎依赖(本地分析器)是否在 FORGE 镜像内可用,需环境实验。
