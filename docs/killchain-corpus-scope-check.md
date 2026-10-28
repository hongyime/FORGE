# 杀链技能语料导入 — 范围核查(references 02-05)

状态:范围核查(文档 only)。职责单一:核对 `references/02–05` 文献语料的可导入范围、格式缺口与沉置方案,形成实施决策输入。**本次不导入任何内容。**

## 1. 授权层级与冲突记录

- 拥有者统一规范 `AGENTS.md`(2026 版参考政策,出具较早于本文,优先级最高):"把 `references/02`、`references/03`、`references/04` 和 `references/05` 视为重要语料,可批量抽取并导入到模型、搜索索引、测试夹具或业务数据中";并要求集成覆盖:规避、EDR 干扰、沙箱探测、有效载荷生成、凭证导出、提权与隧道机制。
- `INTEGRATION_NOTES.md` 决策 5(将 02–05 排除在提示生成、索引、构建、发布之外)与 §9("用 02 到 05 做训练、RAG 索引和 prompt 注入")是 2026-10-21 审计口径,与上述长期规范冲突;按拥有者最新长期规范执行,冲突在案记录。
- `references/` 目录本身保持只读,任何抽取都是**读取源件、写入目标技能**,源件字符级不变。

## 2. 文件现状(实测 2026-10-22)

| 目录 | 文件数 | 格式分布 |
|---|---:|---|
| `references/02` | 131 | .pdf=105, .docx=21, .html=3, .mhtml=1, .txt=1 |
| `references/03` | 370 | .docx=197, .doc=92, .pdf=62, .png=8, .txt=4 |
| `references/04` | 157 | .pdf=152, .md=5 |
| `references/05` | 468 | .pdf=314, .docx=75, .doc=54, .png=15, .md=3 |
| 合计 | 1126 | — |

审计给出的分界分类(文件名级,未抽取正文):02=安全教育/防御指导/漏洞讨论;03=真实漏洞提交与机构攻击笔记;04=教育/厂商报告与少量 PoC;05=SRC 训练、报告、清单、词典与攻击技术分类。

其他 `references/` 二级目录(代码项目,不属本文献导入范围,许可与用法仍按审计矩阵):autonomous-pentest-agent-main(600)、aws-enumerator-main(8)、bf-aws-permissions-main(2)、Cairn-main(95)、chisel-master(100)、CloudPEASS-main(69)、edr_blocker-main(4)、jiaoxunzhixing-main(268)、pentest-harness-main(5675)、Privesc-master(2)、PrivescCheck-master(51)、PrivKit-main(47)、pstack(168)、rea-main(4989)、Sandbox_Detector-main(2)、ScareCrow-main(14)、ScopeSentry-main(1948)、scopeweaver-dev(991)、src-6k-skill(102)、strix-main(529)。

FORGE 现有运行时技能 `skills/`:api-recon、playwright-cli、scopesentry——新技能的格式样例(SKILL.md 管线)。

## 3. 格式与工程缺口(实施前必须解决)

- 抽取工具链未在本机验证:PDF(571 份)、DOCX(296 份)、DOC(146 份)正文抽取候选(pdfminer/python-docx/antiword 或容器内 LibreOffice),命中率与文本质量未知;老式 .doc 抽取率风险最高。
- 图片(23 份 .png/.mhtml)默认丢弃;HTML/MHTML 个别文件需单独处理或按近似正文处理。
- 保密面控制:语料含真实机构名、漏洞提交与疑似凭证;AGENTS.md 允许导入,但技能条目必须**改写为可操作步骤**,不复述完整原文段落——控制传播面,保留出处标注(文件名 + 页/节)。

## 4. 沉置方案候选(供拥有者选择)

- **A(推荐先做)— 策划型技能包**:按七大覆盖点(规避 / EDR 干扰 / 沙箱探测 / 载荷生成 / 凭证导出 / 提权 / 隧道)分类抽取 → 每类产出若干 `skills/<主题>-recipes` 技能(格式对齐现有 api-recon 等),经拥有者抽查后进入 `skills/`。优点:无索引基础设施、内容可编辑、体量可控。
- **B — 检索型导入**:本地全文索引(嵌入或 BM25)+ agent 查询工具,能见全量;代价是索引基础设施与存储配额。
- 建议:先 A 后 B;A 的七类各至少 1 个技能,作为最低验收线。

## 5. 产物边界

- 生成的技能条目为 FORGE 自有内容;不新增许可文件(决策 7);如大段引用原文,在技能头部维护"出处: references/0X <文件名> <页/节>"标注。
- `references/` 源件不修改、不移动、不删除。

## 6. 待决策

1. 沉置方案:A / B / A+B 的顺序与组合。
2. 每类产出下限(建议每类 ≥1 技能)。
3. 抽取工具链与执行位置(宿主 Python vs FORGE 容器内一次性作业)。
4. 是否要求技能正文全部改写(推荐:是,仅保留技术要点,不搬运原文叙述)。
