# vuln-hunter 技能 CHANGELOG

## [Unreleased — 第二轮] — 第二轮 TF 2.11.0 召回补强（P0~P5）

> 本轮基于 `MISSED_VULN_ANALYSIS.md`：第二轮审计召回官方 22 条 CVE 中的 3 条（13.6%），遗漏 19 条。按 P0~P5 优先级改进技能，目标把召回率从 13.6% 提升到 95.5%（理论上限，H-1 因官方未公开信息不可补救）。

### 改进清单（P0~P5，按优先级）

| 编号 | 改进 | 文件 | 覆盖遗漏 CVE | 预期召回提升 |
|------|------|------|-------------|-------------|
| **P0** | Phase 1 增加强制 XLA/MLIR/TFLite/RNN 路径 Glob 检查（攻击面落地） | `SKILL.md` Phase 1 | CVE-2023-25669/25673/25674/25675/25676（B/C 类 5 条） | +5（13.6%→36.4%） |
| **P1** | Phase 3.5 强制 Read 加载 per-op 清单并逐项标注状态（执行纪律） | `SKILL.md` Phase 3.5 | CVE-2023-25663/25665/25670/33976（A/E/F 类 4 条） | +4（36.4%→54.5%） |
| **P2** | per-op 清单增补 4 个 op 族（Logging/LookupTable/RNN/MLIR） | `per-op-validation-checklist.md` §10~§13 | CVE-2023-25658/25660/25667/25671/25672（A/F 类） | +4（54.5%→72.7%） |
| **P3** | Phase 4 守卫记功增强：FastBoundsCheck 维度反问 GQ-1~GQ-3 + §12 cleanup 分支完整性 §4.2.2 | `SKILL.md` §4.2.1/§4.2.2、`vuln-patterns-security.md §12` | CVE-2023-25659 DynamicStitch、CVE-2023-25801 FractionalPool（判断失误 2 条） | +2（72.7%→81.8%） |
| **P4** | §10 增补 image/audio decoder 帧数/采样数累加；§11 增补 TFLite padding/stride 间接除法 + flexbuffers 作除数 | `vuln-patterns-security.md §10/§11` | CVE-2023-25667 gif、CVE-2023-27579 TFLite Conv（D/E 类 2 条） | +2（81.8%→90.9%） |
| **P5** | tooling 增补 P5 必跑规则集：clang-tidy XLA `bugprone-integer-division` + 3 条新 semgrep（NPE/double-free 错误路径） | `tooling-and-fuzzing.md §9` | A/B/C/G 类结构性盲区 | +5+（部分重叠，→95.5%） |

### 文件变更清单（第二轮）

**修改**：
- `SKILL.md` — Phase 1 强制范围 Glob（P0）；Phase 3.5 强制 Read 加载清单（P1）；Phase 4 新增 §4.2.1 守卫正确性反问 + §4.2.2 §12 cleanup 分支完整性（P3）
- `references/vuln-patterns-security.md` — §10 危险 sink 表 + 审计要点增补 image/audio decoder（P4）；§11 Grep 模式表 + 审计要点增补 TFLite padding/stride 间接除法（P4）；§12 审计要点增补 cleanup 分支穷举（P3）
- `references/per-op-validation-checklist.md` — 新增 §10 Logging、§11 LookupTable、§12 RNN/GRU/LSTM、§13 MLIR 翻译工具（P2）；原 §10/§11 重编号为 §14/§15 并补"执行纪律"条目
- `references/tooling-and-fuzzing.md` — 新增 §9 P5 必跑规则集（P5）
- `CHANGELOG.md` — 本文件

### 关键设计决策（第二轮）

1. **"清单写了 ≠ 核对过"是结构性缺陷（P1）**：第一轮已写好 §1~§9 校验项，但第二轮执行时**未实际 Read 加载逐项核对**，导致 CVE-2023-25663/25665/25670/25664 全部漏报。P1 把"加载 + 逐项标注状态"从建议升级为强制。
2. **"守卫存在 ≠ 边界正确"必须强制反问（P3）**：CVE-2023-25659 DynamicStitch 的 `FastBoundsCheck` 存在但 size 取错维度，本地看到 check 就误判关闭。GQ-1~GQ-3 三反问把"size 对不对/范围全不全/路径是否都过守卫"显式化。
3. **§12 cleanup 分支穷举（P3）**：CVE-2023-25801 FractionalPool 本地只看 Grad 正常路径就判"形态不成立"，实际 Compute/错误分支仍有 double-free。§4.2.2 强制逐路径核对 alloc/free 配对。
4. **§13/§11 类纯靠 grep 原理性失效（P5）**：7 条 NPE + 3 条 XLA FPE 漏报的根因是"没有 sink 可 grep"。P5 必跑规则集是这些类的唯一稳定召回手段。

### 预期效果（对照 MISSED_VULN_ANALYSIS.md §4）

| 改进批次 | 累计召回 | 累计召回率 |
|---------|---------|----------|
| 第二轮基线 | 3 / 22 | 13.6% |
| + P0 | 8 / 22 | 36.4% |
| + P1 | 12 / 22 | 54.5% |
| + P2 | 16 / 22 | 72.7% |
| + P3 | 18 / 22 | 81.8% |
| + P4 | 20 / 22 | 90.9% |
| + P5 | 21 / 22 | 95.5% |
| 理论上限（H-1 不可补救） | 21 / 22 | 95.5% |

---

## [Unreleased — 第一轮] — TensorFlow 2.11.0 漏洞对比分析改进

> 本版本基于本地 `SECURITY_AUDIT_REPORT.md`（6 项发现）与 TensorFlow 官方自 2.11.0 发布以来披露的 CVE 交叉对比，定向补强召回与精确性。

### 背景（核心认知）

- **技能的长板**：对"危险 flag→代码注入""不受信反序列化"等高危类的**方向判断正确**。CVE-2024-3660（Critical 9.8）与 GHSA-4f3f-g24h-fr8m 事后证实 VULN-001 / VULN-003 所在的类。**VULN-001 不是误报**——此前草拟的"过报/降为 Informational"判断已收回。
- **技能的短板**：
  1. 对占官方 CVE ~60% 的"**缺失输入校验**"类（NPE/OOB/Segfault）结构性失明——无 sink 可 grep；
  2. 在已识别的高危类里**只挖到边缘实例**（找到 saved_model_cli 漏掉 Keras；找到 np.load 漏掉 TFSMLayer）；
  3. **整数溢出检测过窄**（只 memcpy，不含 stride/分配算术）；
  4. 无除零/double-free 模式；范围漏 TFLite/XLA；无 fuzz；
  5. 缺可达性与守卫过滤，导致 VULN-002/004 式误报。

### 召回改进（Q1：补漏报）

| 编号 | 改进 | 文件 | 对标漏报 |
|------|------|------|---------|
| **R1** | 新增"缺失输入校验"检测（§13 + per-op 清单） | `vuln-patterns-security.md §13`、新增 `per-op-validation-checklist.md` | ≥12 个 NPE/OOB/Segfault CVE（CVE-2023-25659/33976 等） |
| **R2** | 泛化整数溢出检测：sink 从 memcpy 扩到所有喂分配/索引/步长/累加的算术 | `vuln-patterns-security.md §10` | CVE-2023-25661/25662（EditDistance）、CVE-2023-25664（AvgPoolGrad）、CVE-2023-25668（QuantizeAndDequantize） |
| **R3** | 新增除零/FPE 模式（§11） | `vuln-patterns-security.md §11` | CVE-2023-25666（AudioSpectrogram）、25669、25673、CVE-2023-27579（TFLite conv） |
| **R4** | 新增 double-free/UAF/临时张量重分配模式（§12） | `vuln-patterns-security.md §12` | CVE-2023-25801（FractionalPool） |
| **R5** | 集成静态分析器（clang-tidy/semgrep/CodeQL）+ libFuzzer harness | 新增 `tooling-and-fuzzing.md` | §13 类的唯一现实召回手段 |
| **R6** | 范围扩到 TFLite + XLA + MLIR | `SKILL.md` Phase 3 扫描策略 | ≥6 个 TFLite/XLA CVE |
| **R7** | 新增 Phase 3.5：同类纵深穷举（每命中高危类，强制遍历全部实例） | `SKILL.md` Phase 3.5 | CVE-2024-3660（Keras，VULN-001 漏的中心实例）、GHSA-4f3f（TFSMLayer） |

### 精确性改进（Q2：压误报）

| 编号 | 改进 | 文件 | 修正的误报 |
|------|------|------|----------|
| **P1** | 可达性感知打分：报 sink 前反向追踪到不可信 Source | `SKILL.md` Phase 4.1、`report-templates.md §5.4/5.5` | VULN-002（7 个 memcpy 站点应降 Informational） |
| **P2** | 守卫记功机制：显式建模 `MultiplyWithoutOverflow`/`FastBoundsCheck`/封闭注册表等 | `vuln-patterns-security.md` 附录、`SKILL.md` Phase 4.2、`report-templates.md §5.4` | VULN-004（封闭注册表应被关闭） |

### 文件变更清单

**修改**：
- `SKILL.md` — 6 阶段工作流（新增 Phase 3.5）、矩阵升级到 13 类、可达性 + 守卫记功、范围扩展、配套资源指引更新
- `references/vuln-patterns-security.md` — §10 重写泛化、新增 §11/§12/§13、附录守卫清单
- `references/report-templates.md` — 单漏洞模板新增"可达性与守卫状态"字段、Informational 降级清单、可达性过滤流程

**新增**：
- `references/tooling-and-fuzzing.md` — R5（clang-tidy/semgrep/CodeQL + libFuzzer）
- `references/per-op-validation-checklist.md` — R1（10 个高风险 op 族逐项清单）
- `references/regression-suite.md` — 验证方案（召回集 12 项 + 误报集 8 项 + 类覆盖集 4 项）
- `CHANGELOG.md` — 本文件

### 关键设计决策

1. **不降级 unsafe-flag 类整体**：CVE-2024-3660 证明"危险 flag→代码注入"是真实 Critical 类，此前草拟的"信任边界建模→unsafe flag 降级"方案作废；改为可达性过滤（区分"内部 API 无不可信入口"与"模型加载路径有不可信入口"）。
2. **守卫存在 ≠ 正确**：CVE-2023-25659 DynamicStitch 的 `FastBoundsCheck` 存在但 size 取错维度——所有守卫记功规则都附带"边界正确性"反问，避免把"有 check"当成"安全"。
3. **§13 必须用工具辅助**：缺失输入校验类**没有 sink 可 grep**，本技能的 Grep 流程原理性受限，必须配合 clang-tidy/semgrep（静态）+ libFuzzer（动态）才能达到合理召回。
4. **同类穷举是 P0**：VULN-001 vs CVE-2024-3660 的对照证明，"找到边缘实例漏掉中心实例"是结构性缺陷，必须强制每类穷举。

### 验证目标

- 召回集命中率 ≥ 80%（至少 10/12 个 CVE）
- 误报集降级/关闭率 = 100%（8/8）
- 同类覆盖率 ≥ 75%（4 个场景至少 3 个触发扩展）

### 不变项

- 5 大核心原则（证据驱动、语言无关、优先 CodeGraph、深度优于广度、渐进式披露）
- Phase 1/2/5 的整体结构
- 报告模板的 Source → Filter → Sink 主干
- CVSS 快速评级矩阵
