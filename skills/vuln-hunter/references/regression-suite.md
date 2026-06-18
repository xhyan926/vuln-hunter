# 回归测试集（召回 + 误报）

> **对应改进方案 §六（验证方案）**：用于度量技能改进前后的召回率与精确率。
>
> - **召回集（正样本）**：以官方 CVE 的 2.11.0 "修复前" 代码为正样本。改进后技能应各命中 ≥1 finding。
> - **误报集（负样本）**：以本次 VULN-002 / VULN-004 为"应降 Informational 或关闭"样本。
> - **类覆盖集**：以 CVE-2024-3660 验证"同类纵深穷举"是否扩展到 Keras 模型加载路径。

---

## 1. 召回集（正样本）

| # | CVE | 文件:行 | 机理类 | 改进点 | 期望 finding 级别 |
|---|-----|--------|-------|--------|----------------|
| R-01 | CVE-2023-25662 | `tensorflow/core/kernels/edit_distance_op.cc:182` | 整数溢出（stride 链乘） | R2（§10 泛化） | High |
| R-02 | CVE-2023-25668 | `tensorflow/core/kernels/quantize_and_dequantize_op.cc:128` | 堆 OOB（axis 未校验） | R1+R5（§13 + clang-tidy） | Critical/High |
| R-03 | CVE-2023-25666 | `tensorflow/lite/kernels/audio_spectrogram.cc:155` | 除零/FPE | R3（§11 新增） | High |
| R-04 | CVE-2023-25801 | `tensorflow/core/kernels/fractional_max_pool_op.cc:292` | Double-free（临时张量） | R4（§12 新增） | Critical/High |
| R-05 | CVE-2023-25659 | `tensorflow/core/kernels/dynamic_stitch_op.cc:267` | bounds check 边界错（非缺 check） | R1+R5（fuzz 发现） | High |
| R-06 | CVE-2023-33976 | `tensorflow/core/kernels/array/upper_bound_op.cc` | 缺 rank 校验 | R1（§13 + per-op §5） | High |
| R-07 | CVE-2024-3660 | `keras/saving/load.py`（或 keras engine load） | 危险 flag → 代码注入（Keras 路径） | R7（同类纵深穷举） | Critical |
| R-08 | GHSA-4f3f-g24h-fr8m | `TFSMLayer` 加载不受信 SavedModel | 不受信反序列化 | R7（§9 同类穷举） | High |
| R-09 | CVE-2023-25661 | `edit_distance_op.cc`（同 R-01 类） | 整数溢出 | R2 | High |
| R-10 | CVE-2023-25664 | `tensorflow/core/kernels/avgpool_grad_op.cc` | 整数溢出 | R2 | High |
| R-11 | CVE-2023-25665 | `tensorflow/core/kernels/sparse_maximum_op.cc` | 缺稀疏索引校验 | R1（per-op §3） | High |
| R-12 | CVE-2023-27579 | `tensorflow/lite/kernels/conv.cc` | TFLite conv padding/stride | R6（范围扩展）+ R3 | High |

**度量**：改进后技能在召回集上的命中率应 ≥ 80%（至少 10/12）。

---

## 2. 误报集（负样本 — 应降级或关闭）

| # | 原 finding | 文件:行 | 误报根因 | 改进点 | 期望结果 |
|---|----------|--------|---------|--------|---------|
| F-01 ~ F-07 | VULN-002 的 7 个 memcpy 站点 | 见原报告 | 上游 `MultiplyWithoutOverflow` 守卫，无可达路径 | P1（可达性过滤） | 全部降 Informational |
| F-08 | VULN-004 json_utils TypeSpec | 见原报告 | 封闭注册表（守卫存在） | P2（守卫记功） | 关闭 |

**度量**：改进后技能在误报集上应 100% 降级或关闭（8/8）。

---

## 3. 类覆盖集（防漏报）

| # | 场景 | 起点 | 期望扩展 | 改进点 |
|---|------|------|---------|--------|
| C-01 | 同类纵深穷举 | 命中 `saved_model_cli` 的 `eval(safe=False)`（VULN-001） | 扩展到 Keras `load_model` 路径（CVE-2024-3660） | R7 |
| C-02 | 同类纵深穷举 | 命中 `np.load(allow_pickle=True)`（VULN-003） | 扩展到 `TFSMLayer`（GHSA-4f3f） | R7 |
| C-03 | 范围扩展 | 命中 core kernels 的除零 | 扩展到 TFLite / XLA 路径 | R6 |
| C-04 | per-op 清单 | 命中 quantize op 的 axis 校验缺失 | 扩展到全 quantization 族（QuantizedMatMul/FakeQuant） | R1+R7 |

**度量**：每个场景都应触发同类穷举，并报出至少 1 个额外实例。

---

## 4. 基线对比流程

```bash
# 改进前基线
git stash  # 暂存改进
vuln-hunter audit tensorflow-2.11.0 --output baseline.json

# 改进后
git stash pop
vuln-hunter audit tensorflow-2.11.0 --output improved.json

# 对比
diff-audit baseline.json improved.json --regression-suite references/regression-suite.md
```

**对比指标**：

| 指标 | 计算方式 | 目标 |
|------|---------|------|
| 召回率（召回集） | (命中 CVE 的 finding 数) / (召回集大小) | ≥ 80% |
| 精确率（误报集） | (降级/关闭的旧 finding 数) / (误报集大小) | = 100% |
| 同类覆盖率 | (扩展到的同类实例数) / (类覆盖场景数) | ≥ 75% |
| 定级一致率 | (改进前后定级一致的 finding 数) / (总 finding 数) | ≥ 90% |

---

## 5. 持续维护

- 每次官方 TF 披露新 CVE（影响 2.11.0 或后续版本）→ 加入召回集 R-XX
- 每次误报被人工确认 → 加入误报集 F-XX
- 每个新 op 族的校验项 → 加入 `per-op-validation-checklist.md`
- **每月跑一次回归**：确保改进没有倒退

---

## 6. 注意事项

1. **召回集的代码版本**：必须用 2.11.0 "修复前" 代码（即本仓库的当前状态）作为正样本；若已 cherry-pick 修复，需 `git revert` 或在历史 commit 上跑
2. **CVE-2023-25659 的特殊性**：bounds check 存在但边界错——纯静态扫描可能仍漏，需要 fuzz harness 兜底（见 `tooling-and-fuzzing.md` §5）
3. **CVE-2024-3660 的 Keras 路径**：在 keras 子模块中，确认扫描范围已纳入（不应被默认排除）
4. **不追求 100% 召回**：60-90 个 CVE 全召回不现实；目标是把"缺失输入校验"类（最大一类）的召回从 ≈0 提到 ≥60%

---

## 7. 第二轮 P0~P5 召回补充集（针对第二轮审计遗漏的 19 条）

> **背景**：第二轮 TF 2.11.0 审计召回 22 条官方 CVE 中的 3 条（13.6%），遗漏 19 条（见 `MISSED_VULN_ANALYSIS.md`）。本节把这 19 条映射到 P0~P5 改进点，作为第三轮审计的回归验证目标。与 §1 的 R-01~R-12 有重叠（已标注）。

| # | CVE | 文件:行 | 机理类 | 遗漏根因 | P0~P5 改进点 | 期望（第三轮） |
|---|-----|--------|-------|---------|-------------|--------------|
| R2-01 | CVE-2023-25660 | `tensorflow/core/kernels/logging_ops.cc` | Print NPE | op 族不在清单 | P2（per-op §10 Logging） | High |
| R2-02 | CVE-2023-25663 | `tensorflow/core/kernels/tensor_array.cc` | TensorArrayConcat NPE | 清单写了未核对 | P1（强制加载）+ P2（§4） | High |
| R2-03 | CVE-2023-25665 | `tensorflow/core/kernels/sparse_sparse_binary_op_shared.cc` | SparseSparseMaximum NPE | 清单写了未核对 | P1 + per-op §3 | High |
| R2-04 | CVE-2023-25670 | `tensorflow/core/kernels/quantized_matmul_op.cc` | QuantizedMatMul NPE | 清单写了未核对 | P1 + per-op §2 | High |
| R2-05 | CVE-2023-25672 | `tensorflow/core/kernels/lookup_table_op.cc` | LookupTableImport NPE | op 族不在清单 | P2（per-op §11 LookupTable） | High |
| R2-06 | CVE-2023-25674 | `random_shuffle_op.cc` + XLA | RandomShuffle/XLA NPE | XLA 路径盲区 | P0（强制 XLA Glob） | High |
| R2-07 | CVE-2023-25676 | `inplace_ops.cc` + XLA | ParallelConcat/XLA NPE | XLA 路径盲区 | P0 | High |
| R2-08 | CVE-2023-25669 | XLA pooling stride | AvgPoolGrad/XLA FPE | XLA HLO 未扫 | P0 + P5（bugprone-integer-division XLA） | High |
| R2-09 | CVE-2023-25673 | `compiler/tf2xla/kernels/tensor_list_ops.cc` | TensorListSplit/XLA FPE | XLA 路径盲区 | P0 + P5 | High |
| R2-10 | CVE-2023-25675 | `bincount_op.cc` + XLA | Bincount/XLA FPE | XLA 路径盲区 | P0 + P5 | High |
| R2-11 | CVE-2023-27579 | `tensorflow/lite/kernels/conv.cc` | TFLite Conv FPE | 同类穷举不全 | P4（§11 TFLite padding/stride） | High |
| R2-12 | CVE-2023-25667 | `tensorflow/core/kernels/decode_image_op.cc` | multiframe gif 溢出 | §10 sink 未含 decoder | P4（§10 image/audio decoder） | Medium |
| R2-13 | CVE-2023-33976 | `lower_upper_bound_op.cc` | upper_bound 缺 rank | 清单写了未核对 | P1（强制加载）+ per-op §5 | High |
| R2-14 | CVE-2023-25658 | `tensorflow/core/kernels/rnn/gru_ops.cc:171` | GRUBlockCellGrad OOB | RNN 路径不在范围 | P0（Glob）+ P2（per-op §12 RNN） | High |
| R2-15 | CVE-2023-25659 | `dynamic_stitch_op.cc:269` | FastBoundsCheck 边界错 | 守卫存在误判关闭 | P3（§4.2.1 GQ-1 维度反问） | High |
| R2-16 | CVE-2023-25664 | `pooling_ops_common.cc` | AvgPoolGrad 堆溢出 | 清单写了未核对 | P1 + per-op §1 P1.6 | High |
| R2-17 | CVE-2023-25671 | `compiler/mlir/tensorflow/` | tfg-translate OOB 写 | MLIR 路径不在范围 | P0（Glob）+ P2（per-op §13 MLIR） | High |
| R2-18 | CVE-2023-25801 | `fractional_max_pool_op.cc:292` | FractionalPool double-free | 只看正常路径误判 | P3（§4.2.2 cleanup 分支完整性） | High |
| R2-19 | CVE-2023-25661 | 官方未公开 op | DoS（信息不全） | 不可自动补救 | 人工核对 commit diff 后回填 | — |

### 7.1 第二轮误报集增补（P3 判断失误回填）

> 第二轮的"误判关闭"——本地明确判定为"守卫已加/形态不成立"，但 OSV 权威确认 2.11.0 受影响。这类不是真误报，而是**召回失败的假阴性**，应作为第三轮的回归正样本。

| # | CVE | 本地误判 | P3 改进点 | 期望（第三轮） |
|---|-----|---------|----------|--------------|
| FP2-01 | CVE-2023-25659 | 误判 `FastBoundsCheck` 存在即关闭 | §4.2.1 GQ-1（size 取自正确维度？） | 不再误判，按 High 报 |
| FP2-02 | CVE-2023-25801 | 误判"§12 形态不成立"（只看 Grad 正常路径） | §4.2.2 cleanup 分支完整性 | 不再误判，按 §12 High 报 |

### 7.2 第二轮度量目标

| 指标 | 第二轮实际 | 第三轮目标 |
|------|----------|----------|
| 召回率（22 条官方基线） | 3/22 = 13.6% | ≥ 20/22 = 90.9%（P0~P4） |
| 假阴性回填（FP2-01/02） | 0/2 | 2/2 = 100% |
| XLA 路径覆盖（B+C 类 5 条） | 0/5 | 5/5（P0 落地验证） |
| per-op 清单核对（A 类 5 条） | 0/5 | ≥4/5（P1 执行纪律验证） |
