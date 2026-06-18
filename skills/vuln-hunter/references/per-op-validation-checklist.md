# 高风险 Op 族逐项校验清单

> **对应改进 R1（P2）**：`vuln-patterns-security.md §13` 的纵深补强。§13 给出"缺失输入校验"类的总体识别方法，本文件针对**高风险 op 族**列出"每个 op 应有的校验项"逐项清单。
>
> **使用方式**：Phase 3.5（同类纵深穷举）命中某 op 族后，逐项核对下列清单，**校验项缺失或边界错**即潜在 finding。
>
> **重要原则**：清单的"有"不等于"对"。CVE-2023-25659 DynamicStitch 的根因就是 `FastBoundsCheck` **存在但边界值取错**——校验项存在但**对象/参数错**也是漏洞。本清单每项都附带"边界正确性"反问。

---

## 0. 通用校验项（所有 op 都应自查）

| # | 校验项 | 守卫 | 边界正确性反问 |
|---|-------|------|-------------|
| G1 | 输入数量 | `OP_REQUIRES(ctx, context->NumInputs() == N, ...)` | N 是否包含可选输入分支 |
| G2 | 输入 dtype | `OP_REQUIRES(ctx, input.dtype() == DT_..., ...)` | dtype 集合是否覆盖所有变体（int8/16/32/64） |
| G3 | 输入 rank | `OP_REQUIRES(ctx, input.dims() == R, ...)` 或 `>= R` | R 是否包含 batch/可选维度 |
| G4 | 输入 shape 各维度 | `OP_REQUIRES(ctx, input.dim_size(d) > 0, ...)` | 负维度、零维度、超大维度是否查 |
| G5 | 多输入 shape 兼容 | `OP_REQUIRES(ctx, a.shape() == b.shape(), ...)` | 广播规则是否正确实现 |
| G6 | 索引/axis 范围 | `OP_REQUIRES(ctx, -rank <= axis && axis < rank, ...)` | axis 是 0-indexed 还是 1-indexed |
| G7 | 输出 shape 计算 | shape 乘积经 `MultiplyWithoutOverflow` | 是否离线重算（绕过守卫） |
| G8 | 分配长度 | `Allocate(ctx, bytes)` 的 bytes 已查溢出 | bytes 来自 dim_size 乘积是否经守卫 |
| G9 | bounds check | `FastBoundsCheck(idx, size)` | size 取自**正确**的维度（CVE-2023-25659 根因） |
| G10 | dtype → reinterpret_cast | cast 前 `OP_REQUIRES(dtype, ...)` | cast 目标类型是否覆盖所有可能 dtype |

---

## 1. Pooling 族（MaxPool / AvgPool / FractionalPool）

**代表 CVE**：CVE-2023-25801（FractionalPool double-free）、CVE-2023-25664（AvgPoolGrad 整数溢出）、CVE-2023-25669（AvgPoolGrad/XLA 除零）

| # | 校验项 | 重点 |
|---|-------|------|
| P1.1 | `input_shape.dim_size(H/W) >= kernel_size` | 否则会负 stride 或越界 |
| P1.2 | `stride > 0` 且 `padding` 合法 | `SAME`/`VALID` 计算不能除零 |
| P1.3 | 输出空间维度 `(input - kernel + 2*pad) / stride + 1 > 0` | 整数除零；XLA 路径尤甚 |
| P1.4 | **FractionalPool 临时张量**：`pooling_region` 张量是否每次 Compute 重新分配且配对释放 | CVE-2023-25801 根因 |
| P1.5 | `generator` stateful op 的状态在多次 Compute 间是否正确重置或持久化 | double-free 常见路径 |
| P1.6 | `AvgPoolGrad` 的 `grad->shape()` 与 `input->shape()` 一致性 | CVE-2023-25664 根因 |

---

## 2. Quantization 族（QuantizeAndDequantize / FakeQuant / QuantizedMatMul）

**代表 CVE**：CVE-2023-25668（QuantizeAndDequantize 堆 OOB，最严重）、CVE-2023-25670（QuantizedMatMul）

| # | 校验项 | 重点 |
|---|-------|------|
| Q2.1 | `axis` 范围 `[-rank, rank)` | CVE-2023-25668：axis 未校验进入 `flat_inner_outer_dims(axis)` |
| Q2.2 | `flat_inner_outer_dims(axis)` 的 axis 参数有守卫 | 直接关系堆 OOB |
| Q2.3 | `min_range < max_range` | 反向区间未查 |
| Q2.4 | `narrow_range`、`signed_input` 等 attr 组合的逻辑正确性 | 误组合导致 OOB |
| Q2.5 | 量化 scale 计算 `scale = (max - min) / (num_levels - 1)` 的除数 | num_levels == 1 时除零 |
| Q2.6 | `QuantizedMatMul` 的 input/weight dtype 匹配 | 类型混淆 → OOB |

---

## 3. Sparse / Ragged 族（SparseMaximum / SparseSparseMin / SparseReduce / RaggedTensor ops）

**代表 CVE**：CVE-2023-25665（SparseSparseMaximum）

| # | 校验项 | 重点 |
|---|-------|------|
| S3.1 | `indices.dims() == 2` | 稀疏格式硬性约束 |
| S3.2 | `indices.shape(0) == values.shape(0)` | 长度一致 |
| S3.3 | `indices.shape(1) == dense_shape.shape(0)` | 列数 == rank |
| S3.4 | `dense_shape` 各维非负 | 负维度未查 |
| S3.5 | 两个 sparse op 的 shape 兼容（同 shape 或可广播） | CVE-2023-25665 根因 |
| S3.6 | ragged op 的 `row_splits` 单调非降且首元素为 0 | 否则越界 |
| S3.7 | ragged op 的 `row_splits[-1] == values.shape(0)` | 长度对齐 |

---

## 4. TensorArray 族

**代表 CVE**：CVE-2023-25663（TensorArrayConcatV2）

| # | 校验项 | 重点 |
|---|-------|------|
| T4.1 | `index` 在 `[-size, size)` 范围 | 越界 |
| T4.2 | `size` 与 `dynamic_size` 配合 | 写超容量时的行为 |
| T4.3 | `element_shape` 与写入 tensor shape 兼容 | 类型/shape 混淆 |
| T4.4 | `TensorArrayConcatV2` 的各元素 dtype/shape 一致 | CVE-2023-25663 根因 |
| T4.5 | 多次 Write 的 flow 控制正确 | 并发/竞态 |

---

## 5. Array ops（DynamicStitch / upper_bound / lower_bound / Print / ParallelConcat）

**代表 CVE**：CVE-2023-25659（DynamicStitch FastBoundsCheck 边界错）、CVE-2023-25660（Print）、CVE-2023-33976（upper_bound 缺 rank）、CVE-2023-25676（ParallelConcat/XLA）

| # | 校验项 | 重点 |
|---|-------|------|
| A5.1 | DynamicStitch：`indices[i]` 的 bounds check 用 `data[i].dim_size(0)` 而非别的维度 | CVE-2023-25659 根因 |
| A5.2 | DynamicStitch：所有 `data[i]` 除第一维外 shape 一致 | 否则越界 |
| A5.3 | upper_bound/lower_bound：`sorted_input.dims() >= 2` 且 `axis` 校验 | CVE-2023-33976 根因（缺 rank） |
| A5.4 | upper_bound/lower_bound：`values.shape()` 与 `sorted_input.shape()` 兼容 | 边界 |
| A5.5 | Print：`message` 与 `data` 张量列表数量匹配 | CVE-2023-25660 |
| A5.6 | ParallelConcat：`shape` attr 各维非负且乘积不溢出 | CVE-2023-25676 |

---

## 6. EditDistance / 形状推导类

**代表 CVE**：CVE-2023-25661、CVE-2023-25662（EditDistance 整数溢出）

| # | 校验项 | 重点 |
|---|-------|------|
| E6.1 | `output_strides[d] = output_strides[d+1] * output_shape.dim_size(d+1)` 经 `MultiplyWithoutOverflow` | CVE-2023-25662 根因——步长链乘溢出 |
| E6.2 | `hypothesis_indices` 与 `truth_indices` 的 rank 校验 | 形状不匹配 |
| E6.3 | `indices.shape(0) <= values.shape(0)` | 越界 |
| E6.4 | shape 推导过程所有乘法守卫齐全 | 整数溢出 |

---

## 7. Image / Audio 族

**代表 CVE**：CVE-2023-25666（AudioSpectrogram 除零）、CVE-2023-25667（multiframe gif）

| # | 校验项 | 重点 |
|---|-------|------|
| I7.1 | `AudioSpectrogram` 的 `window_size > 0` 且 `stride > 0` | CVE-2023-25666 除零根因 |
| I7.2 | `(input_length - window_size) / stride + 1` 各步不溢出/除零 | 整数除零 |
| I7.3 | `DecodeGif` 多帧输入的 frame count 校验 | CVE-2023-25667 |
| I7.4 | `ResizeBilinear/NearestNeighbor` 的 `size` 参数 `[height, width]` 维度正确 | shape 误用 |
| I7.5 | image ops 的 channels 维度匹配（NHWC/NCHW） | 越界 |

---

## 8. XLA 系列（RandomShuffle / Bincount / ParallelConcat / TensorListSplit）

**代表 CVE**：CVE-2023-25674（RandomShuffle/XLA）、CVE-2023-25675（Bincount/XLA）、CVE-2023-25676（ParallelConcat/XLA）、CVE-2023-25673（TensorListSplit/XLA 除零）

| # | 校验项 | 重点 |
|---|-------|------|
| X8.1 | XLA HLO 边界用例：所有 `divide` 指令的除数来源 | XLA 路径除零 |
| X8.2 | `Bincount` 的 `arr` 值范围 `[0, size)` | 越界 |
| X8.3 | `Bincount` 的 `size` 非负 | 负值处理 |
| X8.4 | `TensorListSplit` 的 `element_shape` 与 `tensor` shape 一致 | CVE-2023-25673 |
| X8.5 | `RandomShuffle/XLA` 的 input shape 在 XLA 编译时已知 | CVE-2023-25674 |
| X8.6 | XLA 的 shape 推导链每步乘法溢出 | 整数溢出 |

---

## 9. TFLite conv / audio

**代表 CVE**：CVE-2023-27579（TFLite conv）、CVE-2023-25666（audio_spectrogram 共享代码）

| # | 校验项 | 重点 |
|---|-------|------|
| L9.1 | `tflite::ConvParams` 的 padding/stride 计算 | CVE-2023-27579 |
| L9.2 | input/filter/output tensor dims 兼容性 | shape 混淆 |
| L9.3 | `AudioSpectrogram` 的 lite 版本与 core 版本共享除零校验 | CVE-2023-25666 |
| L9.4 | quantized conv 的 scale/zero_point 校验 | 量化边界 |

---

## 10. Logging / debug op 族（Print / Assert / Identity）

**代表 CVE**：CVE-2023-25660（Print NPE）

> **P2 新增**：第二轮 TF 2.11.0 审计中 Print op 不在原 10 个高风险清单内，导致 CVE-2023-25660 漏报。

| # | 校验项 | 重点 |
|---|-------|------|
| L10.1 | Print：`message` 张量列表数量与 attr 声明匹配 | CVE-2023-25660 根因 |
| L10.2 | Print：`data` 输入与 `message` 的 dtype/rank 兼容 | 类型混淆 |
| L10.3 | Assert：`condition` 是标量 bool，`data` 是张量列表 | shape 校验 |
| L10.4 | Identity/IdentityN：输入数量与输出数量一致 | 多输出 op |
| L10.5 | debug op 在 XLA/TFLite 路径的行为一致性 | 编译分支 |

---

## 11. Lookup table 族（LookupTableImportV2 / LookupTableFind / InitializeTable）

**代表 CVE**：CVE-2023-25672（LookupTableImportV2 NPE）

> **P2 新增**：LookupTable op 族此前完全不在清单内。

| # | 校验项 | 重点 |
|---|-------|------|
| K11.1 | `keys` 与 `values` 的 shape 第一维一致 | CVE-2023-25672 根因 |
| K11.2 | `keys`/`values` dtype 与 table 初始化 dtype 匹配 | 类型混淆 |
| K11.3 | table handle 非空且已初始化（查 `nullptr`） | NPE |
| K11.4 | `LookupTableFind` 的 `default_value` 与 values dtype 一致 | 越界 |
| K11.5 | `LookupTableImportV2` 的 import 数量不溢出（大表） | 整数溢出 |

---

## 12. RNN / GRU / LSTM 族（GRUBlockCell / LSTMBlockCell / CudnnRNN）

**代表 CVE**：CVE-2023-25658（GRUBlockCellGrad OOB 读）

> **P2 新增**：`tensorflow/core/kernels/rnn/` 路径此前不在扫描范围。

| # | 校验项 | 重点 |
|---|-------|------|
| R12.1 | GRUBlockCellGrad：`x`、`h_prev`、`w_ru`/`w_c` 的 shape 维度匹配 | CVE-2023-25658 根因（gru_ops.cc:171） |
| R12.2 | RNN op 的 `timestep`/`batch`/`hidden` 维度一致性 | OOB |
| R12.3 | LSTM/GRU 的 gate 权重矩阵 dim 与 hidden_size 一致 | 矩阵乘越界 |
| R12.4 | `sequence_length` 非负且 <= max_timestep | 越界 |
| R12.5 | CudnnRNN 的 input/output descriptor 维度匹配 | shape 混淆 |
| R12.6 | RNN grad 路径的中间张量在所有 cleanup 分支释放 | §12 double-free |

---

## 13. MLIR 翻译工具入口（tfg-translate / tf-mlir-translate）

**代表 CVE**：CVE-2023-25671（tfg-translate OOB 写）

> **P2 新增**：`compiler/mlir/tensorflow/` 路径此前不在扫描范围。

| # | 校验项 | 重点 |
|---|-------|------|
| M13.1 | tfg-translate 输入 MLIR 模块的 region/operation 数量校验 | CVE-2023-25671 根因 |
| M13.2 | tf-mlir-translate 的 type/attr 反序列化前校验 shape | OOB 写 |
| M13.3 | MLIR dialect translation 的索引边界（`getOperand(i)` 前 check） | 越界 |
| M13.4 | translate 工具的 CLI 参数作为 MLIR 输入路径的安全处理 | 路径遍历 |
| M13.5 | import/export 函数的错误路径完整性 | §12/§13 |

---

## 14. 使用流程（与 Phase 3.5 配合）

```
Phase 3 命中某 op 族（如 §13 中的 DynamicStitch）
  ↓
Phase 3.5 加载本文件对应章节（§5 DynamicStitch）
  ↓
逐项核对 A5.1 ~ A5.6
  ↓
对每项"缺失"或"边界错"，写入 finding 候选
  ↓
进 Phase 4 做可达性 + 守卫记功（含 §4.2.1 守卫正确性反问）
```

## 15. 维护原则

1. **每个新 CVE 补一条**：本清单是"活的"——遇到新的官方漏洞，把对应校验项加入清单
2. **不止记录"缺校验"，还要记录"校验错"**：CVE-2023-25659 是 check 存在但对象错
3. **覆盖全 op 族的所有可达实例**：避免"找到边缘实例漏掉中心实例"（VULN-001 vs CVE-2024-3660 式）
4. **CodeGraph 协同**：用 `codegraph_explore "<op 族关键词>"` 一次性定位全族的 kernel 文件
5. **执行纪律**：清单写了不等于核对过——P1 改进要求 Phase 3.5 必须实际 Read 加载并逐项标注状态（CVE-2023-25663/25665/25670 漏报的教训）
