# 工具集成：静态分析器与 Fuzz Harness

> **对应改进 R5（P0）**：补齐"缺失输入校验"类漏洞召回的**唯一现实手段**。本技能的 Grep + CodeGraph 流程在该类（占 TF 官方 CVE ~60%）上原理性失明——没有"危险函数"可 grep。必须把现有静态分析器和 fuzz harness 接入审计流程，作为 Phase 3 的并行信号源。
>
> 本文件描述**如何在 vuln-hunter 工作流中调用外部工具**、如何把工具输出映射到本技能的 finding 模板、以及为高风险 op 接入 OSS-Fuzz 风格 harness 的模板。

---

## 1. 工具选型矩阵

| 工具 | 语言 | 强项 | 在本技能中的角色 |
|------|------|------|----------------|
| **clang-tidy** | C/C++ | bugprone-* / cert-* / cppcoreguidelines-* 规则集；AST 级精度 | §10 整数溢出、§12 UAF、§13 缺校验的主要信号源 |
| **Clang Static Analyzer** (`scan-build`) | C/C++ | 路径敏感分析，跨函数追踪 | §3/§13 OOB、§11 除零的路径级验证 |
| **semgrep** | 多语言（含 C++/Python/Go/Java） | 自定义规则、CI 友好、低噪音 | 把本文件的 Grep 模式升级为语义规则；TF kernel 特定规则 |
| **CodeQL** | 多语言 | 污点分析、可写查询 | Source→Sink 路径的反向追踪（替代手工 codegraph 链） |
| **cppcheck** | C/C++ | 免费、快、误报可控 | 基础缓冲区/空指针扫描，作为快速基线 |
| **OSS-Fuzz / libFuzzer / AFL++** | C/C++ | 运行时边界用例发现 | §13 的"正确性"检查——验证既有 bounds check 的边界对不对 |
| **Atheris** | Python | Python fuzz | Python op 的边界用例 |

> 选型策略：**clang-tidy + semgrep 作为静态层**（CI 集成、低门槛），**libFuzzer harness 作为动态层**（高风险 op 专项）。两者互补——静态抓"缺校验"，动态抓"校验错"。

---

## 2. clang-tidy 集成

### 2.1 规则集选择

针对本技能新增的三类漏洞，推荐启用下列 clang-tidy checks：

```yaml
# .clang-tidy（放在仓库根）
Checks: >
  -*,
  bugprone-*,
  cert-*,
  cppcoreguidelines-pro-bounds-*,
  cppcoreguidelines-pro-type-*,
  performance-*,
  readability-identifier-*
WarningsAsErrors: ''
HeaderFilterRegex: 'tensorflow/core/kernels/.*'
FormatStyle: file
```

### 2.2 关键规则与本技能类别的映射

| clang-tidy check | 技能类别 | 说明 |
|-----------------|---------|------|
| `bugprone-narrowing-conversions` | §10 整数溢出 | `int64 → int32` 截断 |
| `bugprone-integer-division` | §11 除零/FPE | 整数除法丢精度，常隐藏除零 |
| `bugprone-sizeof-expression` | §10/§3 | `sizeof` 误用 |
| `bugprone-string-constructor` | §3 内存越界 | string 长度构造错误 |
| `bugprone-suspicious-memset-usage` | §3 | memset 长度参数错 |
| `bugprone-use-after-move` | §12 UAF | move 后使用 |
| `cert-int34-c` | §10 | 有符号整数溢出（UB） |
| `cert-int33-c` | §13 | 有符号整数转无符号（潜在逻辑错） |
| `cert-err33-c` | §13 | 函数返回值未检查 |
| `cert-err34-c` | §11 | 资源分配失败未检查 |
| `cppcoreguidelines-pro-bounds-pointer-arithmetic` | §3/§13 | 指针算术（高危信号） |
| `cppcoreguidelines-pro-bounds-constant-array-index` | §3 | 数组非常量索引 |
| `cert-msc50-cpp` | §7 | `rand()` 不安全随机数 |

### 2.3 运行流程

```bash
# 1. 构建带 compile_commands.json 的项目（CMake/Bazel Bear 抓取）
#    TensorFlow 用 Bazel，需用 bazel + clang + compdb 工具链
bear -- make  # 或 bazel aquery + compdb 生成

# 2. 跑 clang-tidy，按 kernel 目录分批（避免单文件噪音爆炸）
run-clang-tidy -p build/ -j $(nproc) \
  -checks='bugprone-*,cert-*,cppcoreguidelines-pro-bounds-*' \
  $(find tensorflow/core/kernels -name '*.cc')

# 3. 输出按文件汇总，喂给 Phase 3 候选清单
run-clang-tidy ... > clang-tidy-report.json
```

### 2.4 把 clang-tidy 输出映射到本技能 finding

- 每条 clang-tidy 警告 → 一个**候选 finding**（状态：`unverified`）
- 由 Phase 4 做可达性 + 守卫记功过滤：
  - 命中已知守卫（见 `vuln-patterns-security.md` 附录）→ 关闭
  - 不可达（无不可信 Source）→ 降 Informational
  - 通过 → 按 §10/§11/§12/§13 严重程度评级

---

## 3. semgrep 集成

### 3.1 优势

- 支持本技能已用的 Grep 模式，但**带 AST 语义**（跨行、跨函数）
- 自定义规则简单（YAML），可直接编码本文件的 TF 特定模式
- CI 友好，可在 PR 级别增量跑

### 3.2 TF 特定规则示例（编码本技能的根因）

```yaml
# semgrep-tf.yml
rules:
  - id: tf-kernel-stride-overflow
    languages: [cpp]
    message: "Stride/dim_size multiplication without overflow check (R2, CWE-190)"
    severity: WARNING
    metadata:
      cwe: "CWE-190"
      skill-category: §10
      cve-reference: "CVE-2023-25662 (EditDistance pattern)"
    patterns:
      - pattern: |
          $STRIDE = $STRIDE * $DIM->dim_size($D);
      - pattern-not-inside: |
          if (MultiplyWithoutOverflow(...) < 0) { ... }
      - pattern-not-inside: |
          __builtin_mul_overflow(...);

  - id: tf-op-requires-missing-rank-check
    languages: [cpp]
    message: "dim_size() dereferenced before rank OP_REQUIRES (R1/§13, CWE-476)"
    severity: ERROR
    metadata:
      cwe: "CWE-476"
      skill-category: §13
      cve-reference: "CVE-2023-33976 (upper_bound pattern)"
    patterns:
      - pattern: |
          $TENSOR->dim_size($D)
      - pattern-not-inside: |
          OP_REQUIRES(context, $TENSOR->dims() > $D, ...);

  - id: tf-integer-division-unchecked-divisor
    languages: [cpp]
    message: "Integer division with non-constant divisor (R3/§11, CWE-369)"
    severity: WARNING
    metadata:
      cwe: "CWE-369"
      cve-reference: "CVE-2023-25666 (AudioSpectrogram)"
    patterns:
      - pattern: $X / $DIVISOR;
      - metavariable-pattern:
          metavariable: $DIVISOR
          patterns:
            - pattern-not: "0"
            - pattern-not: "1"
      - pattern-not-inside: |
          OP_REQUIRES(context, $DIVISOR != 0, ...);
      - pattern-not-inside: |
          if ($DIVISOR != 0) { ... }

  - id: tf-forward-input-or-allocate-double-free
    languages: [cpp]
    message: "forward_input_or_allocate result may be double-freed on error path (R4/§12, CWE-415)"
    severity: WARNING
    metadata:
      cwe: "CWE-415"
      cve-reference: "CVE-2023-25801 (FractionalPool)"
    patterns:
      - pattern: |
          forward_input_or_allocate(...);
          ...
          OP_REQUIRES_OK(...);
          ...
          delete $TENSOR;
```

### 3.3 运行

```bash
semgrep --config semgrep-tf.yml --json tensorflow/ > semgrep-report.json
```

把每条 finding 作为 Phase 3 候选，进 Phase 4 过滤。

---

## 4. CodeQL 集成（可选，最强路径分析）

当 clang-tidy + semgrep 不足以确认可达性时（典型：跨函数、跨文件的污点路径），CodeQL 是路径敏感的最佳选项。

### 4.1 TF 专用查询示例

```ql
// tensorflow-missing-rank-check.ql
import cpp
import semmle.code.cpp.dataflow.TaintTracking

from DataFlow::PathNode source, DataFlow::PathNode sink
where
  TaintTracking::global().flowPath(source, sink) and
  // source: 来自 op 输入的 dim index
  source.asExpr().(MemberExpr).getMemberName() = "dim_size" and
  // sink: 解引用前缺 OP_REQUIRES
  not exists(Stmt guard |
    guard.getLocation().getLine() < sink.getLocation().getLine() and
    guard.toString().matches("%OP_REQUIRES%")
  )
select sink, source, "User-controlled dim index used without rank OP_REQUIRES"
```

---

## 5. Fuzz Harness 模板（补齐"校验是否正确"）

> **关键认知**：静态分析只能查"有没有 check"，但 CVE-2023-25659 DynamicStitch 的根因是"check 存在但边界错"。**这类语义错误只有 fuzz 能稳定发现**。代表官方漏洞中约 60% 由 OSS-Fuzz 发现。

### 5.1 TF op 通用 fuzz harness 模板

```cpp
// fuzz_kernel_TEMPLATE.cc
// 给任意 op kernel 包一个 libFuzzer harness
#include "tensorflow/cc/framework/ops.h"
#include "tensorflow/cc/kernels/...op.h"
#include "tensorflow/core/framework/tensor.h"
#include "tensorflow/core/framework/tensor_shape.h"
#include "tensorflow/core/platform/test.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;

  // 1. 从 fuzz 数据构造 shape 与 dtype（攻击面：所有可控维度）
  int num_dims = data[0] % 8;
  int dtype_code = data[1] % 5;
  std::vector<int64_t> dims;
  for (int i = 0; i < num_dims; i++) {
    int64_t d;
    memcpy(&d, data + 2 + i * 8, 8);
    d = (d % 1024) - 512;  // 允许负/零/大值触发边界
    dims.push_back(d);
    if (2 + (i+1) * 8 > size) return 0;
  }

  // 2. 构造输入 tensor
  tensorflow::TensorShape shape(dims);
  tensorflow::DataType dtype;
  switch (dtype_code) {
    case 0: dtype = tensorflow::DT_FLOAT; break;
    case 1: dtype = tensorflow::DT_INT32; break;
    case 2: dtype = tensorflow::DT_INT64; break;
    case 3: dtype = tensorflow::DT_BOOL; break;
    default: dtype = tensorflow::DT_STRING;
  }

  // 3. 跑 op（异常应被 ASAN/UBSAN 捕获）
  try {
    RunKernelUnderFuzz(shape, dtype, data + 2 + num_dims * 8,
                      size - 2 - num_dims * 8);
  } catch (...) {
    return 0;
  }
  return 0;
}
```

### 5.2 接入流程

```bash
# 1. 用 ASAN/UBSAN 构建
bazel build -c opt --config=asanubsan //tensorflow/core/kernels:target_op_fuzz

# 2. 跑 libFuzzer
./target_op_fuzz -max_total_time=600 -max_len=4096 corpus/

# 3. 把 crash 反向定位到 kernel 的具体校验缺失
#    用 ASAN 报告里的 stack → codegraph_callers → 补 OP_REQUIRES
```

### 5.3 高风险 op 优先 fuzz 清单

参考 §13 + `per-op-validation-checklist.md`：

- `quantize_and_dequantize_op`（CVE-2023-25668）
- `dynamic_stitch_op`（CVE-2023-25659）
- `edit_distance_op`（CVE-2023-25662）
- `fractional_max_pool_op`（CVE-2023-25801）
- `audio_spectrogram`（CVE-2023-25666）
- XLA 系：`RandomShuffle`/`Bincount`/`ParallelConcat`（CVE-2023-25674/5/6）
- TFLite conv/audio_spectrogram（CVE-2023-27579）

---

## 6. 工具输出与 CodeGraph 协同

工具发现后，**仍用 CodeGraph 做可达性与守卫确认**：

```
工具报告 sink →
  codegraph_node(symbol, includeCode=true)  // 看 sink 完整上下文
  codegraph_callers(sink)                   // 反向追到入口
  CodeGraph 中是否标记了已知守卫？           // 守卫记功
  → 通过：写入 finding；不通过：关闭
```

不要把工具结果直接当 finding——工具误报率仍较高，必须经 Phase 4 过滤。

---

## 7. 与 Phase 工作流的整合位置

| Phase | 工具 | 用途 |
|-------|------|------|
| Phase 1 | — | — |
| Phase 2 | clang-tidy/semgrep 全量扫描 | 补全 Sink 清单 |
| **Phase 3** | **semgrep + clang-tidy 增量** | **本文件核心接入点：作为 §10/§11/§12/§13 的并行信号源** |
| Phase 3.5 | fuzz harness（高风险 op） | 验证"既有 check 是否正确" |
| Phase 4 | CodeQL（可选，跨函数路径） | 可达性深度验证 |
| Phase 5 | — | 报告中标注每条 finding 的工具来源 |

---

## 8. 落地清单（最小可用配置）

1. 在仓库根放 `.clang-tidy`（启用 bugprone-* + cert-* + cppcoreguidelines-pro-bounds-*）
2. 把 `semgrep-tf.yml` 加入 CI，PR 增量跑
3. 为清单中的 7 个高风险 op 各建 1 个 libFuzzer harness
4. 把工具输出统一转成 finding 候选，喂给 Phase 4 过滤
5. **不要**用工具结果替代人工审查——工具只做召回补强

---

## 9. P5 必跑规则集（第二轮 TF 2.11.0 审计补强）

> **背景**：第二轮 TF 2.11.0 审计中 §13 NPE/缺校验类**纯靠 grep 原理性失效**，导致 A/B 类 7 条 NPE CVE（CVE-2023-25660/25663/25665/25670/25672/25674/25676）全部漏报，C 类 3 条 XLA FPE CVE（CVE-2023-25669/25673/25675）因 XLA 路径未扫也漏报。本节给出**必跑**的静态分析规则，覆盖这三类结构性盲区。

### 9.1 clang-tidy `bugprone-integer-division` — XLA 路径必跑（覆盖 C 类）

```bash
# 必须显式覆盖 XLA 编译路径（P0 要求的攻击面扩展落地）
run-clang-tidy -p build/ -j $(nproc) \
  -checks='-*,bugprone-integer-division' \
  $(find tensorflow/compiler/tf2xla/kernels tensorflow/compiler/xla \
           tensorflow/core/kernels -name '*.cc')
```

**目标 CVE**：CVE-2023-25669（AvgPoolGrad/XLA）、CVE-2023-25673（TensorListSplit/XLA）、CVE-2023-25675（Bincount/XLA）——均为整数除法除数未查零触发 FPE。`bugprone-integer-division` 在这些路径上能稳定召回。

### 9.2 semgrep 自定义规则 `cpp-missing-check-before-dereference`（覆盖 A/B 类 NPE）

```yaml
# semgrep-tf-p5.yml
rules:
  # 覆盖 A 类：解引用 dim_size(d) 前缺 rank 校验（Print/TensorArray/Sparse/QuantizedMatMul/LookupTable 共 5 条）
  - id: cpp-missing-rank-before-dim-size-p5
    languages: [cpp]
    message: "dim_size($D) dereferenced before rank OP_REQUIRES (P5/A-class, CWE-476)"
    severity: ERROR
    metadata:
      cwe: "CWE-476"
      skill-category: §13
      cve-references: "CVE-2023-25660 Print, CVE-2023-25663 TensorArrayConcat, CVE-2023-25665 SparseSparseMaximum, CVE-2023-25670 QuantizedMatMul, CVE-2023-25672 LookupTableImport, CVE-2023-33976 upper_bound"
    patterns:
      - pattern: $TENSOR->dim_size($D)
      - pattern-not-inside: |
          OP_REQUIRES($CTX, $TENSOR->dims() > $D, ...);
      - pattern-not-inside: |
          if ($TENSOR->dims() > $D) { ... }

  # 覆盖 B 类：find()/lookup() 返回迭代器后未查 != end() 直接解引用
  - id: cpp-find-result-not-checked-before-deref-p5
    languages: [cpp]
    message: "find()/lookup() result dereferenced without != end() check (P5/A-class, CWE-476)"
    severity: ERROR
    metadata:
      cwe: "CWE-476"
      skill-category: §13
    patterns:
      - pattern-either:
          - pattern: $IT = $MAP.find($KEY); ... $IT->...
          - pattern: $MAP.find($KEY)->...
      - pattern-not-inside: |
          if ($IT != $MAP.end()) { ... }
      - pattern-not-inside: |
          if ($MAP.find($KEY) != $MAP.end()) { ... }

  # 覆盖 A/B 类：多输入 op 未 OP_REQUIRES 校验输入数量/dtype/shape 一致性
  - id: cpp-multi-input-without-compat-check-p5
    languages: [cpp]
    message: "Multi-input op missing shape/dtype compatibility OP_REQUIRES (P5, CWE-476/680)"
    severity: WARNING
    metadata:
      cwe: "CWE-476"
      skill-category: §13
      cve-references: "CVE-2023-25665 SparseSparseMaximum shape mismatch"
    patterns:
      - pattern: |
          const Tensor& $A = ctx->input($I);
          const Tensor& $B = ctx->input($J);
          ...
          $A.shape() ...
      - pattern-not-inside: |
          OP_REQUIRES($CTX, $A.shape() == $B.shape(), ...);
```

### 9.3 semgrep 自定义规则 `cpp-check-error-paths`（覆盖 G 类 double-free 错误路径）

```yaml
  # 覆盖 G 类：forward_input_or_allocate 后 OP_REQUIRES_OK 失败分支的重复释放（CVE-2023-25801）
  - id: cpp-forward-allocate-error-path-double-free-p5
    languages: [cpp]
    message: "forward_input_or_allocate / allocate_temp result may be double-freed on OP_REQUIRES_OK error path (P5/G-class, CWE-415)"
    severity: WARNING
    metadata:
      cwe: "CWE-415"
      skill-category: §12
      cve-references: "CVE-2023-25801 FractionalPool double-free"
    patterns:
      - pattern-either:
          - pattern: |
              $T = ctx->forward_input_or_allocate_temp(...);
              ...
              OP_REQUIRES_OK($CTX, ...);
              ...
              delete $T;
          - pattern: |
              $T = ctx->allocate_temp(...);
              ...
              OP_REQUIRES_OK($CTX, ...);
              ...
              delete $T;
      # 注意：不能仅凭"正常路径 context-managed"就关闭，必须核对所有 cleanup 分支
      # 见 SKILL.md §4.2.2 cleanup 分支完整性
```

### 9.4 P5 运行顺序与产出映射

```bash
# 1. clang-tidy（XLA FPE）—— 必须显式覆盖 compiler/tf2xla + compiler/xla
run-clang-tidy -p build/ -checks='-*,bugprone-integer-division' \
  $(find tensorflow/compiler/tf2xla tensorflow/compiler/xla -name '*.cc') \
  > p5-clang-tidy.json

# 2. semgrep（NPE + double-free 错误路径）
semgrep --config semgrep-tf-p5.yml --json tensorflow/ > p5-semgrep.json

# 3. 合并进 Phase 3 候选清单，逐条进 Phase 4（守卫记功 + 可达性）
```

| 规则 | 覆盖 CVE 类 | 预期召回（相对第二轮基线） |
|------|------------|--------------------------|
| `bugprone-integer-division` (XLA) | C 类 FPE | +3（CVE-2023-25669/25673/25675） |
| `cpp-missing-rank-before-dim-size-p5` | A/B 类 NPE | +5~7 |
| `cpp-find-result-not-checked-before-deref-p5` | A 类 NPE | 通用补强 |
| `cpp-multi-input-without-compat-check-p5` | A 类 shape 不匹配 | +1~2 |
| `cpp-forward-allocate-error-path-double-free-p5` | G 类 double-free | +1（CVE-2023-25801） |

> **纪律**：这些规则是 §13/§11/§12 类的**唯一稳定召回手段**——纯 grep 在这些类上原理性失效。审计 C++ 项目（尤其 TF 及同类 ML 框架）时，§9 三组规则**必须跑**，不可跳过。
