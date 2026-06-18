---
name: vuln-hunter
description: >-
  This skill should be used when the user asks to "audit code for vulnerabilities",
  "find security issues", "检查代码漏洞", "安全审计", "发现安全漏洞和逻辑漏洞",
  "penetration test preparation", "CVE analysis", "攻击面分析", or mentions
  vulnerability scanning, code security review, or data flow analysis. Covers both
  security vulnerabilities (injection, memory safety, path traversal, crypto flaws,
  deserialization) and logic vulnerabilities (race conditions, state machine defects,
  boundary errors). Language-agnostic — adapts to any tech stack.
---

# Vuln Hunter 安全审计技能

本技能提供结构化的代码安全审计方法，适用于任意编程语言和技术栈。核心原则：**证据驱动**，每个漏洞报告必须包含完整的数据流路径。

> **定位**：本技能是一套**通用的漏洞识别方法论**，不针对特定项目或固定漏洞清单。下面的工作流、模式类、守卫族都是语言/框架无关的抽象；具体某个项目的审计证据（CVE 对照、命中清单）应放在项目自身的审计报告里，而非固化进本技能。

## 核心原则

1. **证据驱动** — 每个漏洞必须包含 Source → Filter → Sink 完整数据流路径
2. **语言无关** — 适配 C/C++、Python、Go、Java、JavaScript 等任意语言
3. **优先 CodeGraph** — 在已索引项目（`.codegraph/` 存在）中优先使用 CodeGraph 工具
4. **深度优于广度** — 深度验证少量路径，而非浅层扫描大量代码
5. **渐进式披露** — 主文件精简，详细模式库放 `references/` 目录
6. **方法与证据分离** — 通用经验写在本技能里；具体项目的命中/CVE/误报记录写在该项目的报告中

## 6 阶段审计工作流（含 3.5 同类纵深穷举）

### Phase 1: 攻击面映射（攻击面测绘）

**目标**：识别所有用户可控输入入口点（Source）

**工具**：
- `Glob` 查找入口文件（如 `main.py`, `app.py`, `index.js`, `server.go`）
- `codegraph_explore` 查询："http_handler http_route api_endpoint cli_parse file_read network_socket deserialize"

**常见 Source 类型**：
| 类型 | 模式 | 示例 |
|------|------|------|
| HTTP 入口 | `route`, `@app.route`, `router.` | Flask/Django/Express 路由 |
| CLI 参数 | `argv`, `argparse`, `flag` | 命令行参数解析 |
| 文件读取 | `open(`, `readFile(`, `FileReader` | 文件输入 |
| 网络输入 | `socket`, `http.Serve`, `conn.Read` | 网络连接 |
| 反序列化 | `pickle.loads`, `yaml.load`, `JSON.parse` | 反序列化入口 |
| FFI 边界 | `ctypes`, `JNI`, `cgo` | 跨语言边界 |

> **强制子系统枚举（避免范围盲区）**：进入 Phase 2 前，**必须**用 `Glob` 确认目标项目里所有"接收外部输入的子系统树"都已纳入攻击面清单。大型项目常有多个并列的入口层，只扫主入口会系统性漏报。常见需确认的子系统类型：
> - **编译器/IR 翻译层**（DSL→IR、方言翻译工具、JIT 编译入口）
> - **嵌入式/移动运行时**（lite/edge/mobile kernel、on-device 算子）
> - **插件/扩展加载器**（动态注册的算子、模块加载）
> - **序列化模型/权重加载**（checkpoint、flatbuffers、h5 等模型格式）
> - **CLI 工具入口**（translate/convert/inspect 类命令行工具）
>
> 操作方法：先用 `Glob` 列出项目所有包含入口模式的目录，逐一确认是否在清单内；**任一被静默排除的子系统都必须补回，否则禁止进入 Phase 2**。典型漏报根因不是"不会查"，而是"没查那个目录"。

**产出**：攻击面清单（入口点 ID、位置、输入来源、鉴权要求）

---

### Phase 2: 架构理解（信任边界识别）

**目标**：识别危险操作点（Sink）和信任边界

**工具**：
- `codegraph_explore` 查询："system exec sql_query file_write memory_op deserialize crypto"
- `Grep` 搜索危险函数模式

**常见 Sink 类型**：
| 类别 | 危险函数 | 风险 |
|------|----------|------|
| 命令执行 | `system(`, `exec(`, `subprocess.run(shell=True)` | 命令注入 |
| 数据库操作 | `execute(`, `query(`, `cursor.execute` | SQL 注入 |
| 文件操作 | `fopen(`, `open(`, `write(` | 路径遍历 |
| 内存操作 | `memcpy(`, `strcpy(`, `buffer[` | 缓冲区溢出 |
| 反序列化 | `pickle.loads`, `yaml.load`, `ObjectInputStream` | 反序列化 RCE |

> **框架封装层 Sink**：很多项目不直接调用原生危险 API，而是在框架抽象层（如 `Env`/`FileSystem`/`Storage`/`VFS` 类）上封装。固定的 Grep 模式会漏检这类 Sink。审计前先用 `codegraph_explore "Env FileSystem Storage VFS RandomAccessFile read_file write_file save load"` 建立该项目特有的 Sink 清单，再按清单扫描。

**产出**：信任边界地图、危险操作点清单

---

### Phase 3: 按类别扫描（模式匹配 + 工具并行）

**目标**：基于漏洞模式库进行定向扫描

**工具**：
- 加载 `references/vuln-patterns-security.md`（**13 类**安全漏洞）
- 加载 `references/vuln-patterns-logic.md`（6 类逻辑漏洞）
- **加载 `references/tooling-and-fuzzing.md`**：用 clang-tidy / semgrep 补齐"缺失输入校验"类的召回
- `Grep` 按模式搜索
- `codegraph_explore` 验证命中点

**扫描策略**：
1. **先扫高危类**：命令注入、SQL 注入、内存越界、UAF、**整数溢出（§10）**、**缺失输入校验（§13）**
2. **再扫中危类**：路径遍历、加密缺陷、信息泄露、**除零/FPE（§11）**、**double-free（§12）**
3. **最后扫逻辑类**：竞态条件、状态机缺陷

> **范围扩展原则**：扫描范围必须覆盖 Phase 1 枚举出的**所有**子系统树。编译器/IR、嵌入式运行时、插件加载器等并列入口层最容易被默认排除——这类排除是系统性漏报的头号根因。

> **§13 必须用工具辅助**：缺失输入校验类**没有 sink 可 grep**（本质是"该有的校验没有或写错"）。本技能的 Grep 模式在此类上原理性受限，必须配合 `tooling-and-fuzzing.md` 的 clang-tidy/semgrep（静态）+ libFuzzer harness（动态）才能达到合理召回。

**产出**：候选漏洞列表（文件:行号 + 模式匹配 + 工具信号源）

---

### Phase 3.5: 同类纵深穷举（必做）

**目标**：命中某高危类后，**强制遍历该类在全代码库的所有实例**，而非止于第一个命中。

**背景**：横向逐文件扫描容易"找到边缘实例，漏掉中心实例"——命中一个 `eval(` 或一个 `pickle.load(` 后，同类的其它入口（不同框架、不同子模块、不同变体）往往被忽略。本阶段强制补齐纵深。

**触发条件**：Phase 3 在某高危类命中至少 1 个候选后，触发该类的穷举。

**穷举流程**：

```
Phase 3 命中某高危类（例：危险 flag → 代码注入）
  ↓
列出该类的"全部 sink 形状"（见下表）
  ↓
对每种形状，全库扫描所有实例（codegraph + grep + semgrep）
  ↓
对每个实例，加载该项目对应的"校验清单"逐项核对（见 §Phase 3.5 校验清单纪律）
  ↓
合并候选清单进 Phase 4
```

**高危类的"全部 sink 形状"清单**：

| 高危类 | 必须穷举的所有变体 |
|-------|------------------|
| **危险 flag → 代码注入** | `eval(`、`exec(`、`subprocess(shell=True)`、`os.system`、`compile()`、`__import__`、各框架的 `safe_mode=False`/`allow_pickle=True` 类开关、`yaml.unsafe_load`、`ast.literal_eval` 之外的字符串求值 |
| **不受信反序列化** | `pickle.load*`、`cPickle`、`yaml.load`、`marshal`、`shelve`、各类模型/权重加载器、对象输入流、`JSON.parse` 带 reviver |
| **整数溢出** | 见 `vuln-patterns-security.md §10 危险 Sink 集合`——分配/索引/步长/累加/memcpy 五类 sink，每类全库扫 |
| **除零/FPE** | 所有 `/`、`%`、`fmod`，除数源自外部输入/shape/维度 |
| **double-free / 资源生命周期** | 所有"分配即可能失败"的 API（forward-or-allocate 模式、智能指针 release、stateful 对象的 alloc/free） |
| **缺失输入校验（按操作族）** | 命中某操作族后，加载该项目的"逐操作校验清单"，逐项核对 |

**强制要求**：报告中**必须**给出每类的穷举统计——"本类在全库发现 N 个实例，已审查 M 个，剩余 N-M 个标为 deferred 并附理由"。不允许"找到第一个就停"。

> **校验清单纪律**：命中整数溢出/除零/double-free/缺失输入校验任意类后，对每个被穷举到的操作族执行：
> 1. `Read` 加载该操作族对应的校验清单（见下"逐操作校验清单"）
> 2. **逐项**核对清单每一行，在审计笔记中标注 ✅(已校验/守卫正确) / ⚠️(守卫存在但边界可疑) / ❌(缺校验)
> 3. 仅"❌缺校验"或"⚠️边界可疑"项可写入 finding 候选
>
> **关键执行教训**：清单写了不等于核对过。审计中常见的结构性漏报是"清单已列出某操作族应有的校验项，但执行时未实际加载逐项核对"。必须强制 Read 加载并在笔记中逐项记录状态。

**逐操作校验清单**：对于操作密集型框架（算子库、编译器 IR 指令、协议处理器等），应为每个高风险操作族维护一份"逐项应有校验"清单（通用模板见 `references/per-op-validation-checklist.md`）。该模板是框架无关的骨架（通用校验项 + 按操作族组织的检查点），审计具体项目时按目标框架的操作族实例化。**不止记录"缺校验"，还要记录"校验错"**——校验存在但对象/边界/范围错也是漏洞。

---

### Phase 4: 深度验证（污点分析 + 可达性 + 守卫记功）

**目标**：反向追踪数据流，验证可利用性；同时执行**可达性过滤**与**守卫记功**以压低误报。

**工具**：
- `codegraph_callers(symbol="dangerous_function")` — 从 Sink 回溯到 Source
- `codegraph_node(symbol="middleware")` — 检查中间件/过滤器
- `Read` 验证过滤有效性
- `references/vuln-patterns-security.md` 附录"已知守卫清单"——**守卫记功**

**验证流程**：
```
Sink (危险操作)
  ↑
codegraph_callers 追溯
  ↑
中间函数（检查过滤逻辑）
  ↑
codegraph_callers 追溯
  ↑
Source (用户输入 / 不可信外部数据)
```

**判定标准**：
- ✅ 确认漏洞：存在不可信 Source → Sink 的路径，**且路径上无有效守卫**
- ❌ 误报（关闭）：命中已知守卫（见 `vuln-patterns-security.md` 附录）
- ⚠️ 降为 Informational：可达但无可信 Source（内部 API）；或 Source 有守卫但守卫本身可疑

### 4.1 可达性过滤

报 sink 前必须做可达性反推（典型误报：命中一堆危险 sink，却无任何可达的不可信 Source）：

1. **Source 必须不可信**：HTTP/CLI/模型加载/网络/反序列化数据；纯内部状态（无外部入口）→ 降 Informational
2. **路径必须真实存在**：用 `codegraph_callers` 链验证；抽象方法/接口需确认运行时实现
3. **守卫必须可被绕过**：若所有路径都经过同一有效守卫，且守卫参数取自正确对象 → 不可达，关闭

### 4.2 守卫记功

报 sink 前显式检查是否被下列守卫族覆盖（完整清单见 `vuln-patterns-security.md` 附录）：

- **C/C++**：编译器内建溢出检查（`__builtin_*_overflow`）、项目自带的 `checked_*` / `safe_*` 算术、显式 bounds check、断言式校验宏
- **Java**：`Math.multiplyExact` / `Math.addExact`、`ObjectInputFilter`、`Objects.checkIndex`
- **Python**：`yaml.safe_load`、`ast.literal_eval`、int 自动扩展
- **Rust**：`checked_*` / `saturating_*` 系列、`Vec::get`
- **通用**：schema 校验器（如 flatbuffers verifier）、封闭注册表/白名单、类型/秩校验宏

**命中守卫 → 自动降为 Informational 并注明守卫名**；守卫参数取自错误对象或可被绕过 → 仍按原级别报。

#### 4.2.1 守卫正确性强制反问

> **关键认知：守卫存在 ≠ 边界正确。** 报 sink 前对每个命中守卫，**必须**在审计笔记中回答下列三个反问，全部为"是"才允许降级/关闭：

| # | 反问 |
|---|------|
| GQ-1 | **bounds/size 参数是否取自正确的维度/对象？**（不止"有没有 size"，还要"size 对不对"——最常见的假阴性根因是 bounds check 存在，但 size 取自错误的维度/字段） |
| GQ-2 | **守卫的检查范围是否覆盖 sink 的所有访问维度？**（如查了 `idx < dims` 但 sink 用 `idx-1`，差一仍是越界；查了上限没查下限） |
| GQ-3 | **守卫是否在 sink 的所有可达路径上？**（短路 `if` 只覆盖一条分支；错误处理/early-return 分支可能未经守卫） |

任一反问为"否"或"不确定" → **禁止降级，按原级别报**，并在 finding 中标注"守卫存在但 `<GQ-x>` 可疑"。

#### 4.2.2 资源生命周期 / 错误路径完整性

> **关键认知：正常路径安全 ≠ 所有路径安全。** 对每个"分配即可能失败"的 API（forward-or-allocate、显式 alloc/free、智能指针 release、stateful 对象的状态重置），**必须**：

1. **穷举所有 cleanup 路径**：不止正常路径，还要覆盖每个错误处理分支、每个 early-return、每个异常路径
2. **逐路径核对 alloc/free 配对**：每条路径上分配的资源是否恰好释放一次（既不漏也不重复）
3. **跨调用状态核对**：stateful 对象（生成器/池/迭代器/缓存）在多次调用间的生命周期是否被正确重置或持久化

**任一路径发现"重复释放""漏释放后跨调用复用"→ 按原级别报**，禁止因"正常路径安全"就关闭。

---

### Phase 5: 报告生成（标准化输出）

**目标**：生成可复现漏洞报告

**工具**：
- 加载 `references/report-templates.md`
- 按严重程度排序（Critical > High > Medium > Low）

**报告结构**：
1. 执行摘要（漏洞总数、严重程度分布、Top 3 风险）
2. 漏洞详细报告（每个漏洞单独一节）
   - 漏洞标题 + CWE + 严重程度
   - 数据流路径（Source → Filter → Sink）
   - 代码证据（文件:行号 + 关键代码）
   - 攻击场景
   - 修复建议
3. 附录（攻击面清单、误报排除说明）

**产出**：Markdown 格式报告文件

---

## 漏洞检查矩阵速查表

### 安全漏洞（**13 类**）

| 类别 | CWE | 关键模式关键词 | references 位置 |
|------|-----|----------------|-----------------|
| 命令注入 | CWE-78 | `shell=True`, `system(`, `exec(`, `child_process.` | vuln-patterns-security.md §1 |
| SQL 注入 | CWE-89 | `execute(f"...")`, `"SELECT " + input` | vuln-patterns-security.md §2 |
| 内存越界 | CWE-787/125 | `memcpy(len +`, `array[user_input]`, `strcpy(` | vuln-patterns-security.md §3 |
| UAF/双重释放 | CWE-416/415 | `delete p; p->`, `free(` 后使用 | vuln-patterns-security.md §4 + §12（资源生命周期） |
| 路径遍历 | CWE-22 | `open("../`, `send_file(user_path)` | vuln-patterns-security.md §5 |
| 权限绕过/IDOR | CWE-284/639 | `get(id=request.['id'])` 无验权 | vuln-patterns-security.md §6 |
| 加密缺陷 | CWE-327/330 | `md5(`, `sha1(`, `random.random()`, `KEY = "hardcoded"` | vuln-patterns-security.md §7 |
| 信息泄露 | CWE-209/532 | `debug=True`, `print(e)`, `logging.info(password)` | vuln-patterns-security.md §8 |
| 不安全反序列化 | CWE-502 | `pickle.loads(`, `yaml.load(`, `ObjectInputStream`、各类模型/权重加载器 | vuln-patterns-security.md §9 |
| **整数溢出** | CWE-190 | `new T[a*b]`、stride 链乘、`i*stride+j`、累加 `total+=dim_size(d)` | vuln-patterns-security.md §10 |
| **除零/FPE** | CWE-369 | 整数 `/ divisor` 未查零、归一化 `/ sum`、编译器/IR divide 指令 | vuln-patterns-security.md §11 |
| **Double-free/资源生命周期** | CWE-415/416 | 错误路径上的重复释放、forward-or-allocate 失败分支、stateful 对象 alloc/free 不配对 | vuln-patterns-security.md §12 |
| **缺失输入校验** | CWE-476/680/119 | 解引用维度/字段前缺秩/长度校验、`find()` 后缺 `!= end()`、bounds check 边界错 | vuln-patterns-security.md §13 + per-op-validation-checklist.md |

### 逻辑漏洞（6 类）

| 类别 | CWE | 关键模式关键词 | references 位置 |
|------|-----|----------------|-----------------|
| 竞态条件/TOCTOU | CWE-362/367 | `access(` 后 `open(`, 无锁共享状态 | vuln-patterns-logic.md §1 |
| 空指针解引用 | CWE-476 | 指针直接解引用、`find()` 后用 `->` | vuln-patterns-logic.md §2 |
| 资源泄漏 | CWE-404/772 | `malloc` 后 `return` 无 `free` | vuln-patterns-logic.md §3 |
| 异常吞没 | CWE-390/754 | `except: pass`, 返回值未检查 | vuln-patterns-logic.md §4 |
| 边界条件/Off-by-One | CWE-193 | `for (i < N)` 但 N 非数组大小 | vuln-patterns-logic.md §5 |
| 状态机缺陷 | CWE-840 | `state =` 无验证、跳过认证步骤 | vuln-patterns-logic.md §6 |

---

## CodeGraph 集成策略

### 工具选择决策树

```
需要理解代码区域？
  ├─ 是 → codegraph_explore("关键词列表")
  │   └─ 一次调用返回多文件源码 + 调用关系
  │
需要追踪单个符号？
  ├─ 是 → codegraph_node(symbol="函数名", includeCode=true)
  │   └─ 返回单个符号完整定义 + 调用者
  │
需要反向追踪数据流？
  ├─ 是 → codegraph_callers(symbol="危险函数")
  │   └─ 从 Sink 回溯到 Source
  │
需要读取整个文件？
  └─ codegraph_node(file="路径")
      └─ 返回文件完整内容（带行号）
```

### 污点分析标准流程

```bash
# 1. 找到 Sink 点
codegraph_search "cursor.execute system exec eval"

# 2. 反向追踪
codegraph_callers symbol="cursor.execute"

# 3. 检查中间函数
codegraph_node symbol="sanitize_input"

# 4. 追溯到 Source
codegraph_callers symbol="http_handler"

# 5. 验证过滤有效性
Read file:path/to/sanitize.py
```

### 无 CodeGraph 时的回退方案

当项目未索引（`.codegraph/` 不存在）时：

1. **Grep 快速定位**
   ```bash
   Grep pattern="execute\(" type=py
   Grep pattern="system\(" type=c
   ```

2. **Read 验证上下文**
   ```bash
   Read file:path/to/file.py
   ```

3. **重复追踪**（效率较低）
   - 手动记录函数调用关系
   - 注意控制追踪深度（3-5 层）

---

## 技术栈适配指南

审计前先判断目标项目的技术栈，按下列重点校准 Source/Sink/守卫清单。这些是**适配起点**，不是固定清单——遇到新框架时，按"框架封装层 Sink 识别"（Phase 2）的方法先建项目特有清单。

### Web 应用（Python/JavaScript/Go/Java）

**重点漏洞**：SQL 注入、XSS、SSRF、CSRF、IDOR

| 框架 | 特定模式 |
|------|----------|
| Django | `raw(`, `extra(where=`, `execute(` |
| Flask | `render_template_string(`, `request.args[` |
| Express | `res.send(${`, `eval(`, `child_process.exec` |
| Spring JPA | `@Query("SELECT...")`, `createNativeQuery(` |

**适配建议**：
- 优先检查 ORM 的 raw/rawQuery 使用
- 检查模板渲染是否转义
- 验证 CSRF token 检查

---

### 系统软件（C/C++）

**重点漏洞**：缓冲区溢出、UAF、整数溢出、命令注入

| 模式 | 关键词 |
|------|--------|
| 不安全函数 | `strcpy(`, `strcat(`, `sprintf(`, `gets(` |
| 指针操作 | `buffer\[user_input\]`, `memcpy(len +` |
| 内存管理 | `delete p; p->`, `free(` 后使用 |
| 命令执行 | `system(`, `popen(`, `ShellExecute` |

**适配建议**：
- 重点检查用户输入作为长度/索引
- 检查指针生命周期
- 验证错误处理路径

---

### ML / 运行时框架（算子库、IR 编译器、嵌入式运行时）

**重点漏洞**：算子边界校验缺失、整数溢出、除零/FPE、模型反序列化、资源生命周期

**通用关注点**（适用于各类 ML/算子框架，不限定具体项目）：
- **算子/kernel 校验**：每个算子解引用维度/索引前，是否有秩/长度/bounds 校验；bounds check 的 size 是否取自正确维度（§4.2.1 GQ-1）
- **shape 推导链**：维度乘积/步长链乘/索引算术是否经溢出守卫（§10）
- **编译器/IR divide 指令**：除数源自外部输入的除法是否查零（§11）
- **有状态算子**：生成器/池/缓存在多次调用间、错误路径上的 alloc/free 配对（§4.2.2）
- **模型/权重加载**：checkpoint、flatbuffers、h5 等格式的反序列化是否有 schema 校验（§9）
- **嵌入式/移动 kernel**：lite/mobile 版算子是否与主版本共享同一套校验（常被遗漏）

**适配方法**：用 Phase 1 的"子系统枚举"确认所有算子目录、编译器入口、运行时层都已纳入；用 `per-op-validation-checklist.md` 的通用模板按目标框架的操作族实例化校验清单。

---

### 移动应用（iOS/Android）

**重点漏洞**：不安全存储、IPC 泄露、Deep Link 劫持

| 平台 | 模式 |
|------|------|
| iOS | `NSUserDefaults`, `Keychain` 明文存储 |
| Android | `SharedPreferences` 密码, `Intent` 数据泄露 |

---

### 脚本语言项目

**重点漏洞**：命令注入、文件操作、模板注入

**语言**：PHP、Ruby、Bash、Perl

---

## 报告规范

每个漏洞报告必须包含以下要素：

1. **数据流路径** — Source → Filter → Sink 完整路径
2. **证据** — 文件路径:行号 + 关键代码片段
3. **攻击场景** — 如何利用该漏洞
4. **修复建议** — 具体代码级建议
5. **严重程度** — 基于 CVSS 快速评级
6. **可达性与守卫状态** — Source 是否不可信、路径上是否有守卫、守卫是否经 GQ-1~3 反问确认

**详细模板** → 参考 `references/report-templates.md`

---

## 配套资源指引

### Phase 3 加载（扫描阶段）

1. **references/vuln-patterns-security.md**
   - **13 类**安全漏洞的 Grep 模式（含 §10 整数溢出泛化、§11 除零/FPE、§12 double-free/资源生命周期、§13 缺失输入校验）
   - 多语言检测策略
   - **附录：已知守卫清单（守卫记功机制）**

2. **references/vuln-patterns-logic.md**
   - 6 类逻辑漏洞的模式
   - 竞态条件、状态机缺陷检测
   - 严重程度评判标准

3. **references/tooling-and-fuzzing.md**
   - clang-tidy / semgrep / CodeQL 集成
   - libFuzzer harness 模板（高风险操作族）
   - **§13 缺失输入校验类的召回补强**——纯静态扫描在此类上原理性受限

### Phase 3.5 加载（同类纵深穷举）

4. **references/per-op-validation-checklist.md**
   - **通用骨架**：高风险操作族的逐项校验模板（通用校验项 + 按操作族组织的检查点）
   - **不止记录"缺校验"，还记录"校验错"**（bounds check 存在但边界错）
   - 审计具体项目时按目标框架的操作族实例化；命中操作族后逐项核对

### Phase 5 加载（报告阶段）

5. **references/report-templates.md**
   - 执行摘要模板
   - 单个漏洞报告模板（含可达性 / 守卫字段）
   - CVSS 快速评级矩阵
   - 攻击面清单模板

### 项目级验证（按需）

6. **references/regression-suite.md**
   - 召回/误报回归集的**组织模板**——具体项目应填充自己的 CVE 正样本与误报负样本
   - 用于度量技能在某个项目上的召回率与精确率，度量结果属于项目证据而非技能本身

---

## 快速启动

审计新项目时，按此顺序执行：

1. 检查 `.codegraph/` 是否存在 → 决定使用 CodeGraph 或回退方案
2. 执行 Phase 1（攻击面映射）→ 识别所有 Source，**并完成子系统枚举确认无范围盲区**
3. 执行 Phase 2（架构理解）→ 识别所有 Sink，**建立项目特有的封装层 Sink 清单**
4. 执行 Phase 3（扫描）→ 加载 13 类模式库 + `tooling-and-fuzzing.md`（clang-tidy/semgrep 并行），用 Grep + codegraph + 工具信号源
5. **执行 Phase 3.5（同类纵深穷举）→ 每命中一个高危类，强制遍历该类全部实例，并加载操作族校验清单逐项核对**
6. 执行 Phase 4（验证）→ 反向追踪数据流 + 可达性过滤 + 守卫记功（含 GQ-1~3 正确性反问与错误路径完整性）
7. 执行 Phase 5（报告）→ 输出标准化报告，**每条 finding 标注可达性与守卫状态**

---

## 严重程度快速评级

| 严重程度 | CVSS 分数 | 标准 |
|----------|-----------|------|
| **Critical** | 9.0-10.0 | 远程无认证 RCE、完全数据泄露 |
| **High** | 7.0-8.9 | 需低权限认证、SQL 注入、命令注入 |
| **Medium** | 4.0-6.9 | 需特定条件、部分数据泄露、DoS |
| **Low** | 0.1-3.9 | 信息泄露、有限影响、难利用 |

详细评级标准 → `references/report-templates.md` §3

---

*本技能由 vuln-hunter 团队维护，是一套语言/框架无关的通用漏洞识别方法论。具体项目的命中清单、CVE 对照、误报记录应放在该项目自身的审计报告中。*
