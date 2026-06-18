# 逻辑漏洞模式库

本模式库涵盖 6 类常见逻辑漏洞，每类包含多语言 Grep 检测模式、CodeGraph 探索查询、审计要点和严重程度评判。

---

## 1. 竞态条件 / TOCTOU (CWE-362, CWE-367)

**描述**：时间检查与时间使用不一致（Time-of-Check-Time-of-Use），在检查资源和实际使用资源之间存在时间窗口，导致状态被其他线程/进程改变。

**典型场景**：
- 文件存在性检查后打开（TOCTOU）
- 权限检查后访问
- 状态检查后修改
- 多线程无锁共享状态修改
- Goroutine/channel 并发误用
- C++ data race（非原子操作共享变量）

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| **C/C++** | `access\s*\([^)]+\)\s*[^;]*;[^;]*open\s*\(` | access() 检查后 open() 使用 |
| **C/C++** | `stat\s*\([^)]+\)\s*[^;]*;[^;]*(unlink|open|rename)\s*\(` | stat() 检查后操作文件 |
| **C/C++** | `(stat|lstat)\s*\([^)]+\)\s*[^;]*;[^;]*fopen\s*\(` | stat 检查后 fopen |
| **C/C++** | `shmat\s*\([^,]+,\s*NULL\s*,` | 共享内存未加锁直接访问 |
| **C/C++** | `pthread_mutex_lock\s*\([^)]*\)\s*;[^;]*if\s*\([^)]*\)\s*\{[^}]*pthread_mutex_unlock` | 条件分支中持有锁时间过长 |
| **C++** | `(std::map|std::unordered_map|std::vector|std::string)\s*<[^>]*>\s*[a-zA-Z_]\w*\s*[;)]` | 非原子容器在多线程环境共享（需上下文） |
| **C++** | `static\s+(inline\s+)?[a-zA-Z_]\w*\s+[a-zA-Z_]\w*\s*[^;]*;[^}]*if\s*\(` | 非线程安全的静态变量（需上下文） |
| **Python** | `os\.path\.exists\s*\([^)]+\)\s*[^;]*;[^;]*open\s*\(` | os.path.exists 后 open |
| **Python** | `os\.access\s*\([^)]+\)\s*[^;]*;[^;]*open\s*\(` | os.access 后 open |
| **Python** | `if\s+[a-zA-Z_]\w+\s+in\s+[a-zA-Z_]\w+:\s*[^;]*;[^;]*[a-zA-Z_]\w+\.pop\s*\(` | 检查后删除（需加锁） |
| **Python** | `@property\s*[^:]*:\s*[^:]*return\s+self\._[a-zA-Z_]\w+` | 属性访问可能竞态（类中有锁则安全） |
| **Go** | `if\s+_,\s*ok\s*:=\s*<-[a-zA-Z_]\w+;\s*ok\s*\{[^}]*<-[a-zA-Z_]\w+` | 检查 channel 后再次接收 |
| **Go** | `select\s*\{[^}]*case\s+[a-zA-Z_]\w+\s*<-[^}]*default:[^}]*\}` | 非阻塞 channel 操作可能丢失数据 |
| **Go** | `go\s+[a-zA-Z_]\w+\s*\([^)]*\)\s*;` | goroutine 启动后无同步 |
| **Java** | `if\s*\([^)]*\.contains\s*\([^)]*\)\s*\)\s*\{[^}]*\.remove\s*\(` | 检查后修改集合 |
| **Java** | `if\s*\([^)]*\.isEmpty\s*\(\)\s*==\s*false\s*\)\s*\{[^}]*\.get\s*\(` | 空检查后获取 |
| **JS** | `if\s*\([^)]*hasOwnProperty\s*\([^)]*\)\s*\)\s*\{[^}]*delete\s+[a-zA-Z_]\w+` | 检查后删除属性 |

### CodeGraph 探索查询

**C/C++ 竞态条件检测**：
```bash
# 查找所有 access() 后跟 open() 的模式
codegraph_explore "access open TOCTOU file race"

# 查找共享状态的并发访问
codegraph_explore "static_variable mutex_lock thread_safety"

# 查找共享内存操作
codegraph_explore "shmat shmdt shared_memory lock"
```

**Go 并发模式**：
```bash
# 查找 channel 非阻塞读取模式
codegraph_explore "channel receive select default goroutine"

# 查找 goroutine 启动模式
codegraph_explore "go func defer waitgroup sync"
```

**Python 线程安全**：
```bash
# 查找文件检查后操作模式
codegraph_explore "os.path.exists open file race"

# 查找共享状态修改
codegraph_explore "threading.Lock global_variable modify"
```

**关键调用关系**：
- `codegraph_callers` 找所有调用 `open()` 的位置，检查前面是否有 `access()`
- `codegraph_callers` 找所有调用 `stat()` 的位置，检查后续文件操作
- `codegraph_callers` 找所有调用 `pthread_mutex_lock` 的位置，检查是否有对应的 unlock

### 审计要点

1. **文件 TOCTOU**：检查文件路径是否来自外部输入，攻击者能否在检查和使用之间替换文件
2. **权限检查**：`access()` 检查后，实际操作是否使用不同权限
3. **多线程共享状态**：
   - C++：检查 `static` 变量、全局变量是否有多线程访问，是否有保护
   - Go：检查 channel 是否有多个 goroutine 并发访问
   - Python：检查全局变量、类成员是否有多线程访问
4. **原子性破坏**：操作序列是否应该原子执行但实际分段执行
5. **错误路径**：错误处理路径是否释放了锁

### 误报排除

1. **单线程环境**：确认代码不在多线程/多进程环境运行
2. **已有保护**：
   - C++：检查上下文是否有 `pthread_mutex_*`、`std::mutex`、`std::atomic`
   - Go：检查是否有 `sync.Mutex`、`sync.RWMutex`
   - Python：检查是否有 `threading.Lock`、`threading.RLock`
3. **不可变资源**：检查后操作的是只读资源，无竞态风险
4. **同一对象**：检查和操作的是同一个对象句柄（如 `FILE*`）而非路径
5. **竞态无害**：竞态不会导致安全问题，如日志文件操作

### 严重程度评判

| 场景 | 示例 | 严重程度 |
|------|------|----------|
| 文件 TOCTOU，攻击者可替换为 symlink | `/etc/passwd` 或敏感文件 | **高危** |
| 多线程 data race 导致安全检查绕过 | 认证状态竞态 | **高危** |
| 资源泄漏导致的拒绝服务 | fd 泄漏导致无法打开新文件 | **中危** |
| 仅影响功能逻辑，无安全影响 | 计数器不准确 | **低危** |

**评判因素**：
- **可触发性**：攻击者能否控制时序
- **影响范围**：是否导致权限提升、信息泄露、拒绝服务
- **利用难度**：需要精确时序控制则降级

---

## 2. 空指针解引用 / 类型混淆 (CWE-476, CWE-843)

**描述**：未对指针/可选值进行空检查就解引用，或进行不安全的类型转换，导致崩溃或未定义行为。

**典型场景**：
- 外部输入解引用
- 函数返回值未检查
- 容器查找结果未检查
- 动态类型转换未检查
- `void*` 转换

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| **C/C++** | `[a-zA-Z_]\w*\s*->\s*[a-zA-Z_]\w*` | 指针解引用（需上下文检查前有 NULL 检查） |
| **C/C++** | `\*[a-zA-Z_]\w*\s*[;=\[]` | 指针解引用 |
| **C++** | `dynamic_cast\s*<[^>]+>\s*\([^)]+\)\s*->\s*[a-zA-Z_]\w+` | dynamic_cast 结果未检查 |
| **C++** | `reinterpret_cast\s*<[^>]+>\s*\([^)]+\)\s*->\s*[a-zA-Z_]\w+` | reinterpret_cast 后立即解引用 |
| **C++** | `static_cast\s*<[^*]+\*\s*>\s*\([^)]+\)\s*->\s*[a-zA-Z_]\w+` | static_cast 后立即解引用 |
| **C++** | `\([a-zA-Z_]\w+\s*\*\)\s*[a-zA-Z_]\w+\s*->\s*[a-zA-Z_]\w+` | C 风格强转后解引用 |
| **C++** | `auto\s+[a-zA-Z_]\w+\s*=\s*[^;]*find\s*\([^)]*\)\s*;[^;]*[a-zA-Z_]\w+\s*->\s*` | find 返回结果未检查 |
| **C** | `malloc\s*\([^)]*\)\s*;[^;]*if\s*\([^)]*==\s*NULL\s*\)\s*;[^;]*free\s*\(` | malloc 检查后还有操作 |
| **C** | `getenv\s*\([^)]+\)\s*;[^;]*strcpy\s*\([^,]+,\s*getenv` | getenv 未检查 |
| **Python** | `\.get\s*\([^)]+\)\s*\[[^]]+\]` | dict.get() 后索引访问 |
| **Python** | `(?:dict|OrderedDict)\s*\[[^\]]+\]\s*\[.*\]` | dict 查找后直接访问 |
| **Python** | `list\[.*\]\..*` | list 索引后属性访问 |
| **Python** | `(?!.*if\s+\w+\s+is\s+None).*\w+\s*=\s*func\(\).*\w+\.\w+\s*=` | 函数返回值未检查（简化） |
| **Go** | `[a-zA-Z_]\w+\s*:=\s*[^;]*;[^;]*[a-zA-Z_]\w+\.[a-zA-Z_]` | 变量赋值后直接访问 |
| **Go** | `map\[.*\][a-zA-Z_]\w+\s*:=\s*[^;]*;[^;]*[a-zA-Z_]\w+\.[a-zA-Z_]` | map 查找后直接使用 |
| **Java** | `\.get\s*\([^)]+\)\s*;[^;]*\.\w+\s*\(` | Map.get() 后直接调用方法 |
| **Java** | `\.get\s*\([^)]+\)\s*;[^;]*\.\w+\s*\.` | Map.get() 后字段访问 |
| **Java** | `(Optional\<[a-zA-Z_]\w*\>)\.get\s*\(\s*\)\s*;` | Optional.get() 前无 isPresent 检查 |
| **JS** | `obj\.[a-zA-Z_]\w+\s*&&\s*obj\.[a-zA-Z_]\w+\.[a-zA-Z_]\w+` | 可选链缺失（需上下文） |
| **JS** | `[a-zA-Z_]\w+\.[a-zA-Z_]\w+\.[a-zA-Z_]\w+` | 多级属性访问可能 null |

### CodeGraph 探索查询

**C/C++ 空指针检测**：
```bash
# 查找可能返回 NULL 的函数调用
codegraph_explore "malloc calloc realloc fopen getline NULL check"

# 查找容器查找后的使用
codegraph_explore "find unordered_map map iterator dereference"

# 查找类型转换模式
codegraph_explore "dynamic_cast static_cast reinterpret_cast type_check"
```

**Python None 处理**：
```bash
# 查找 dict 操作模式
codegraph_explore "dict.get KeyError default None check"

# 查找函数返回值处理
codegraph_explore "function_return None check optional"
```

**Java Optional 模式**：
```bash
# 查找 Optional 使用
codegraph_explore "Optional.get isPresent orElse NullPointerException"
```

**关键调用关系**：
- `codegraph_callers` 找所有调用 `malloc()`、`fopen()` 等可能返回 NULL 的函数
- `codegraph_callers` 找所有调用 `find()` 的位置，检查返回值是否检查

### 审计要点

1. **外部输入**：用户输入是否直接解引用
2. **容器查找**：`find()`、`map[]`、`dict.get()` 结果是否检查存在性
3. **函数返回值**：可能返回 NULL/None 的函数调用是否检查
4. **类型转换**：`dynamic_cast`、向下转型是否检查成功
5. **错误路径**：错误情况下指针/引用是否设为 NULL
6. **所有权转移**：智能指针 `release()` 后裸指针是否检查

### 误报排除

1. **已有保护**：
   - 前面几行有 `if (ptr != NULL)` 检查
   - 前面有 `assert(ptr != NULL)`（仅调试版本）
   - 使用了智能指针，编译器保证非空
2. **保证非空**：
   - 刚刚成功分配/创建
   - 代码逻辑保证不可能为空
3. **类型安全**：
   - C++ `static_cast` 向上转型（基类指针）总是安全
   - Go 接口断言后检查了 `ok`

### 严重程度评判

| 场景 | 示例 | 严重程度 |
|------|------|----------|
| 用户可控输入直接解引用 | URL 参数 -> 对象 | **高危** |
| 安全决策依赖的指针未检查 | 认证对象指针 | **高危** |
| 文件/网络输入导致解引用 | 配置文件解析 | **中危** |
| 仅本地触发，需特定条件 | 命令行参数错误 | **低危** |
| 仅导致 DoS，无其他影响 | 服务崩溃 | **低危** |

**评判因素**：
- **可触发性**：攻击者能否控制指针值
- **影响范围**：是否仅 DoS，还是可利用（如类型混淆转为任意读写）

---

## 3. 资源泄漏 (CWE-404, CWE-772)

**描述**：分配的资源（文件、连接、内存、锁）未正确释放，导致资源耗尽或功能失效。

**典型场景**：
- 文件/Socket 未关闭
- 内存未释放
- 锁未释放
- 异常路径泄漏
- Early return 缺 cleanup

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| **C** | `(open|fopen)\s*\([^)]+\)\s*;[^;]*return\s*[^;]+;` | open 后 return 无 close |
| **C** | `malloc\s*\([^)]+\)\s*;[^;}]*return\s*[^;]+;` | malloc 后 return 无 free |
| **C** | `malloc\s*\([^)]+\)\s*;[^;}]*if\s*\([^)]+\)\s*[^;]*;[^;}]*return` | malloc 后错误路径无 free |
| **C++** | `new\s+[a-zA-Z_]\w+[^;]*;[^;}]*return\s*[^;]+;` | new 后 return 无 delete |
| **C++** | `new\s+[a-zA-Z_]\w+\[[^]]+\]\s*;[^;}]*return\s*[^;]+;` | new[] 后 return 无 delete[] |
| **C++** | `(std::fopen|std::ofstream|std::ifstream)\s*\([^)]+\)\s*;[^;}]*return` | 文件流后 return 无关闭 |
| **C++** | `pthread_mutex_lock\s*\([^)]+\)\s*;[^;}]*return\s*[^;]+;` | 加锁后 return 无 unlock |
| **C++** | `std::unique_lock\s*\([^)]+\)\s*;[^;}]*return\s*[^;]+;` | unique_lock 后 return（需检查是否已 unlock） |
| **Python** | `open\s*\([^)]+\)\s*:[^:]*return\s*` | open 后 return 无 close（非 with 语句） |
| **Python** | `(?:socket|urllib\.request|http\.client)\.[a-zA-Z_]\w+\s*\([^)]*\)\s*;[^;]*return` | Socket 连接后 return 无关闭 |
| **Python** | `threading\.Lock\s*\(\)\s*\.acquire\s*\(\s*\)\s*;[^;]*return` | 加锁后 return 无释放 |
| **Python** | `def\s+[a-zA-Z_]\w+[^:]*:[^:]*open\s*\([^)]+\)\s*:\s*[^:]*return` | 函数内 open 后直接 return |
| **Go** | `os\.Open\s*\([^)]+\)\s*;[^;]*return` | Open 后 return 无 Close |
| **Go** | `mutex\.Lock\s*\(\s*\)\s*;[^;]*return` | Lock 后 return 无 Unlock |
| **Go** | `defer\s+[^D]` | defer 语句（需检查是否正确） |
| **Java** | `new\s+FileInputStream\s*\([^)]+\)\s*;[^;}]*return\s*[^;]+;` | FileInputStream 后 return 无 close |
| **Java** | `Lock\.lock\s*\(\s*\)\s*;[^;}]*return\s*[^;]+;` | Lock 后 return 无 unlock |
| **Java** | `(?:try\s*\{[^}]*return[^}]*\}\s*(?!finally))` | try 中 return 无 finally |
| **JS** | `fs\.openSync\s*\([^)]+\)\s*;[^;]*return` | fs.openSync 后 return 无 close |

### CodeGraph 探索查询

**C/C++ 资源泄漏**：
```bash
# 查找资源分配和释放模式
codegraph_explore "malloc free open close leak memory file"

# 查找锁使用模式
codegraph_explore "pthread_mutex_lock unlock deadlock leak"

# 查找智能指针使用
codegraph_explore "unique_ptr shared_ptr make_unique RAII"
```

**Python 资源管理**：
```bash
# 查找文件操作
codegraph_explore "open with statement context manager close"

# 查找锁模式
codegraph_explore "threading.Lock acquire release contextlib"
```

**Go defer 模式**：
```bash
# 查找 defer 使用
codegraph_explore "defer Close cleanup resource leak"
```

**Java Try-with-resources**：
```bash
# 查找资源管理
codegraph_explore "FileInputStream close finally try-with-resources"
```

**关键调用关系**：
- `codegraph_callers` 找所有调用 `malloc()` 的位置，检查是否有对应 `free()`
- `codegraph_callers` 找所有调用 `open()` 的位置，检查路径上是否有 `close()`

### 审计要点

1. **所有退出路径**：函数的所有 return 路径是否释放资源
2. **异常路径**：异常抛出时是否释放资源
3. **循环内分配**：循环内分配是否每次都释放
4. **错误路径**：错误处理路径是否释放已分配的资源
5. **锁释放**：
   - 所有代码路径是否 unlock
   - 异常时是否 unlock
   - 死锁风险（多锁、嵌套锁）
6. **RAII 使用**：
   - C++：优先使用智能指针、RAII 类
   - Python：使用 `with` 语句
   - Go：使用 `defer`
   - Java：使用 try-with-resources

### 误报排除

1. **RAII 自动管理**：
   - C++：使用 `std::unique_ptr`、`std::shared_ptr`、`std::lock_guard`
   - Python：使用 `with` 语句、`contextlib`
   - Go：有 `defer Close()`
   - Java：使用 try-with-resources
2. **资源转移**：所有权转移到其他对象
3. **长生命周期**：资源故意保持到程序结束
4. **双重关闭检查**：已有 `if (fd != -1) close(fd)` 保护

### 严重程度评判

| 场景 | 示例 | 严重程度 |
|------|------|----------|
| fd/Socket 泄漏，达到上限 | 高频请求连接 | **高危** |
| 内存泄漏，长期运行耗尽 | 长期服务 | **高危** |
| 锁泄漏，死锁 | 多线程服务 | **高危** |
| 少量内存泄漏，短期进程 | 命令行工具 | **低危** |
| 异常路径泄漏但罕见 | 错误处理路径 | **中危** |

**评判因素**：
- **累积速度**：泄漏速度 vs 程序生命周期
- **上限限制**：系统是否有资源上限（如 fd 上限）
- **影响范围**：是否导致 DoS、功能失效

---

## 4. 异常吞没 / 错误忽略 (CWE-390, CWE-754)

**描述**：捕获异常但未处理、忽略返回值、不检查错误码，导致错误被静默忽略，安全检查失效。

**典型场景**：
- 空 catch 块
- `except: pass`
- 忽略安全关键函数返回值
- 错误码未检查

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| **C++** | `catch\s*\([^)]*\)\s*\{\s*\}` | 空 catch 块 |
| **C++** | `catch\s*\(\s*\.\.\.\s*\)\s*\{\s*\}` | 捕获所有异常的空块 |
| **C++** | `(write|read|send|recv)\s*\([^)]*\)\s*;` | I/O 函数返回值未检查 |
| **C++** | `(socket|connect|bind|listen)\s*\([^)]*\)\s*;` | Socket 函数返回值未检查 |
| **C** | `(write|read|send|recv)\s*\([^)]*\)\s*;` | I/O 函数返回值未检查 |
| **C** | `(malloc|calloc|realloc)\s*\([^)]*\)\s*;` | 内存分配返回值未检查 |
| **C** | `(pthread_create|pthread_mutex_init)\s*\([^)]*\)\s*;` | 线程函数返回值未检查 |
| **C** | `(open|fopen)\s*\([^)]*\)\s*;` | 文件操作返回值未检查 |
| **Python** | `except\s*:\s*pass` | 空 except 块 |
| **Python** | `except\s+Exception\s*:\s*pass` | 捕获所有异常的 pass |
| **Python** | `except\s+[^:]+:\s*pass\s*$` | 任何 except: pass |
| **Python** | `(?:os\.write|socket\.send|\.write\s*\()[^;]*\)\s*$` | I/O 操作返回值未检查 |
| **Python** | `subprocess\.[a-zA-Z_]\w+\s*\([^)]*\)\s*;` | subprocess 调用返回值未检查 |
| **Go** | `[a-zA-Z_]\w+\s*:=\s*[^;]*;[^;]*[a-zA-Z_]\w+\s*:=\s*[^;]*err\s*$` | 函数调用但错误未检查 |
| **Go** | `_,\s*err\s*:=\s*[^;]*;[^;]*$` | 错误被赋值但未检查 |
| **Java** | `catch\s*\([^)]*\)\s*\{\s*\}` | 空 catch 块 |
| **Java** | `catch\s*\(\s*Exception\s+[a-zA-Z_]\w+\s*\)\s*\{\s*\}` | 捕获 Exception 的空块 |
| **Java** | `catch\s*\(\s*Throwable\s+[a-zA-Z_]\w+\s*\)\s*\{\s*\}` | 捕获 Throwable 的空块 |
| **Java** | `\.[a-zA-Z_]\w+\s*\([^)]*\)\s*;[^;]*//[^:]*(?:ignore|not checked)` | 注释说明忽略返回值 |
| **JS** | `catch\s*\([^)]*\)\s*\{\s*\}` | 空 catch 块 |
| **JS** | `catch\s*\(\s*e\s*\)\s*\{\s*console\.(log|error)\([^)]*\)\s*\}` | 仅日志记录的 catch |

### CodeGraph 探索查询

**错误处理模式**：
```bash
# 查找安全关键函数的调用
codegraph_explore "write read send recv return_value check error_handling"

# 查找异常处理
codegraph_explore "try catch exception handling throw error"

# 查找 Go 错误处理
codegraph_explore "if err != nil error handling Go"
```

**加密相关函数**：
```bash
# 查找加密函数返回值检查
codegraph_explore "encrypt decrypt AES RSA return_value check"
```

**关键调用关系**：
- `codegraph_callers` 找所有调用 `write()`、`send()` 的位置，检查返回值
- `codegraph_callers` 找所有调用 `malloc()` 的位置，检查返回值

### 审计要点

1. **安全关键函数**：
   - 加密/解密函数返回值（是否成功）
   - I/O 函数返回值（是否完整写入）
   - 认证函数返回值（是否通过）
   - 权限检查函数返回值
2. **空 catch 块**：
   - 是否隐藏了重要错误
   - 是否有日志记录
3. **错误传播**：错误是否正确向上传播
4. **资源清理**：忽略错误后是否还正确清理资源
5. **默认行为**：忽略错误后的默认行为是否安全

### 误报排除

1. **错误可忽略**：
   - 已知的无害错误（如关闭已关闭的连接）
   - 最佳尝试操作（如通知发送）
2. **已有日志**：catch 块有日志记录
3. **上层处理**：错误被捕获并向上传播
4. **文档说明**：API 文档说明某些错误可忽略

### 严重程度评判

| 场景 | 示例 | 严重程度 |
|------|------|----------|
| 加密函数返回值未检查 | 加密失败但继续使用 | **高危** |
| 认证结果未检查 | 认证失败但继续访问 | **高危** |
| I/O 完整性未检查 | 数据不完整但处理 | **中危** |
| 资源分配失败未检查 | 使用 NULL 指针 | **高危** |
| 一般错误被忽略 | 功能受影响 | **低危** |

**评判因素**：
- **安全影响**：是否影响安全决策
- **数据完整性**：是否导致数据损坏
- **级联影响**：是否导致后续漏洞（如空指针解引用）

---

## 5. 边界条件 / Off-by-One (CWE-193)

**描述**：边界计算错误，通常为差 1 错误，导致缓冲区溢出、数组越界或逻辑错误。

**典型场景**：
- 循环边界错误
- 数组大小计算错误
- 缓冲区分配大小不足
- 字符串操作长度错误

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| **C/C++** | `for\s*\([^;]*;\s*[a-zA-Z_]\w+\s*<\s*[^;]*;\s*[^)]*\)\s*\{[^}]*[a-zA-Z_]\w+\[[a-zA-Z_]\w+\]` | 循环边界 vs 数组访问（需上下文） |
| **C/C++** | `malloc\s*\([^)]*\)\s*-?\s*1\s*\)` | malloc(size-1) 可能少分配 |
| **C/C++** | `malloc\s*\([^)]*\)\s*\+\s+1\s*\)` | malloc(size+1) 可能多分配（或正确） |
| **C/C++** | `strncpy\s*\([^,]+,\s*[^,]+,\s*sizeof\s*\([^)]+\)\s*\)` | strncpy 使用 sizeof 作为长度 |
| **C/C++** | `memcpy\s*\([^,]+,\s*[^,]+,\s*sizeof\s*\([^)]+\)\s*\)` | memcpy 使用 sizeof 作为长度 |
| **C/C++** | `sizeof\s*\([a-zA-Z_]\w+\)\s*/\s*sizeof\s*\([a-zA-Z_]\w+\s*\*\)` | 数组元素个数计算（需验证） |
| **C/C++** | `(?:\[|\.length\s*\(\))\s*-\s*1\s*[;\)]` | 长度-1 使用 |
| **Python** | `range\s*\([^)]*\)\s*for\s+[a-zA-Z_]\w+\s+in\s+range\s*\([^:]*:\s*len\s*\([^)]*\)` | range(len()) 模式 |
| **Python** | `\[:-1\]` | 切片操作（需验证） |
| **Python** | `len\s*\([^)]+\)\s*-\s*1` | 长度-1 计算 |
| **Go** | `for\s+[a-zA-Z_]\w+\s*:=\s*0\s*;\s*[a-zA-Z_]\w+\s*<\s*len\s*\([^)]+\)\s*;\s*[a-zA-Z_]\w+\+\+` | 标准循环模式 |
| **Go** | `cap\s*\([^)]+\)\s*-\s*1` | 容量-1 计算 |
| **Java** | `for\s*\([^;]*;\s*[a-zA-Z_]\w+\s*<\s*[^;]*;\s*[^)]*\)\s*\{[^}]*[a-zA-Z_]\w+\[[a-zA-Z_]\w+\]` | 循环 vs 数组访问 |
| **Java** | `\.length\s*-\s*1` | 长度-1 计算 |
| **JS** | `\.length\s*-\s*1` | 长度-1 计算 |
| **JS** | `for\s*\([^;]*;\s*[a-zA-Z_]\w+\s*<\s*[^;]*\.length\s*;\s*[^)]*\)` | length 循环 |

### CodeGraph 探索查询

**缓冲区操作**：
```bash
# 查找缓冲区复制和分配
codegraph_explore "malloc memcpy strncpy strcpy buffer overflow"

# 查找循环和数组访问
codegraph_explore "for loop array index bound off-by-one"
```

**字符串操作**：
```bash
# 查找字符串处理函数
codegraph_explore "strlen strncpy memcpy null_termination buffer"
```

**容器边界**：
```bash
# 查找容器访问
codegraph_explore "vector at index range bounds_check"
```

### 审计要点

1. **数组大小 vs 循环上限**：
   - `for (i = 0; i < N; i++) arr[i]`：N 是否等于数组大小
   - 是否混淆元素数量和字节大小
2. **字符串终止符**：
   - `malloc(strlen(s))`：是否遗漏 `\0`
   - `strncpy(dst, src, sizeof(dst))`：是否保证终止
3. **用户可控长度**：
   - 协议解析中的长度字段
   - 用户输入的 size 参数
4. **差 1 位置**：
   - `<` vs `<=`
   - `size-1` vs `size`
   - 起始/结束索引
5. **整数溢出**：
   - `size * count` 是否溢出
   - `size + 1` 是否溢出

### 误报排除

1. **正确使用**：
   - `malloc(strlen(s) + 1)`：正确
   - `strncpy` 后手动添加 `\0`：正确
2. **边界检查**：
   - 代码显式检查边界
   - 使用安全的 at() 函数
3. **固定数据**：操作的是编译时常量，非用户输入
4. **高层抽象**：使用 Python/Java 等安全语言

### 严重程度评判

| 场景 | 示例 | 严重程度 |
|------|------|----------|
| 用户可控长度导致溢出 | 网络包解析 | **高危** |
| 堆缓冲区溢出 | 用户输入处理 | **高危** |
| 栈缓冲区溢出 | 局部数组 | **高危** |
| 仅信息泄露 | 越界读取 | **中危** |
| 逻辑错误，无内存安全 | 计数错误 | **低危** |

**评判因素**：
- **可控性**：攻击者能否控制长度/索引
- **内存类型**：堆/栈/全局
- **读写**：写入可利用，读取通常仅信息泄露

---

## 6. 状态机 / 业务流程缺陷 (CWE-840)

**描述**：状态转换校验缺失、状态字段被绕过、跳过必要步骤、并发状态修改，导致业务逻辑被破坏。

**典型场景**：
- 状态转换缺失校验
- 跳过认证步骤
- 重放攻击
- 支付流程绕过
- 并发状态修改

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| **通用** | `state\s*=\s*"[a-zA-Z_]\w+"` | 状态直接赋值（需上下文） |
| **通用** | `if\s*\([^)]*state\s*==\s*"[a-zA-Z_]\w+"\s*\)\s*\{[^}]*state\s*=` | 状态检查后修改 |
| **通用** | `(?:status|state)\s*=\s*[^;]*;[^;]*return` | 状态修改后返回 |
| **C++** | `enum\s+[a-zA-Z_]\w+` | 状态枚举定义（需审查转换） |
| **Python** | `@property\s*[^:]*:\s*return\s+self\._state` | 状态访问器（需检查同步） |
| **Python** | `def\s+[a-zA-Z_]\w+_state\s*\([^)]*\):\s*[^:]*self\._state\s*=` | 状态设置器（需检查验证） |
| **Go** | `type\s+[a-zA-Z_]\w+\s+struct\s*\{[^}]*State\s+[a-zA-Z_]\w+` | 状态结构体 |
| **Go** | `atomic\.Store[^;]*state` | 原子状态修改 |
| **Java** | `private\s+[a-zA-Z_]\w+\s+state\s*;` | 状态字段（需检查访问器） |
| **Java** | `public\s+void\s+setState\s*\([^)]+\)\s*\{[^}]*this\.state\s*=` | 状态设置方法 |
| **JS** | `this\.state\s*=\s*` | 状态赋值（需检查验证） |

### CodeGraph 探索查询

**状态机实现**：
```bash
# 查找状态相关代码
codegraph_explore "state transition machine validate check"

# 查找认证流程
codegraph_explore "authenticate login session state validate"

# 查找支付流程
codegraph_explore "payment transaction state validate amount"
```

**并发状态修改**：
```bash
# 查找状态修改的调用者
codegraph_callers setState updateStatus transition

# 查找线程安全问题
codegraph_explore "atomic state concurrent modify race"
```

**业务流程**：
```bash
# 查找关键业务操作
codegraph_explore "checkout payment order status workflow"
```

### 审计要点

1. **状态转换验证**：
   - 每个状态转换是否验证当前状态
   - 是否允许非法转换（如从未认证直接到已支付）
2. **原子性**：
   - 多步骤操作是否原子执行
   - 中间状态是否可被外部访问
3. **并发修改**：
   - 状态修改是否线程安全
   - 多个请求能否同时修改状态
4. **重放攻击**：
   - 关键操作是否有防重放机制
   - token/nonce 是否验证
5. **权限检查**：
   - 状态修改是否验证用户权限
   - 是否允许跨用户修改状态
6. **业务规则**：
   - 金额、数量等业务参数是否验证
   - 负数、超大值是否拒绝

### 误报排除

1. **正确验证**：
   - 状态设置前有完整验证
   - 使用状态机库/框架
2. **原子操作**：
   - 使用数据库事务
   - 使用分布式锁
3. **幂等设计**：
   - 操作设计为幂等
   - 有唯一 ID 去重
4. **单线程环境**：
   - 确认无并发访问

### 严重程度评判

| 场景 | 示例 | 严重程度 |
|------|------|----------|
| 支付状态绕过 | 0 元支付 | **严重** |
| 权限提升 | 普通用户变管理员 | **严重** |
| 重放攻击 | 重复操作生效 | **高危** |
| 并发竞态 | 双花攻击 | **高危** |
| 业务逻辑错误 | 优惠滥用 | **中危** |
| 仅功能问题 | 状态显示错误 | **低危** |

**评判因素**：
- **直接损失**：是否导致资金/资产损失
- **权限影响**：是否允许未授权操作
- **可扩展性**：是否可批量利用
- **可检测性**：是否容易被发现

---

## 附录 A：多语言检测策略对比

| 漏洞类型 | C/C++ 重点 | Python 重点 | Go 重点 | Java 重点 |
|---------|-----------|-------------|---------|-----------|
| 竞态条件 | pthread、data race、TOCTOU | threading.Lock、文件操作 | goroutine、channel、mutex | synchronized、volatile |
| 空指针 | 原始指针、malloc 返回值 | None、dict.get() | nil 检查、map 查找 | NullPointerException、Optional |
| 资源泄漏 | malloc/free、fd、lock | 上下文管理器、with | defer、Close | try-with-resources、finally |
| 异常吞没 | 返回值检查、catch 块 | except: pass | err != nil 检查 | 空 catch 块 |
| 边界条件 | 缓冲区操作、循环 | 切片、range | len/cap、数组访问 | 数组/列表边界 |
| 状态机 | 枚举、状态字段 | 类属性、装饰器 | 结构体、atomic | private 字段、setter |

---

## 附录 B：C语言特定模式（TensorFlow 重点）

鉴于 TensorFlow 是 C++ 项目，以下 C/C++ 特定模式需重点关注：

### 内存安全模式
```regex
# 原始指针使用
\s*[a-zA-Z_]\w*\s*->\s*[a-zA-Z_]\w+
\s*\*[a-zA-Z_]\w+\s*[;=\[]

# 类型转换
reinterpret_cast\s*<[^>]+>\s*\([^)]+\)
static_cast\s*<[^*]+\*\s*>\s*\([^)]+\)
\( ?[a-zA-Z_]\w+ ?\* ?\)\s*\(?[a-zA-Z_]\w+\s*\)

# 容器操作
find\s*\([^)]+\)
insert\s*\([^)]+\)
erase\s*\([^)]+\)
at\s*\([^)]+\)
```

### 并发模式
```regex
# 线程相关
pthread_
std::thread
std::async
std::mutex
std::lock_guard

# 原子操作
std::atomic
atomic_
```

### 错误处理模式
```regex
# 返回值忽略
(write|read|send|recv|malloc|calloc|open|fopen)\s*\([^)]*\)\s*;

# 错误检查缺失
if\s*\([^)]*\)\s*\{\s*return\s*[^;]+;\s*\}
```

---

## 附录 C：Python 特定模式（TensorFlow 重点）

### 文件和路径操作
```regex
os\.path\.exists\s*\([^)]+\)\s*[^;]*;[^;]*open\s*\(
os\.access\s*\([^)]+\)\s*[^;]*;[^;]*open\s*\(
```

### 异常处理
```regex
except\s*:\s*pass
except\s+Exception\s*:\s*pass
except\s*:\s*return
```

### 资源管理
```regex
open\s*\([^)]+\)\s*:[^:]*return
with\s+open\s*\([^)]+\)
```

---

## 使用指南

1. **Phase 3 加载**：vuln-hunter 技能在 Phase 3 按需加载此文件
2. **优先级排序**：优先检查竞态条件和空指针解引用（TensorFlow 中更常见）
3. **上下文结合**：逻辑漏洞严重依赖上下文，需结合 CodeGraph 查询
4. **严重程度定制**：根据项目特点调整严重程度评判标准
