# 安全漏洞模式库

本模式库为 vuln-hunter 技能提供安全审计参考，覆盖10类常见安全漏洞的多语言检测模式、CodeGraph 探索查询和审计要点。

---

## 1. 命令注入 (CWE-78)

**描述**：攻击者通过注入恶意命令，使应用程序执行非预期的系统命令，可能导致服务器完全被控制。

**典型场景**：用户输入直接拼接到命令执行函数中，未经过滤或转义。

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| Python | `subprocess\.(call|run|Popen)\(.*shell=True` | shell=True 允许 shell 注入 |
| Python | `os\.system\(.*[`'"\$\{]` | os.system 直接执行 shell |
| Python | `os\.popen\(.*[`'"\$\{]` | os.popen 执行命令 |
| Python | `commands\.getoutput\(.*[`'"\$\{]` | commands 模块命令执行 |
| C++ | `system\(.*[`'"\$\{]` | C++ system() 调用 |
| C++ | `popen\(.*[`'"\$\{]` | popen 管道执行 |
| Java | `Runtime\.getRuntime\(\)\.exec\(.*[`'"\$\{]` | Runtime.exec 命令执行 |
| Java | `ProcessBuilder\(.*[`'"\$\{]` | ProcessBuilder 命令构建 |
| JavaScript/TS | `child_process\.(exec|execSync|spawn)\(.*[`'"\$\{]` | Node.js 子进程执行 |
| JavaScript/TS | `require\(['"]child_process['"]\)\.exec` | 动态 require 执行 |
| Go | `exec\.Command\(.*[`'"\$\{]` | Go exec.Command 调用 |
| Go | `os\.system\(|sysexec\(` | 旧版 Go 系统调用 |

### CodeGraph 探索查询

```
# 找到所有命令执行入口点
codegraph_explore "system exec popen subprocess Runtime.exec ProcessBuilder child_process"

# 反向追踪特定命令执行函数的调用方
codegraph_callers "system"
codegraph_callers "subprocess.run"
codegraph_callers "Runtime.exec"
codegraph_callers "exec"

# 查找命令拼接模式
codegraph_explore "cmd_string command_builder shell_concat"
```

### 审计要点

1. **检查用户输入是否直接拼接到命令字符串中**
   - 搜索: `exec(user_input)` 或 `system("cmd " + input)`

2. **验证 shell=True 参数是否必须**
   - Python subprocess 默认 shell=False 更安全

3. **检查参数化执行**
   - 应该使用列表形式传递参数: `subprocess.run(["ls", "-la", path])`

4. **检查输入验证和转义**
   - 是否有白名单验证
   - 是否使用 shlex.quote() 或等效转义

### 误报排除

- **参数为硬编码常量**: `subprocess.run("ls -la", shell=True)` → 低风险
- **经严格白名单过滤**: 只允许字母数字 → 低风险
- **参数化调用**: `subprocess.run(["cmd", sanitized_arg])` → 安全
- **上下文是测试代码**: tests/ 目录下的 mock 调用 → 可忽略

### 严重程度评判

- **Critical**: 用户输入直达命令执行，无任何过滤，如 `subprocess.run(user_input, shell=True)`
- **High**: 用户输入经简单拼接后执行，如 `system("cmd " + user_input)`，有基本过滤但可绕过
- **Medium**: 命令字符串使用部分静态模板，但用户可控部分未充分转义
- **Low**: 使用 shell=True 但参数全部硬编码，或测试代码

---

## 2. SQL 注入 (CWE-89)

**描述**：攻击者通过注入恶意 SQL 代码，操纵应用程序对数据库的查询，可能导致数据泄露、篡改或完全控制数据库。

**典型场景**：字符串拼接构建 SQL 语句、ORM 的 raw query 使用用户输入。

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| Python | `cursor\.execute\(['"`].*?\{.*?\}.*?['"`]\)` | 字符串格式化 SQL |
| Python | `cursor\.execute\(.*%s.*%` | % 格式化 SQL |
| Python | `cursor\.execute\(.*f['"`].*?\{.*?\}` | f-string SQL |
| Python | `cursor\.execute\(.*\+.*['"`]` | 字符串拼接 SQL |
| Python | `engine\.execute\(.*f['"`]` | SQLAlchemy raw SQL |
| Python | `raw\(.*f['"`]` | Django raw SQL |
| Python | `extra\(.*where=.*f['"`]` | Django extra 子句 |
| Java | `Statement.*execute\(.*['"`].*\+.*['"`]\)` | JDBC Statement 拼接 |
| Java | `Statement.*executeQuery\(.*['"`].*\+` | JDBC 查询拼接 |
| Java | `prepareStatement\(.*['"`].*\+.*['"`]\)` | 动态拼接 PreparedStatement |
| Java | `createNativeQuery\(.*['"`].*\+` | JPA native SQL 拼接 |
| JavaScript/TS | `query\(['"`].*?\$\{.*?\}.*?['"`]\)` | 模板字符串 SQL |
| JavaScript/TS | `sequelize\.query\(.*\+.*['"`]` | Sequelize raw query |
| JavaScript/TS | `knex\.raw\(.*\+.*['"`]` | Knex raw query |
| Go | `db\.Query\(.*['"`].*\+.*['"`]\)` | Go database/sql 拼接 |
| Go | `db\.Exec\(.*fmt\.Sprintf` | fmt.Sprintf 拼接 SQL |
| C++ | `query\.exec\(.*['"`].*\+.*['"`]\)` | Qt SQL 拼接 |
| C++ | `mysql_query\(.*['"`].*\+` | MySQL C API 拼接 |

### CodeGraph 探索查询

```
# 找到所有 SQL 执行入口
codegraph_explore "execute query execSQL rawQuery createNativeQuery"

# 反向追踪 SQL 执行函数的调用方
codegraph_callers "execute"
codegraph_callers "createQuery"
codegraph_callers "raw"

# 查找用户输入到 SQL 的数据流
codegraph_explore "user_input request_body param form_data sanitize_sql escape"
```

### 审计要点

1. **检查是否使用参数化查询**
   - 应该使用 `?` 或 `%s` 占位符，而非字符串拼接

2. **检查 ORM 的 raw/rawQuery 使用**
   - Django: `MyModel.objects.raw(user_input)`
   - SQLAlchemy: `session.execute(text(user_input))`

3. **检查动态表名/列名**
   - 参数化查询不能用于表名列名，需白名单验证

4. **检查 LIKE/ORDER BY 子句**
   - 常见漏洞点: `LIKE '%' || user_input || '%'`

### 误报排除

- **使用参数化查询**: `cursor.execute("SELECT * FROM users WHERE id = ?", [user_id])` → 安全
- **白名单验证**: 表名经严格白名单验证 → 低风险
- **上下文是测试**: 测试数据固定 → 可忽略
- **内部变量拼接**: 拼接的是程序内部常量，非用户输入 → 低风险

### 严重程度评判

- **Critical**: 用户输入直接拼接到敏感 SQL (SELECT/UPDATE/DELETE)，无过滤
- **High**: 用户输入在非敏感子句中拼接 (如 WHERE 条件)，有基本过滤但可绕过
- **Medium**: 使用了 ORM 但 raw query 中存在拼接，或输入经转义但转义不完整
- **Low**: 测试代码，或拼接的是程序内部变量

---

## 3. 内存越界读写 (CWE-787/125)

**描述**：程序访问数组或缓冲区边界之外的内存，导致数据损坏、崩溃或任意代码执行。

**典型场景**：数组下标未检查、缓冲区长度计算错误、不安全的字符串操作。

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| C++ | `(\w+)\[.*?\+.*?\]` | 表达式作为数组下标 |
| C++ | `memcpy\(.*?,.*?\+.*?,` | memcpy 源/目标指针运算 |
| C++ | `memcpy\(.*?,.*?,.*?\+.*?\)` | memcpy 长度使用表达式 |
| C++ | `strcpy\(|strcat\(|sprintf\(|gets\(` | 不安全字符串函数 |
| C++ | `memcpy\(.*?\+.*?,.*?,` | 目标地址带偏移的 memcpy |
| C++ | `buffer\[.*?\w+.*?\]` | 变量作为数组下标 |
| C++ | `\[(size_t)\(.*?\)\]` | 强转后作为下标 |
| Python | `list\.__getitem__\(.*?\+.*?\)` | Python 列表表达式索引 |
| Python | `array\[.*?:.*?\+.*?\]` | 切片使用表达式 |
| Java | `array\[.*?\+.*?\]` | Java 数组表达式索引 |
| Java | `(\w+)\.get\(.+?\+\)` | List.get() 表达式索引 |
| Java | `ByteBuffer\.get\(.*?\+.*?\)` | ByteBuffer 带偏移访问 |
| Go | `slice\[.*?\+.*?\]` | Go slice 表达式索引 |
| Go | `slice\[.*?:.*?\+.*?\]` | Go slice 表达式切片 |
| Go | `copy\(.*?\+.*?,` | copy 目标/源带偏移 |

### CodeGraph 探索查询

```
# 找到所有内存操作函数
codegraph_explore "memcpy strcpy strcat sprintf gets memcpy_s strcpy_s"

# 查找数组/缓冲区访问模式
codegraph_explore "buffer array index offset bound check"

# 追踪指针运算模式
codegraph_explore "pointer arithmetic offset calculation size"
```

### 审计要点

1. **检查数组/缓冲区访问前是否有边界检查**
   - 索引 < 长度
   - 偏移 + 长度 <= 总大小

2. **检查 memcpy/memmove 的长度参数**
   - 是否用户可控
   - 是否考虑源/目标缓冲区大小

3. **检查字符串操作函数**
   - 是否使用安全版本 (strncpy, snprintf)
   - 目标缓冲区是否足够大

4. **检查指针运算**
   - `ptr + offset` 是否可能越界
   - offset 是否可能为负数导致整数下溢

### 误报排除

- **有明确的边界检查**: 前面有 `if (idx < size)` 检查 → 安全
- **使用安全函数**: 使用 `strncpy_s`、`snprintf` 等带长度参数的 → 较安全
- **编译时固定大小**: `memcpy(buf, src, sizeof(fixed_struct))` → 低风险
- **上下文是测试**: 测试代码中固定值 → 可忽略

### 严重程度评判

- **Critical**: 用户输入直接作为 memcpy 长度或数组索引，无边界检查
- **High**: 用户可控的长度计算，有基本检查但存在整数溢出绕过
- **Medium**: 使用不安全字符串函数 (strcpy)，长度依赖于运行时数据
- **Low**: 偏移量来自程序内部常量，或测试代码

---

## 4. UAF / 双重释放 (CWE-416/415)

**描述**：程序使用已释放的内存 (UAF) 或多次释放同一块内存，可能导致崩溃、信息泄露或任意代码执行。

**典型场景**：释放后继续使用指针、多线程释放竞争、智能指针误用。

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| C++ | `delete\s+(\w+);.*?\1` | delete 后使用同一变量 |
| C++ | `free\([^)]+\);.*?\1` | free 后使用 |
| C++ | `delete\s+\[.*?\](\w+);.*?\1` | delete[] 后使用 |
| C++ | `std::unique_ptr.*?\.get\(\).*?reset\(\)` | unique_ptr.get() 后 reset |
| C++ | `std::shared_ptr.*?\.get\(\).*?reset\(\)` | shared_ptr.get() 后 reset |
| C++ | `(\w+)\.reset\(\).*?\1` | 智能指针 reset 后使用 |
| C++ | `delete\s+.*?delete\s+` | 双重 delete |
| C++ | `free\([^)]+\).*?free\([^)]+\)` | 双重 free |
| C++ | `weak_ptr\.lock\(\).*?\.reset\(\)` | weak_ptr 后续使用 |
| C++ | `pthread_mutex_lock.*?pthread_mutex_unlock.*?pthread_mutex_unlock` | 双重 unlock |
| Python | `ctypes\.free\(.*?\).*?ctypes\.pointer` | ctypes 内存释放后使用 |
| Python | `weakref\.ref\(.*?\)` | Python weakref 使用需检查 |
| Java | `ByteBuffer\.allocate.*?System\.gc\(\)` | ByteBuffer 可能 UAF |
| Java | `sun\.misc\.Unsafe\..*?free` | Unsafe 直接内存操作 |
| Go | `runtime\.SetFinalizer\(.*?\).*?use` | finalizer 后使用 |

### CodeGraph 探索查询

```
# 找到所有内存释放操作
codegraph_explore "delete free free_ptr dealloc release reset"

# 追踪指针生命周期
codegraph_explore "pointer lifecycle ownership free_after_use dangling"

# 查找智能指针使用模式
codegraph_explore "unique_ptr shared_ptr weak_ptr reset get lock"
```

### 审计要点

1. **检查释放后是否有指针使用**
   - delete/free 后是否有访问
   - 是否有悬空指针引用

2. **检查智能指针使用**
   - get() 返回的原始指针生命周期
   - reset() 后是否还有引用

3. **检查多线程释放**
   - 是否有锁保护释放操作
   - 是否存在竞争条件导致双重释放

4. **检查回调/闭包中的释放**
   - 回调中释放对象，外层是否继续使用

### 误报排除

- **释放后立即置空**: `delete p; p = nullptr;` → 安全
- **智能指针管理**: 使用 unique_ptr/shared_ptr 自动管理 → 较安全
- **条件分支释放**: 不同代码路径释放，但逻辑正确 → 低风险
- **上下文是析构函数**: 析构中释放是正常行为 → 安全

### 严重程度评判

- **Critical**: 释放后直接解引用 (如 `delete p; p->foo();`)，多线程环境下双重释放
- **High**: 释放后传递指针到其他函数使用，或回调中释放
- **Medium**: 使用 get() 后 reset，或 weak_ref 使用未检查有效期
- **Low**: 释放前有条件检查，或代码路径分析确认不会使用

---

## 5. 路径遍历 (CWE-22)

**描述**：攻击者通过操控文件路径参数，访问应用程序未授权的文件或目录，可能导致敏感文件泄露。

**典型场景**：用户输入直接拼接到文件路径、未验证路径格式、相对路径未规范化。

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| Python | `open\(['"`].*?\.\./` | 路径包含 ../ |
| Python | `open\(['"`].*?\.\.\\\` | Windows 路径遍历 |
| Python | `Path\(.*?\.\./` | pathlib 路径遍历 |
| Python | `os\.path\.join\(.*?request\.` | 拼接用户输入到路径 |
| Python | `file_read\(.*?\.\./` | 读取文件含 ../ |
| Python | `send_file\(.*?request\.GET\['`\ | Flask send_file 用户输入 |
| Python | `render_template\(|send_from_directory\(.*?request\.` | 模板/静态文件路径 |
| Java | `File\([^)]*?\.\./` | Java File 路径遍历 |
| Java | `FileInputStream\([^)]*?\.\./` | FileInputStream 含 ../ |
| Java | `Files\.readAllBytes\(Paths\.get\([^)]*?\.\./` | NIO 路径遍历 |
| Java | `getRealPath\(.*?\.\./` | Servlet getRealPath |
| Java | `ServletContext\.getResource\([^)]*?\.\./` | Servlet 资源访问 |
| JavaScript/TS | `fs\.readFileSync\(['"`].*?\.\./` | Node.js 文件读取 |
| JavaScript/TS | `fs\.readFile\(['"`].*?\.\./` | Node.js 异步读取 |
| JavaScript/TS | `require\(['"`]\.\./` | require 路径遍历 |
| JavaScript/TS | `res\.sendFile\(['"`].*?\.\./` | Express sendFile |
| JavaScript/TS | `app\.use\(express\.static\([^)]*?\.\./` | 静态文件路径 |
| Go | `os\.Open\(['"`].*?\.\./` | Go Open 路径遍历 |
| Go | `ioutil\.ReadFile\(['"`].*?\.\./` | Go ioutil 路径遍历 |
| Go | `http\.ServeFile\([^)]*?\.\./` | http.ServeFile 路径 |
| C++ | `fstream\.open\(['"`].*?\.\./` | C++ 文件流路径 |
| C++ | `fopen\(['"`].*?\.\./` | C fopen 路径 |
| C++ | `std::ifstream\(['"`].*?\.\./` | ifstream 路径 |

### ⚠️ 框架封装层 Sink 识别（重要）

上表的 Grep 模式基于"原生"文件 API（`open` / `fopen` / `readFile` 等）以及字面量 `../`。**大量项目并不直接调用这些原生 API**，而是在框架/平台抽象层上封装文件操作——固定的 Grep 模式会**漏检**这类 Sink，导致路径遍历审计出现盲区。

**典型封装层 Sink**：

| 框架 / 项目 | 封装的读/写 Sink | 说明 |
|------------|-----------------|------|
| TensorFlow | `Env::NewRandomAccessFile` / `Env::FileExists` / `WriteStringToFile` / `Env::RecursivelyCreateDir` | 文件 I/O 全部走 `Env` 抽象，无 `open` 调用 |
| TensorFlow (Python) | `tf.io.read_file` / `tf.io.write_file` / `tf.io.gfile.*` | op 层封装 |
| Android | `ContentResolver.openFileDescriptor` / `AssetManager.open` / `FileProvider` | 沙箱内的文件访问 |
| ROS / 自研框架 | 各类 `FileSystem` / `Storage` / `VFS` 类 | 名字不固定 |
| 云 SDK | `S3Client.getObject` / `BlobClient.download` / 各种 `Storage.read` | 对象存储抽象 |

**识别方法**（按可用性优先，不强制）：

1. **若当前环境启用了 CodeGraph**（项目根存在 `.codegraph/`），**优先**用它探索框架抽象层，能自动追踪到封装在抽象类/接口背后的真实 Sink：
   ```
   codegraph_explore "Env FileSystem Storage VFS RandomAccessFile WritableFile"
   codegraph_explore "read_file write_file save load checkpoint restore serialize"
   ```
   再用 `codegraph_callers` 从封装 Sink 反向追踪到 Source。CodeGraph 能跨抽象层解析调用关系，是应对封装层最有效的方式。

2. **若环境无 CodeGraph**，通过以下途径把封装 Sink 补进上面的 Grep 模式：
   - 查阅项目文档/头文件，收集框架的文件 I/O API 名（如 `grep -r "class.*Env\|.*FileSystem"` 定位抽象类，再找其方法）
   - 把找到的封装函数名（如 `WriteStringToFile`、`NewRandomAccessFile`）加入 Grep 模式表，按 `\(` 结尾匹配调用点
   - 对字面量 `../` 的依赖要降低——封装层常从配置/序列化数据接收路径，`../` 不一定出现在源码字面量里，**应追踪数据流来源**而非依赖字面量匹配

**实操提示**：审计大型/框架化项目时，先用上述方法建立"该项目特有的文件 I/O Sink 清单"，再按清单扫描；不要直接套用原生 API 模式表就下"未发现路径遍历"的结论。TensorFlow、Android、各类游戏引擎、云原生应用都属此类。

### CodeGraph 探索查询

```
# 找到所有文件操作函数
codegraph_explore "open fopen read write file_get_contents send_file readFileSync"

# 查找路径拼接模式
codegraph_explore "path_join concat normalize realpath basename dirname"

# 追踪用户输入到文件路径的数据流
codegraph_explore "user_input request_body query_param file_path sanitize_path"
```

### 审计要点

1. **检查路径是否包含 ../ 或 ..\\**
   - 直接拼接用户输入到文件路径

2. **检查路径规范化**
   - 是否使用 `os.path.normpath` 或等效函数
   - 是否检查规范化后路径仍在预期目录内

3. **检查路径白名单/黑名单**
   - 是否只允许特定文件名格式
   - 是否禁止特殊字符

4. **检查文件访问权限**
   - 访问前是否验证用户权限
   - 是否有目录边界限制

### 误报排除

- **使用路径规范化**: `os.path.abspath(os.path.join(base, user_path))` 后验证 → 较安全
- **硬编码文件名**: `open("./config.json")` → 安全
- **白名单验证**: 只允许 `[a-zA-Z0-9_\-\.]+` 文件名 → 低风险
- **上下文是测试**: 测试固定文件 → 可忽略
- **相对路径在安全边界内**: 如模板文件在 templates 目录下 → 低风险

### 严重程度评判

- **Critical**: 用户输入直接拼接到敏感文件路径 (如 `/etc/passwd`, 配置文件, 代码文件)
- **High**: 用户输入拼接到文件路径，有基本路径检查但可绕过
- **Medium**: 使用了路径规范化但未验证结果仍在安全目录内
- **Low**: 文件名经白名单验证，或测试代码

---

## 6. 权限绕过 / IDOR (CWE-284/639)

**描述**：应用程序未正确验证用户权限，允许攻击者访问或操作其他用户的资源。

**典型场景**：直接使用用户输入作为对象引用、缺失授权检查、水平越权。

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| Python | `User\.objects\.get\(id=request\.(GET|POST)\['`\ | Django 直接用参数查用户 |
| Python | `get_object_or_404\(.*?request\.(GET|POST)\[` | Django 获取对象未验权 |
| Python | `@login_required` | 仅登录检查，无对象权限 |
| Python | `Document\.objects\.get\(id=.*?request\.` | MongoDB 直接查询 |
| Python | `session\.query\(.*?\)\.filter\(id=.*?request\.` | SQLAlchemy 直接查询 |
| Java | `findById\(.*?request\.(getParameter|getQueryParam)\('`\ | Spring 直接用参数查询 |
| Java | `getOne\(.*?request\.` | JPA 直接查询 |
| Java | `SELECT.*WHERE.*id.*=.*\$\{` | JPA/MyBatis 拼接 ID |
| Java | `@RequestMapping.*@PreAuthorize.*\(false\)` | 禁用授权 |
| Java | `@PermitAll` | 完全开放访问 |
| JavaScript/TS | `User\.findByPk\(.*?req\.(query|params)\.` | Sequelize 直接查询 |
| JavaScript/TS | `db\.collection\('users'\)\.findOne\(\{.*?req\.(query|params)\.` | MongoDB 直接查询 |
| JavaScript/TS | `findById\(.*?req\.(query|params)\[` | Mongoose 直接查询 |
| JavaScript/TS | `await Document\.findById\(req\.params\.id\)` | Mongoose 无权限检查 |
| Go | `db\.Where\("id = \?",.*?c\.Param\(.*?\)\.First\(` | Gorm 直接查询 |
| Go | `Query\("SELECT.*WHERE.*id = \$\?",.*?c\.Param\(` | SQL 直接查询 |
| C++ | `SELECT.*WHERE.*id.*=.*request\[` | C++ SQL 直接拼接 |

### CodeGraph 探索查询

```
# 找到所有权限检查函数
codegraph_explore "check_permission authorize has_access can_access is_owner"

# 查找对象访问模式
codegraph_explore "findById getByPk get_object_or_404 retrieve lookup"

# 追踪用户输入到对象引用的数据流
codegraph_explore "user_input request_param id query_param ownership access_control"
```

### 审计要点

1. **检查对象访问前是否有权限验证**
   - 是否验证当前用户是资源所有者
   - 是否有角色/权限检查

2. **检查直接使用用户输入作为对象 ID**
   - `User.objects.get(id=request.GET['id'])`
   - 是否存在序列化 ID 猜测

3. **检查授权装饰器/注解**
   - Django: `@login_required` 只检查登录，不检查对象权限
   - Spring: `@PreAuthorize` 是否正确配置

4. **检查 API 端点保护**
   - 是否所有访问资源的端点都有权限检查
   - 是否存在未保护的直接访问路径

### 误报排除

- **有对象权限检查**: 访问前验证 `obj.user == current_user` → 安全
- **使用 UUID**: 对象 ID 是 UUID，不可猜测 → 较安全
- **公开资源**: 访问的是公开内容 (如文章列表) → 低风险
- **上下文是管理后台**: 假设管理员已授权 → 低风险
- **内置授权机制**: 使用框架完整的授权系统 (如 Django Guardian) → 较安全

### 严重程度评判

- **Critical**: 无权限检查直接访问敏感用户资源 (如用户资料、订单、消息)
- **High**: 仅检查登录状态，可水平越权访问其他用户数据
- **Medium**: 有基本权限检查但存在逻辑漏洞 (如只检查角色不检查所有权)
- **Low**: 使用 UUID 且有基本检查，或访问的是非敏感公开资源

---

## 7. 加密缺陷 (CWE-327/330)

**描述**：使用弱加密算法、不安全的随机数生成或硬编码密钥，导致数据易被破解。

**典型场景**：使用 MD5/SHA1 做密码哈希、硬编码密钥、使用伪随机数生成器。

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| Python | `hashlib\.md5\( | 使用 MD5 哈希 |
| Python | `hashlib\.sha1\( | 使用 SHA1 哈希 |
| Python | `Crypto\.Cipher\.DES\(|Crypto\.Cipher\.RC4\(` | 弱加密算法 |
| Python | `random\.random\(|random\.randint\( | 使用伪随机数 |
| Python | `PASSWORD\s*=\s*['"`][^'"']{10,}['"`] | 硬编码密码 |
| Python | `SECRET_KEY\s*=\s*['"`][^'"']{10,}['"`] | 硬编码密钥 |
| Python | `pbkdf2_sha256|bcrypt|argon2` | 推荐的密码哈希 |
| Java | `MessageDigest\.getInstance\(['"]MD5['"`]\)` | Java MD5 |
| Java | `MessageDigest\.getInstance\(['"]SHA-?1['"`]\)` | Java SHA1 |
| Java | `Cipher\.getInstance\(['"]DES/` | Java DES 加密 |
| Java | `Cipher\.getInstance\(['"]RC4['"`]\)` | Java RC4 |
| Java | `SecureRandom\(\)\.nextInt\(|Math\.random\(` | 不安全随机数 |
| Java | `private\s+static\s+final\s+String\s+KEY\s*=\s*['"`][^'"']{10,}` | 硬编码密钥 |
| Java | `String\s+password\s*=\s*['"`][^'"']{8,}['"`]` | 硬编码密码 |
| JavaScript/TS | `crypto\.createHash\(['"]md5['"`]\)` | Node.js MD5 |
| JavaScript/TS | `crypto\.createHash\(['"]sha1['"`]\)` | Node.js SHA1 |
| JavaScript/TS | `Math\.random\(|crypto\.randomBytes\(\s*0\s*\)` | 不安全随机数 |
| JavaScript/TS | `const\s+SECRET\s*=\s*['"`][^'"']{20,}['"`]` | 硬编码密钥 |
| JavaScript/TS | `process\.env\.SECRET_KEY` | 环境变量密钥 (推荐) |
| Go | `md5\.New\(\)|sha1\.New\(\)` | Go MD5/SHA1 |
| Go | `des\.NewCipher\(|rc4\.NewCipher\(` | Go 弱加密 |
| Go | `rand\.Intn\(|rand\.Float64\(\)` | Go 伪随机数 |
| Go | `crypto/rand\.Read\(|crypto/rand\.Int\(` | Go 安全随机数 |
| Go | `const\s+Key\s*=\s*['"`][^'"']{20,}['"`]` | 硬编码密钥 |
| C++ | `MD5\(|SHA1\(|DES_` | C++ 弱加密 |
| C++ | `rand\(|srand\(|random\(` | C++ 伪随机数 |
| C++ | `#define\s+KEY\s+['"`][^'"']{10,}['"`]` | C++ 硬编码密钥 |

### CodeGraph 探索查询

```
# 找到所有加密哈希函数
codegraph_explore "hash encrypt cipher md5 sha1 des aes rsa random"

# 查找密钥管理
codegraph_explore "secret_key password api_key private_key salt"

# 追踪随机数使用
codegraph_explore "random srand secure_random token_generate nonce"
```

### 审计要点

1. **检查密码存储**
   - 应该使用 bcrypt/scrypt/argon2，而非 MD5/SHA1
   - 是否有加盐

2. **检查加密算法**
   - 应该使用 AES-256/RSA，而非 DES/RC4/MD5
   - 检查加密模式 (ECB 不安全，应使用 CBC/GCM)

3. **检查随机数生成**
   - 敏感场景应使用密码学安全随机数
   - Python: `secrets` 模块
   - Java: `SecureRandom`
   - Node.js: `crypto.randomBytes`
   - Go: `crypto/rand`

4. **检查密钥管理**
   - 是否硬编码在代码中
   - 是否通过环境变量或密钥管理系统获取
   - HTTPS 证书私钥是否硬编码

### 误报排除

- **非安全场景哈希**: MD5 用于文件校验而非密码 → 低风险
- **使用安全随机数**: 使用 `secrets`/`SecureRandom`/`crypto/rand` → 较安全
- **使用环境变量**: 密钥从 `process.env`/`os.environ` 获取 → 较安全
- **使用强加密**: 使用 AES-256-GCM/RSA-2048+ → 安全
- **测试代码**: 测试中固定值 → 可忽略

### 严重程度评判

- **Critical**: 密码使用 MD5/SHA1 无盐，或硬编码高权限密钥/证书
- **High**: 敏感数据使用 DES/RC4 等弱加密，或密钥硬编码
- **Medium**: 使用伪随机数生成安全 token，或加密使用不安全模式 (如 AES-ECB)
- **Low**: 使用 SHA1 做非密码用途 (如文件校验)，或测试代码

---

## 8. 信息泄露 (CWE-209/532)

**描述**：应用程序向用户泄露敏感信息，如堆栈跟踪、调试信息、密码、密钥等。

**典型场景**：异常直接返回客户端、日志记录敏感信息、调试模式未关闭。

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| Python | `except.*:\s*print\(|except.*:\s*return.*str\(e\)` | 异常直接输出 |
| Python | `traceback\.print_exc\(\)` | 打印堆栈跟踪 |
| Python | `logging\.debug\(['"`].*?password|logging\.info\(['"`].*?password` | 日志记录密码 |
| Python | `logging\.debug\(['"`].*?token|logging\.info\(['"`].*?token` | 日志记录 token |
| Python | `app\.run\(.*?debug=True` | Flask debug 模式 |
| Python | `DEBUG\s*=\s*True` | Django debug 模式 |
| Python | `pprint\(.*?(password|token|key|secret)\)` | 打印敏感信息 |
| Java | `printStackTrace\(\)` | 打印堆栈跟踪 |
| Java | `\.toString\(\).*?response` | 异常信息返回客户端 |
| Java | `logger\.debug\(.*?(password|token|key)\)` | 日志记录敏感信息 |
| Java | `e\.printStackTrace\(\)|throw.*?new.*?\(e\)` | 异常泄露 |
| Java | `System\.out\.println\(.*?(password|token|key)\)` | 控制台输出敏感信息 |
| JavaScript/TS | `console\.log\(.*?(password|token|key)\)` | 日志记录敏感信息 |
| JavaScript/TS | `console\.error\(e\)|res\.send\(e\.stack\)` | 异常信息返回 |
| JavaScript/TS | `app\.get\(['"`]/debug` | 调试端点 |
| JavaScript/TS | `NODE_ENV\s*=\s*['"`]development['"`]` | 开发模式 |
| Go | `log\.Println\(.*?(password|token|key)\)` | Go 日志敏感信息 |
| Go | `fmt\.Println\(.*?(password|token|key)\)` | Go 输出敏感信息 |
| Go | `panic\(.*?err\)|errors\.New\(.*?err\)` | 错误信息泄露 |
| C++ | `std::cout\s*<<.*?(password|token|key)` | C++ 输出敏感信息 |
| C++ | `printf\(.*?(password|token|key)\)` | C printf 输出敏感信息 |
| C++ | `catch.*?\{.*?std::cerr.*?\}` | 异常输出到 stderr |

### CodeGraph 探索查询

```
# 找到所有异常处理和日志函数
codegraph_explore "try catch exception logging logger console.log print"

# 查找敏感信息输出
codegraph_explore "password token secret key api_key debug stack trace"

# 追踪错误处理流程
codegraph_explore "error_handler response_error serialize_error return_exception"
```

### 审计要点

1. **检查异常处理**
   - 是否将完整异常信息返回客户端
   - 堆栈跟踪是否可能泄露内部信息

2. **检查日志记录**
   - 是否记录密码/token/密钥等敏感信息
   - 日志级别是否在生产环境关闭调试

3. **检查调试模式**
   - debug=True 是否在生产环境关闭
   - 是否有未保护的调试端点

4. **检查错误信息**
   - 错误信息是否可能泄露用户存在性
   - 是否泄露内部路径或架构信息

### 误报排除

- **通用异常消息**: `"Invalid input"` 而非具体错误 → 安全
- **脱敏日志**: `logging.info(f"Password: {'*' * len(pwd)}")` → 较安全
- **生产环境配置**: `DEBUG = False` 且有错误处理中间件 → 较安全
- **内部错误**: 异常只在内部记录，返回通用消息 → 较安全
- **上下文是测试**: 测试代码输出 → 可忽略

### 严重程度评判

- **Critical**: 生产环境 debug=True，异常直接返回堆栈跟踪，或日志记录密码/私钥
- **High**: 日志记录 token/api_key，或错误信息泄露用户存在性
- **Medium**: 调试端点未移除，或详细错误信息返回给认证用户
- **Low**: 一般日志记录 (不含敏感信息)，或测试代码

---

## 9. 不安全反序列化 (CWE-502)

**描述**：应用程序反序列化不可信数据，攻击者可操纵序列化数据执行任意代码或绕过安全检查。

**典型场景**：pickle.loads、yaml.load、JSON 反序列化带类型恢复。

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| Python | `pickle\.loads\(|pickle\.load\(|cPickle\.loads\(` | pickle 反序列化 |
| Python | `yaml\.load\(|yaml\.unsafe_load\(` | yaml 不安全加载 |
| Python | `shelve\.open\(|marshal\.loads\(` | shelve/marshal 反序列化 |
| Python | `eval\(.*?(pickle|yaml)\)` | eval 反序列化数据 |
| Python | `json\.loads\(|json\.load\(.*?object_hook` | JSON 反序列化带对象钩 |
| Python | `__reduce__\(|__setstate__\(|__getstate__\(` | pickle 魔术方法 |
| Java | `ObjectInputStream\.readObject\(\)` | Java 反序列化 |
| Java | `XMLDecoder\.readObject\(\)` | XML 反序列化 |
| Java | `XStream\.fromXML\(|Unmarshaller\.unmarshal\(` | XStream/JAXB 反序列化 |
| Java | `Serializable.*implements` | 可序列化类 |
| Java | `readObject\(.*?ObjectInputStream` | 自定义 readObject |
| Java | `Apache\.Commons\.Collections|Transformer` | Commons Collections 利用链 |
| JavaScript/TS | `unserialize\(|msgpack\.decode\(` | PHP/msgpack 反序列化 |
| JavaScript/TS | `JSON\.parse\(.*?reviver` | JSON 反序列化带 reviver |
| JavaScript/TS | `Object\.assign\(.*?JSON\.parse\(` | 合并反序列化对象 |
| JavaScript/TS | `prototype\.pollute` | 原型污染模式 |
| Go | `gob\.NewDecoder\([^)]*\)\.Decode\(` | Go Gob 反序列化 |
| Go | `json\.Unmarshal\(|json\.NewDecoder\([^)]*\)\.Decode\(` | Go JSON 反序列化 |
| C++ | `boost::serialization::load\(|cereal::load\(` | C++ 反序列化 |
| C++ | `deserialize\(|unserialize\(|unmarshal\(` | 通用反序列化函数 |

### CodeGraph 探索查询

```
# 找到所有反序列化函数
codegraph_explore "deserialize unserialize decode parse readObject yaml.load pickle.loads"

# 查找序列化相关类和方法
codegraph_explore "Serializable serializable pickleable reduce setstate getstate"

# 追踪用户输入到反序列化的数据流
codegraph_explore "user_input request_body cookie file_parse unserialize_sanitizer"
```

### 审计要点

1. **检查反序列化数据来源**
   - 是否来自用户输入 (Cookie/参数/文件)
   - 是否有签名验证

2. **检查 pickle 反序列化**
   - Python pickle 可执行任意代码
   - 应该使用 `yaml.safe_load` 而非 `yaml.load`

3. **检查 Java 反序列化**
   - 是否使用白名单限制可反序列化的类
   - 是否引入 Commons Collections 等危险库

4. **检查 JSON 反序列化**
   - `object_hook` 是否可能导致原型污染
   - 是否有类型混淆风险

### 误报排除

- **使用安全函数**: `yaml.safe_load`、`json.loads` (无 object_hook) → 较安全
- **签名验证**: 反序列化前验证 HMAC 签名 → 较安全
- **白名单限制**: 限制可反序列化的类 → 较安全
- **内部数据**: 反序列化的是内部可信数据 → 低风险
- **上下文是测试**: 测试固定数据 → 可忽略

### 严重程度评判

- **Critical**: 直接反序列化用户输入 (Cookie/参数)，无签名验证 (pickle、XMLDecoder、unsafe yaml)
- **High**: 反序列化文件上传内容，或 JSON 使用危险 object_hook/reviver
- **Medium**: 反序列化有签名但实现有缺陷，或使用已知危险库 (Commons Collections)
- **Low**: 反序列化内部数据源，或使用安全函数 (safe_load)

---

## 10. 整数溢出 (CWE-190)

**描述**：整数运算超出其表示范围，导致回绕/截断，常被用作缓冲区溢出的前置——乘积或和被喂给 allocate/reserve/new[]/memcpy/tensor resize/数组索引/步长时，攻击者构造特定 shape 使算术回绕得到小值，从而**分配小缓冲区却拷贝大数据**。

**典型场景**：
- `new T[a * b]` / `malloc(a * b * sizeof(T))`：分配长度乘法溢出
- `output_strides[d] = output_strides[d+1] * output_shape.dim_size(d+1)`：步长链乘溢出（CVE-2023-25662 EditDistance）
- `flat_inner_outer_dims(axis)`：axis 来自输入但参与维度计算（CVE-2023-25668 QuantizeAndDequantize）
- `total += dim_size(d)`：累加溢出
- `index = i * stride + j`：索引算术溢出

> **R2 改进要点**：此前本类只匹配 `memcpy(dst, src, n*sizeof(T))` 一种 sink，**漏掉了所有喂给 stride / allocation / tensor resize / 数组索引的算术**。EditDistance（CVE-2023-25662）的溢出就发生在步长乘法而非 memcpy，正是被旧规则漏掉的中心实例。下面把 sink 集合全面泛化。

### 危险 Sink 集合（任意一个出现在攻击者可控算术后即为高风险）

| Sink 类别 | C++ 模式 | 说明 |
|-----------|---------|------|
| **分配长度** | `new\s+\w+\s*\[[^;]*\*[^;]*\]` / `new\s+\w+\s*\[[^;]*\+[^;]*\]` | `new T[a*b]`、`new T[a+b]` |
| **分配长度** | `(malloc|calloc|realloc|alloca)\s*\([^)]*\*[^)]*\)` | C 分配长度含乘法 |
| **分配长度** | `reserve\s*\([^)]*\*|resize\s*\([^)]*\*` | 容器 reserve/resize |
| **分配长度** | `Allocate\s*\([^,]*,\s*[^)]*\*[^)]*\)` | TF `Allocate(context, bytes)` |
| **分配长度** | `new\s+Tensor|AllocateTensor|AllocateOutput.*size.*\*` | TF tensor 分配 |
| **memcpy/memmove 长度** | `(memcpy|memmove|memset)\s*\([^,]+,\s*[^,]+,\s*[^)]*\*[^)]*\)` | 长度含乘法 |
| **memcpy/memmove 长度** | `(memcpy|memmove)\s*\([^,]+,\s*[^,]+,\s*[^)]*sizeof[^)]*\*` | `n*sizeof(T)` |
| **步长/索引算术** | `stride\s*[\*=].*\*|_strides?\s*\[[^\]]*\]\s*=` | 步长链乘 |
| **步长/索引算术** | `[a-zA-Z_]\w*\s*\*\s*[a-zA-Z_]\w+\s*\+\s*[a-zA-Z_]\w+` | `i*stride+j` 索引 |
| **维度乘积** | `dim_size\s*\([^)]*\)\s*\*|num_elements.*\*|total.*\+=.*dim_size` | tensor 元素总数 |
| **Java 数组/Buffer** | `new\s+\w+\s*\[[^;]*\*|ByteBuffer\.allocate\s*\([^)]*\*` | Java 分配 |
| **Go slice** | `make\(\[\][^,]*,\s*[^)]*\*[^)]*\)` | Go make 长度 |
| **Go slice** | `make\(\[\][^,]*,\s*[^)]*\+[^)]*\)` | Go make 长度加法 |
| **JS Buffer** | `Buffer\.alloc\s*\([^)]*\*|new\s+Uint8Array\s*\([^)]*\*` | Node Buffer 长度 |
| **image/audio decoder 帧数累加（P4）** | `num_frames\s*\+=|frame_count\s*\*|total_frames` | 解码器帧数累加/乘积溢出（CVE-2023-25667 multiframe gif） |
| **image/audio decoder 采样数（P4）** | `num_samples\s*\*|samples_per_channel\s*\*|frequency_bins\s*\*` | 采样数/频谱 bin 累积溢出（AudioSpectrogram 类） |
| **shape 推导链乘（P4）** | `output_dim\s*=\s*.*dim_size.*\*|flattened\s*=\s*.*\*.*dim_size` | shape 推导过程中间乘法离线重算（绕过 `num_elements` 守卫） |

### 溢出信号（命中即说明"有溢出风险"，命中越多越确信）

- **风险信号**：上述 sink 附近**缺失**下列任一守卫 → 高度可疑
  - C++：`MultiplyWithoutOverflow` / `__builtin_mul_overflow` / `__builtin_add_overflow` / `SafeAdd` / `SafeMultiply`
  - Java：`Math.multiplyExact` / `Math.addExact`（带异常的安全变体）
  - Go：无内建，应手写溢出检查
- **TF 特定守卫**：`TensorShape::num_elements()` 内部已用 `MultiplyWithoutOverflow`（`tensorflow/core/util/overflow.h:27`），但**只在 shape 构建时**；任意 `dim_size(d)` 后离线做乘法都不再受保护。

### CodeGraph 探索查询

```
# 找到所有分配/拷贝长度计算
codegraph_explore "Allocate malloc new[] reserve resize memcpy memmove stride dim_size num_elements"

# 反向追踪乘法结果如何流入分配
codegraph_callers "Allocate"
codegraph_callers "AllocateOutput"

# 审查 TensorShape 守卫是否覆盖到 sink
codegraph_node symbol="MultiplyWithoutOverflow" includeCode=true
```

### 审计要点

1. **乘法 → 分配**：`new T[a * b]` 必须确认 `a*b` 经 `MultiplyWithoutOverflow` 或等价检查
2. **步长链乘**：`stride[d] = stride[d+1] * dim[d+1]` 的累积乘积会溢出（CVE-2023-25662 根因）
3. **索引算术**：`base + i*stride` 的 `i*stride` 溢出会越界
4. **累加溢出**：循环 `total += dim_size(d)` 在大 shape 下溢出
5. **signed/unsigned 混用**：`int * size_t` 隐式提升后截断
6. **类型下转换**：`int64 → int32` 截断后再参与运算
7. **image/audio decoder 累加（P4）**：`DecodeGif`/`DecodeJpeg`/`AudioSpectrogram` 等解码路径中帧数/采样数/频谱 bin 的累加或乘积——CVE-2023-25667 multiframe gif 段错误即此形态，`num_frames` 累加未查溢出。审计解码 op 时必须追踪 frame/sample 计数如何流入分配长度

### 误报排除（守卫记功）

> 命中以下任一守卫即**降为 Informational 或关闭**，不要按 Medium+ 报出：

- **TF shape 守卫**：操作数经由 `TensorShape::num_elements()` / `MultiplyWithoutOverflow`（`tensorflow/core/util/overflow.h:27`）且未离线重算
- **C++ 编译器内建**：`__builtin_mul_overflow` / `__builtin_add_overflow` / `__builtin_sub_overflow` 检查返回值
- **Java 安全数学**：`Math.multiplyExact` / `Math.addExact`（溢出抛 ArithmeticException）
- **显式范围检查**：sink 前 `if (a > MAX / b) return error;` 等价守卫
- **常量运算**：编译时可确定不会溢出
- **Python**：int 自动扩展（除非转 `int32` 等定宽类型）

### 严重程度评判

- **Critical**：分配长度使用用户可控乘积且无溢出检查（典型路径：恶意 tensor shape → 分配小缓冲 → 后续 memcpy 溢出，可 RCE）
- **High**：索引/步长算术用用户输入且无范围验证，可越界读写
- **Medium**：signed/unsigned 混用或累加溢出，但上游有部分 shape 校验
- **Low**：内部常量运算，或上游已由 `TensorShape` 守卫完全覆盖

---

## 11. 除零 / 浮点异常 FPE (CWE-369)

**描述**：整数除法或取模的除数为 0（POSIX 下触发 SIGFPE 致崩溃），浮点除零产生 NaN/Inf 污染后续计算。**FPE 在 TensorFlow/XLA 中是被官方多次 CVE 化的类别**（CVE-2023-25666 AudioSpectrogram、CVE-2023-25669 AvgPoolGrad/XLA、CVE-2023-25673 TensorListSplit/XLA、CVE-2023-27579 TFLite conv）。

**典型场景**：
- 除数来自 tensor 元素或 shape 维度，攻击者置 0
- 归一化 `x / sum(x)` 当 sum 为 0
- padding/stride 计算中除以 `(input - kernel + 2*pad) / stride + 1` 的某个分量
- 频谱/卷积中除以窗口长度、channel 数

### Grep 模式

| 语言 | 模式 | 说明 |
|------|------|------|
| **C++（整数除法）** | `(int|long|size_t|int64)[^;]*/\s*[a-zA-Z_]\w+` | 整数除法，除数为变量 |
| **C++（取模）** | `[a-zA-Z_]\w+\s*%\s*[a-zA-Z_]\w+` | 取模，除数为变量 |
| **C++（复合除赋值）** | `[a-zA-Z_]\w+\s*/=\s*[a-zA-Z_]\w+` | `/=` 除赋值 |
| **C++（FPE 高危）** | `fmod\s*\(|std::fmod\s*\(` | 浮点取模 |
| **C++（归一化）** | `/\s*sum\b|/\s*total\b|/\s*norm\b` | 归一化除法（典型 sum=0） |
| **C++（TF kernel）** | `dim_size\s*\([^)]*\)\s*/|num_elements\s*\(\s*\)\s*/` | shape 维度作除数 |
| **TF/XLA HLO** | `div\s+.*zero|HLO.*divide.*shape` | XLA divide 指令 |
| **Python** | `\bdiv\s*=\s*[^/]+/[^/]+` / `/.sum\(|/np\.sum` | 归一化除法 |
| **Python** | `//\s*[a-zA-Z_]\w+` | 整除除数 |
| **Java** | `/\s*[a-zA-Z_]\w+;\s*//|\.divide\(\s*\w+\s*,\s*RoundingMode` | 整数除法或 BigDecimal |
| **Go** | `[a-zA-Z_]\w+\s*/\s*[a-zA-Z_]\w+\s*$` | Go 整数除零 panic |
| **JS** | `/\s*[a-zA-Z_]\w+` | JS 除法（返回 Infinity，污染计算） |
| **TFLite padding/stride（P4）** | `\(.*image_size\s*\+\s*stride\s*-\s*1\)\s*/\s*stride|\(.*input\s*+\s*stride` | TFLite 卷积 padding 计算间接除零（CVE-2023-27579：`padding.h` 形态 `(image_size + stride - 1) / stride`） |
| **flexbuffers 参数作除数（P4）** | `AsInt64\(\)\s*[^;]*[/]|AsInt32\(\)\s*[^;]*[/]` | flexbuffers 解码参数被直接用作除数（F-05 AudioSpectrogram 同类穷举应扩到所有 TFLite op） |

### CodeGraph 探索查询

```
# 找所有除法/取模 sink
codegraph_explore "divide modulo fmod division_by_zero normalization"

# TF 卷积/pooling 中除以 stride/padding 的算术
codegraph_explore "AudioSpectrogram AvgPool Conv stride padding window_length channel"

# 反向追踪除数来源
codegraph_callers "fmod"
```

### 审计要点

1. **除数来源**：是否来自 tensor 元素、shape 维度、用户参数 → 若是，必须查零
2. **归一化路径**：`x / x.sum()`、`softmax` 等是否处理空集/全零
3. **卷积/pooling**：`(input_size - kernel) / stride + 1` 各分量是否查零（CVE-2023-25666/25669）
4. **整数 vs 浮点**：整数除零 → SIGFPE（DoS）；浮点除零 → NaN 污染（数值错误，更隐蔽）
5. **类型下转换**：`float → int` 后再除，可能放大除零影响
6. **TFLite padding/stride 间接除法（P4）**：`lite/kernels/padding.h` 形态 `(image_size + stride - 1) / stride`——CVE-2023-27579 TFLite Conv FPE 的根因。**Phase 3.5 同类穷举规则**：命中 `audio_spectrogram.cc` 的 flexbuffers 除零后，**必须**扩展穷举到所有 TFLite op 的 padding/stride 计算路径，不能止于 mfcc/audio_spectrogram 两例

### 守卫记功（误报排除）

- **显式查零**：sink 前 `OP_REQUIRES(context, divisor != 0, ...)` 或 `if (divisor == 0) return ...`
- **TF 守卫**：`OP_REQUIRES_OK` + 显式 `errors::InvalidArgument`
- **编译期常量**：除数是字面量非 0
- **类型保护**：浮点除零只产生 Inf/NaN（仍需评估下游污染，不能一概排除）

### 严重程度评判

- **High**：整数除零可被攻击者触发（shape/参数可控）→ SIGFPE DoS，对应官方 CVE
- **Medium**：浮点除零污染数值结果，影响模型正确性
- **Low**：除数为内部常量或上游已严格查零

---

## 12. Double-Free / UAF / 临时张量重分配 (CWE-415/416)

**描述**：同一块内存被释放两次（double-free）、释放后继续使用（UAF），或临时缓冲被再次分配前未正确清理。**TensorFlow 有状态 op（pooling generator、random、RNN state）是重灾区**——CVE-2023-25801（FractionalMax/AvgPool double-free）的根因是临时张量在不同代码路径上被重复释放/重分配。

**典型场景**：
- op kernel 用 `forward_input_or_allocate` 取得张量，又在错误路径 `delete`/释放
- 多次调用 `OP_REQUIRES_OK` 失败时，已分配的中间张量未在 cleanup 中释放，或被释放两次
- 智能指针 `release()` 后裸指针仍被持有
- stateful op 的 generator/pool 在多次 Compute() 间被错误重置

> **与 §4 的关系**：§4 给出通用 UAF/double-free 模式；本节聚焦 **TF kernel 的临时张量生命周期**——这是 2.11.x 之后被官方 CVE 化的具体形态，旧规则未覆盖。

### Grep 模式（TF kernel 特定）

| 模式 | 说明 |
|------|------|
| `forward_input_or_allocate\s*\(` | TF 临时张量分配（需审查后续释放路径） |
| `OP_REQUIRES_OK.*context.*Allocate` 后跟 `delete\s+\w+|free\s*\(` | 分配后错误路径手动释放（易漏路径或重复释放） |
| `(scoped_allocator|ScopedAllocator).*Deallocate` | scoped allocator 释放配对 |
| `Tensor\s+\w+\s*\(.*allocator` 后跟多次 `.scalar\(\)|.flat\(` | 张量在多次切片间生命周期混乱 |
| `(persistent_tensor|generator).*reset|stateful.*alloc.*free` | 有状态 op 的 alloc/free 配对 |
| 通用：参见 `vuln-patterns-security.md §4` | C/C++ 通用 UAF 模式 |

### CodeGraph 探索查询

```
# 找所有 TF 临时张量分配点
codegraph_explore "forward_input_or_allocate AllocatePersistentTensor ScopedAllocator"

# 反向追踪 kernel 的 cleanup 路径
codegraph_callers "forward_input_or_allocate"

# 审查 stateful op（pooling/random/rnn）的 alloc/free
codegraph_explore "FractionalPool RandomOp RNN state generator pool allocate deallocate"
```

### 审计要点

1. **错误路径完整性**：kernel 内每个 `OP_REQUIRES_OK` 失败分支是否释放已分配的中间张量；是否可能**重复**释放
2. **`forward_input_or_allocate` 语义**：返回的张量所有权是否清晰；调用方是否在 cleanup 中误释放了 forward 的输入
3. **stateful op 跨调用状态**：generator/pool/iter 在多次 Compute 之间是否被重置或重用
4. **智能指针 release**：`unique_ptr::release()` 后裸指针生命周期
5. **临时 buffer**：`new[]` 分配的工作缓冲是否在所有 return 路径释放且不重复

> **P3 修正——cleanup 分支穷举（CVE-2023-25801 教训）**：第二轮 TF 2.11.0 审计误判 FractionalPool"§12 形态不成立"，根因是**只看 Grad 正常路径**。审计 §12 时必须：
> - **逐路径**审 Compute 路径、Grad 路径、每个 `OP_REQUIRES_OK` 失败分支、每个 early-return
> - 每条路径上 alloc/free 配对：恰好一次释放（既不漏也不重复）
> - stateful op 跨 Compute 的 generator/pool 生命周期是否正确重置
> - **任何一条路径**发现重复释放/漏释放 → 按 §12 原级别报；**禁止因"正常路径安全"就关闭**
> - 详见 `SKILL.md` §4.2.2

### 守卫记功

- **RAII 管理**：使用 `std::unique_ptr` / `std::vector` 而非裸 `new[]`
- **OP_CONTEXT 生命周期**：TF `OpKernelContext` 自动管理 `AllocateOutput` 的张量，调用方不应手动释放
- **明确 forward 标记**：`forward_input_to_output` 明确所有权转移
- **单入口 cleanup**：用 goto/RAII 集中清理，避免多分支遗漏

### 严重程度评判

- **Critical**：远程可触发的 double-free，可被堆元数据操纵转为任意写
- **High**：错误路径下的 double-free/UAF，需特定输入触发
- **Medium**：stateful op 的状态重用错误，多为 DoS 或数值错误
- **Low**：仅在异常路径下泄漏，无 UAF

---

## 13. 缺失输入校验 → NPE / Segfault / OOB 读 (CWE-476/680/119)

> **本类是官方 CVE 的最大一类（占 2.11.x 之后披露约 60%）**。代表：CVE-2023-25659 DynamicStitch、25660 Print、25663 TensorArrayConcatV2、25665 SparseSparseMaximum、25667 multiframe gif、25670 QuantizedMatMul、25674 RandomShuffle/XLA、25675 Bincount/XLA、25676 ParallelConcat/XLA、CVE-2023-33976 upper_bound（缺 rank 校验）。

**核心难点**：这类漏洞**没有一个"危险函数"可 grep**——本质是"该有的 `OP_REQUIRES` / bounds / rank / null check 没有或写错"。本技能的 sink 扫描在此类漏洞上**原理性部分失效**，必须配合 **Phase 3.5 同类纵深穷举** + **逐 op 校验清单**（见 `references/per-op-validation-checklist.md`）+ 静态分析器（见 `references/tooling-and-fuzzing.md`）才能提升召回。

### 漏洞机理分类

| 子类 | 典型根因 | 代表 CVE |
|------|---------|---------|
| **缺 rank/shape 校验** | 解引用 `tensor.dim_size(d)` 前未 `OP_REQUIRES(rank > d)` | CVE-2023-33976 upper_bound |
| **缺 null 检查** | `find()`/`lookup()` 返回 end() 后直接 `->` | 通用 NPE |
| **bounds check 边界错**（非"缺 check"） | `FastBoundsCheck(idx, size)` 存在但 `size` 取错维度 | CVE-2023-25659 DynamicStitch |
| **缺 dtype 校验** | 假设输入是 int32 实为 float → 后续 reinterpret_cast 越界 | 多 op |
| **缺稀疏/ragged 索引校验** | sparse tensor 的 indices/values 长度不一致未查 | CVE-2023-25665 |
| **多帧/批处理缺校验** | gif 多帧、batch 维度未查 | CVE-2023-25667 |

### Grep 模式（识别"潜在缺失校验"的间接信号）

| 模式 | 说明 |
|------|------|
| `dim_size\s*\([^)]*\)\s*[;\)]` 后续无 `OP_REQUIRES.*rank` | 解引用维度前缺 rank 校验 |
| `->\s*[a-zA-Z_]\w+` 前无 `if\s*\([^)]*!=.*end\(\)\|nullptr\)` | 容器/指针解引用前缺检查 |
| `flat\s*<|matrix\(|vec\s*\(` 前无 `OP_REQUIRES.*shape` | tensor 切片前缺 shape 校验 |
| `NumInputs\s*\(\)\s*==|input_\d+_name` 硬编码输入索引 | 假设固定输入数量，未 `OP_REQUIRES` 校验 |
| `reinterpret_cast<[^>]+>\s*\(` 前无 dtype 校验 | 类型重解释前缺 dtype 守卫 |

### CodeGraph 探索查询

```
# 列出某 op 族的 OP_REQUIRES 用量，对比应有清单
codegraph_explore "OP_REQUIRES OP_REQUIRES_OK FastBoundsCheck rank_check shape_check dtype_check"

# 反向追踪某解引用点的数据来源
codegraph_callers "dim_size"

# 按 op 族批量审查
codegraph_explore "DynamicStitch upper_bound SparseMaximum RaggedTensor TensorArray Bincount"
```

### 审计要点（必须配合 per-op 清单）

1. **每个被解引用的 tensor**：是否 `OP_REQUIRES(context, tensor.dims() > d, ...)` 先校验 rank
2. **每个 `dim_size(d)` 的 d**：是否 `[-rank, rank)` 范围内
3. **每个 `flat<T>(idx)` / `matrix()(i,j)`**：bounds 是否经 `FastBoundsCheck` 且**边界值正确**（不止"有没有 check"）
4. **每个 `find()`/`lookup()`**：是否查 `!= end()`
5. **每个多输入 op**：输入数量、dtype、shape 兼容性是否 `OP_REQUIRES`
6. **sparse/ragged op**：indices/values 长度、indices 列数 vs rank 是否一致

### 守卫记功（注意"边界是否正确"）

- **存在不等于正确**：`FastBoundsCheck(idx, size)` 若 `size` 取自错误的维度，仍可能 OOB（CVE-2023-25659 的根因）→ 不能仅凭"有 check"就关闭
- **OP_REQUIRES 三要素齐全**：检查条件 + 错误码 + 检查对象正确
- **封闭注册表**：动态分派但 lookup 表封闭（如 TF 的 `type_spec` 注册表）→ 安全

### 严重程度评判

- **Critical/High**：远程可触发的堆 OOB 写（如 CVE-2023-25668 QuantizeAndDequantize）
- **High**：可触发的 NPE/Segfault（DoS）或 OOB 读（信息泄露）
- **Medium**：需特定输入形状触发
- **Low**：仅在异常路径，影响有限

---

## 附录：已知守卫清单（守卫记功机制 / Guard Credit）

> **目的**：避免 VULN-002/004 式误报——匹配了漏洞"形状"，却忽略已存在的有效守卫。**报 sink 前必须先检查是否被下列守卫覆盖；若覆盖则降级或关闭**。

### C++ / TensorFlow 守卫

| 守卫 | 位置 / 签名 | 防护类 |
|------|------------|--------|
| `MultiplyWithoutOverflow(int64, int64)` | `tensorflow/core/util/overflow.h:27` | 整数溢出（§10） |
| `FastBoundsCheck(index, size)` | `tensorflow/core/framework/bounds_check.h:30` | OOB 索引（§3、§13） |
| `TensorShape::num_elements()` | `tensorflow/core/framework/tensor_shape.cc`（内部用 `MultiplyWithoutOverflow`） | shape 维度乘积溢出 |
| `OP_REQUIRES(ctx, cond, status)` / `OP_REQUIRES_OK` | TF kernel 宏 | 缺失校验（§13）、除零（§11） |
| `CheckTypeSpecIsClass` / 封闭 type 注册表 | type_spec 注册机制 | 动态分派反序列化（防误报） |
| `flatbuffers::Verifier` | FlatBuffers schema 校验 | 模型文件反序列化（§9） |
| `__builtin_mul_overflow` / `__builtin_add_overflow` | Clang/GCC 内建 | 整数溢出（§10） |

### 各语言等价守卫

| 语言 | 整数溢出守卫 | 边界守卫 | 反序列化守卫 |
|------|------------|---------|-------------|
| Java | `Math.multiplyExact` / `Math.addExact` | `Objects.checkIndex` | `ObjectInputFilter` |
| Go | 手写 `if a > max/b` | `len()` 隐式 | 无内建 |
| Python | int 自动扩展 | `len()` 隐式 | `yaml.safe_load` / `ast.literal_eval` |
| Rust | `checked_mul` / `checked_add` | `Vec::get` | `serde` 白名单 |

### 记功规则

- 报告中**显式记录 sink 上游是否有守卫**；有守卫的 finding 必须降为 Informational 并注明守卫名
- **存在 ≠ 正确**：守卫的参数取自正确对象（如 `FastBoundsCheck` 的 size 应为目标维度，不能误取别的维度）
- 守卫上游被绕过（如 `OP_REQUIRES` 检查了 rank 但 dim_size 仍越界）→ 仍按原级别报

---

## 总结

本模式库覆盖 **13 类**安全漏洞（原 10 类 + 新增 §11 除零/FPE、§12 double-free/临时张量重分配、§13 缺失输入校验）。实际使用时：

1. **优先级排序**：先扫 Critical/High；**C++ 项目**优先 §10/§12/§13（占官方 CVE 大头）
2. **守卫记功**：每个 finding 出报告前必查 §附录 的已知守卫清单——命中守卫即降级
3. **可达性优先**：sink 命中不等于漏洞，须反向追踪到不可信 Source（详见 `SKILL.md` Phase 4）
4. **同类穷举**：命中某高危类后，强制遍历该类在全代码库的所有实例（详见 `SKILL.md` Phase 3.5）
5. **多语言兼容**：TensorFlow 主要是 C++/Python，重点关注这两类
6. **人工验证**：自动扫描结果需要人工审查确认
7. **配套文件**：本文件不孤立——`per-op-validation-checklist.md`（§13 的纵深）、`tooling-and-fuzzing.md`（§13 的静态分析器+fuzz）、`regression-suite.md`（验证召回）

**快速参考**：

- **命令注入 (§1)**: `shell=True`, `system(`, `exec(`, `child_process.`
- **SQL 注入 (§2)**: `execute(f"...")`, `"SELECT " + input`, `raw(`
- **内存越界 (§3)**: `memcpy(len +`, `array[user_input]`, `strcpy(`
- **UAF/双重释放 (§4 + §12)**: `delete p; p->`, `free(` 后使用；TF 临时张量 `forward_input_or_allocate` 错误路径
- **路径遍历 (§5)**: `open("../`, `send_file(user_path)`
- **权限绕过 (§6)**: `get(id=request.['id'])` 无验权
- **加密缺陷 (§7)**: `md5(`, `sha1(`, `random.random()`, `KEY = "hardcoded"`
- **信息泄露 (§8)**: `debug=True`, `print(e)`, `logging.info(password)`
- **反序列化 (§9)**: `pickle.loads(`, `yaml.load(`, `ObjectInputStream`
- **整数溢出 (§10)**: `new T[a*b]`, stride 链乘, `i*stride+j`, 累加 `total += dim_size(d)`
- **除零/FPE (§11)**: 整数 `/ divisor` 未查零, 归一化 `/ sum`, XLA `divide`
- **Double-free/临时张量 (§12)**: `forward_input_or_allocate` 后错误路径重复释放, stateful op alloc/free 不配对
- **缺失输入校验 (§13)**: 解引用 `dim_size(d)` 前缺 `OP_REQUIRES(rank)`; `find()` 后缺 `!= end()`
