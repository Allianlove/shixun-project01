# 文件包含漏洞（LFI）修复报告

## 1. 目标与范围

- **目标**: `/opt/project01` — 简易用户信息管理平台 (Flask Web 应用)
- **项目**: Flask 用户管理系统
- **评估日期**: 2026-07-21
- **评估范围**: 文件包含/路径遍历漏洞专项检测与修复
- **测试方法**: 代码审计 + 渗透攻击模拟验证

---

## 2. 执行摘要

在 **`/page` 路由**中发现 **3 类文件包含漏洞**，攻击者可读取服务器上任意文件。所有漏洞根源均在于用户输入的 `name` 参数未做任何路径安全性校验，直接拼接文件路径并读取。修复方案采用 **`os.path.realpath()` 路径规范化 + 目录前缀校验** 双重防护。渗透测试验证所有攻击向量均被成功拦截，正常功能不受影响。

---

## 3. 发现项

### 发现项 1: 路径遍历（Path Traversal）— 严重

- **严重程度**: **严重 (Critical)**
- **状态**: ✅ 已修复
- **影响位置**: `app.py:315-318` — `/page` 路由
- **证据**:
  ```python
  # 修复前：
  name = request.args.get("name", "")
  file_path = os.path.join("pages", name)
  if os.path.isfile(file_path):
      with open(file_path, "r", encoding="utf-8") as f:
          page_content = f.read()
  ```
- **攻击向量**:
  ```
  GET /page?name=../app.py           → 读取 app.py 源码
  GET /page?name=../../../../etc/passwd  → 读取系统密码文件
  GET /page?name=../static/css/style.css  → 读取 CSS 文件
  ```
- **风险**: 攻击者可读取服务器上任意文件，包括源代码、配置文件、数据库文件、系统敏感文件（如 `/etc/shadow`、`/proc/self/environ`）
- **根因**: 用户输入的 `name` 参数中的 `../` 序列使 `os.path.join()` 跳出 `pages/` 目录，且 Flask 的 debug 模式会展开路径中的相对引用
- **修复方案**: 使用 `os.path.realpath()` 解析目标文件的真实路径，并验证其是否以 `pages/` 目录的真实路径为前缀
  ```python
  pages_dir_real = os.path.realpath(pages_dir)
  file_real = os.path.realpath(file_path)
  if file_real.startswith(pages_dir_real + os.sep) and os.path.isfile(file_real):
      ...  # 安全读取
  ```
- **验证**: 输入 `../app.py` → 返回"页面不存在"（注入失败）
- **后续**: 无

### 发现项 2: 绝对路径文件读取（Absolute Path Inclusion）— 严重

- **严重程度**: **严重 (Critical)**
- **状态**: ✅ 已修复
- **影响位置**: `app.py:315` — `/page` 路由
- **证据**:
  ```python
  # 修复前 os.path.join 的行为：
  os.path.join("pages", "/etc/passwd")  # POSIX → "/etc/passwd"
  ```
  Python 的 `os.path.join()` 在遇到第二个参数以 `/` 开头时，会丢弃前面的所有路径组件，直接返回第二个参数
- **攻击向量**:
  ```
  GET /page?name=/etc/passwd    → 读取系统密码文件
  GET /page?name=/proc/self/environ → 读取环境变量
  GET /page?name=/etc/shadow    → 读取用户密码哈希
  ```
- **风险**: 攻击者可通过绝对路径读取系统上任意文件
- **根因**: `os.path.join()` 的第二个参数以 `/` 开头时，返回值为该绝对路径本身，跳过了 `pages/` 前缀
- **修复方案**: 与路径遍历使用相同的防护机制——`os.path.realpath()` 解析 + 目录前缀校验，从根本上杜绝读取 `pages/` 目录之外的文件
- **验证**: 输入 `/etc/passwd` → 返回"页面不存在"（注入失败）`
- **后续**: 无

### 发现项 3: URL 编码绕过（Encoding Bypass）— 严重

- **严重程度**: **严重 (Critical)**
- **状态**: ✅ 已修复
- **影响位置**: `app.py:315` — `/page` 路由
- **证据**:
  ```
  GET /page?name=..%2f..%2fapp.py
  ```
  使用 URL 编码的 `%2f`（`/`）和 `%2e`（`.`）尝试绕过简单的关键字过滤
- **风险**: 如果修复方案仅依赖字符串匹配（如 `if "../" in name`），编码后的序列可轻松绕过
- **根因**: 仅靠黑名单过滤 `../` 或 `..\\` 是不够的，编码、双重编码等多种绕过方式可绕过黑名单
- **修复方案**: 采用白名单机制的路径校验——不关心用户输入的字符串具体内容，只关心最终解析后的文件真实路径是否在允许范围内
- **验证**: 输入 `..%2f..%2fapp.py` → 返回"页面不存在"（注入失败）
- **后续**: 无

---

## 4. 修复方案详解

### 修复前：
```python
@app.route("/page")
def dynamic_page():
    name = request.args.get("name", "")
    ...
    file_path = os.path.join("pages", name)      # 直接拼接用户输入
    if os.path.isfile(file_path):                  # 直接读取文件
        ...
```

### 修复后：
```python
@app.route("/page")
def dynamic_page():
    name = request.args.get("name", "")
    ...
    pages_dir = os.path.join(app.root_path, "pages")
    pages_dir_real = os.path.realpath(pages_dir)  # 获取 pages/ 真实路径

    file_path = os.path.join(pages_dir, name)
    file_real = os.path.realpath(file_path)        # 获取文件真实路径
    # 白名单校验：文件必须在 pages/ 目录内
    if file_real.startswith(pages_dir_real + os.sep) and os.path.isfile(file_real):
        with open(file_real, "r", encoding="utf-8") as f:
            page_content = f.read()
```

### 防护原理：

| 攻击向量 | 用户输入 | os.path.join 结果 | os.path.realpath 结果 | 是否以 pages/ 为前缀 | 结果 |
|---------|---------|------------------|---------------------|-------------------|------|
| 正常页面 | `help` | `pages/help` → 不存在 → `pages/help.html` | `/opt/pages/help.html` | ✅ 是 | 通过 |
| 路径遍历 | `../app.py` | `pages/../app.py` | `/opt/app.py` | ❌ 否 | 拦截 |
| 绝对路径 | `/etc/passwd` | `pages//etc/passwd` → `/etc/passwd` | `/etc/passwd` | ❌ 否 | 拦截 |
| 深层遍历 | `../../etc/passwd` | `pages/../../etc/passwd` | `/etc/passwd` | ❌ 否 | 拦截 |
| URL 编码 | `..%2fapp.py` | `pages/..%2fapp.py` | `/opt/..%2fapp.py`（文件不存在） | ❌ 否 | 拦截 |

---

## 5. 变更文件

| 文件 | 状态 | 变更说明 |
|------|------|---------|
| `app.py` | 🔧 修改 | `/page` 路由路径校验改为 `os.path.realpath()` + 前缀白名单校验；`pages_dir` 基于 `app.root_path` 构建 |

---

## 6. 验证结果

| 编号 | 测试项 | 预期 | 实际 | 状态 |
|------|--------|------|------|------|
| 1a | `name=help` 正常访问 | 显示帮助内容 | ✅ | 通过 |
| 1b | `name=help.html` 带后缀 | 显示帮助内容 | ✅ | 通过 |
| 1c | 不传 name 参数 | 不报错 | ✅ | 通过 |
| 2a | `name=../app.py` **路径遍历** | "页面不存在"，无源码泄露 | ✅ | 通过 |
| 2b | `name=/etc/passwd` **绝对路径** | "页面不存在"，无文件读取 | ✅ | 通过 |
| 2c | `name=../../../../etc/passwd` **深层遍历** | "页面不存在" | ✅ | 通过 |
| 2d | `name=..%2f..%2fapp.py` **编码绕过** | "页面不存在" | ✅ | 通过 |
| 3 | 登录后查看帮助中心 | 欢迎 + 帮助内容 | ✅ | 通过 |
| 4 | 搜索功能不受影响 | 结果表格正常 | ✅ | 通过 |
| 5 | 退出登录 | 回到未登录状态 | ✅ | 通过 |

---

## 7. 零信任原则

| 原则 | 修复前 | 修复后 |
|------|--------|--------|
| 用户输入不可信 | ❌ 直接拼接入路径 | ✅ 路径规范化 + 白名单前缀校验 |
| 最小权限 | ❌ 可读取任意文件 | ✅ 只允许读取 pages/ 目录内文件 |
| 默认拒绝 | ❌ 默认允许所有路径 | ✅ 不匹配白名单则拒绝 |
| 纵深防御 | ❌ 单层路径拼接 | ✅ 双重解析（abspath + realpath）+ 前缀校验 |

---

## 8. 残余风险与建议

| 风险 | 说明 | 建议 |
|------|------|------|
| Flask Debug 模式 | debug=True 会暴露更详细的错误信息和 PIN 码，配合 LFI 可 RCE | 生产环境禁用 debug 模式 |
| 内容渲染 | `page_content \| safe` 直接渲染 HTML，XSS 风险 | 建议只渲染纯文本或使用 Markdown 渲染 |
| pages/ 目录权限 | 如果 pages/ 下存在其他敏感文件可能被读取 | 确保 pages/ 只存放预期公开的文件 |
