# SQL 注入漏洞修复报告

## 1. 目标与范围

- **目标**: `/opt/project01` — 简易用户信息管理平台 (Flask Web 应用)
- **项目**: Flask 用户管理系统
- **评估日期**: 2026-07-19
- **修复范围**: 登录、注册、搜索三个模块中的 SQL 注入漏洞
- **测试方法**: 代码审计 + 渗透攻击模拟验证

## 2. 执行摘要

发现 **3 类 SQL 注入漏洞**，涉及登录、注册、搜索全部数据交互模块。所有漏洞根源均为 **用户输入直接拼接 SQL 语句**（f-string 拼接）。修复方案采用 **参数化查询（Parameterized Query）** 替换字符串拼接，并增加 **输入安全校验层** 作为纵深防御。渗透测试验证所有注入向量均被成功拦截，数据库完好，正常功能不受影响。

---

## 3. 发现项

### 发现项 1: 登录模块 SQL 注入 — 严重

- **严重程度**: **严重 (Critical)**
- **状态**: ✅ 已修复
- **影响位置**: `app.py` — `/login` 路由
- **证据**:
  ```python
  # 修复前：
  sql = f"SELECT password FROM users WHERE username = '{username}'"
  c.execute(sql)

  # 修复后：
  sql = "SELECT password FROM users WHERE username = ?"
  c.execute(sql, (username,))
  ```
- **攻击向量**: 用户名输入 `' OR '1'='1` 会使 SQL 变为 `WHERE username = '' OR '1'='1'`，绕过密码验证登录任意账号
- **根因**: 用户输入的控制字符（单引号）改变了 SQL 语句结构
- **修复方案**: 使用 `?` 占位符的参数化查询，SQLite 驱动自动处理转义
- **验证**: 输入 `' OR '1'='1` 登录 → 返回"用户名或密码错误"（注入失败）
- **后续**: 无

### 发现项 2: 注册模块 SQL 注入 — 严重

- **严重程度**: **严重 (Critical)**
- **状态**: ✅ 已修复
- **影响位置**: `app.py` — `/register` 路由
- **证据**:
  ```python
  # 修复前：
  sql = f"INSERT INTO users (username, password, email, phone) VALUES ('{username}', '{password}', '{email}', '{phone}')"

  # 修复后：
  sql = "INSERT INTO users (username, password, email, phone) VALUES (?, ?, ?, ?)"
  c.execute(sql, (username, password, email, phone))
  ```
- **攻击向量**: 用户名输入 `admin'--` 可注掉后续 SQL，或输入 `', 'hacked'), ('admin` 构造恶意插入
- **根因**: 用户输入直接拼入 VALUES 子句
- **修复方案**: 参数化查询 + 输入安全校验（`is_safe_input()` 检测单引号、分号、反斜杠等危险字符）
- **验证**: 输入 `admin'--` 注册 → 返回"输入包含非法字符"（注入失败）
- **后续**: 无

### 发现项 3: 搜索模块 SQL 注入 — 严重

- **严重程度**: **严重 (Critical)**
- **状态**: ✅ 已修复
- **影响位置**: `app.py` — `/search` 路由
- **证据**:
  ```python
  # 修复前：
  sql = f"SELECT id, username, email, phone FROM users WHERE username LIKE '%{keyword}%' OR email LIKE '%{keyword}%'"

  # 修复后：
  like_pattern = f"%{keyword}%"
  sql = "SELECT id, username, email, phone FROM users WHERE username LIKE ? OR email LIKE ?"
  c.execute(sql, (like_pattern, like_pattern))
  ```
- **攻击向量**: 关键词输入 `' UNION SELECT * FROM users--` 可读取全表数据并回显于页面；输入 `'; DROP TABLE users--` 可删除整个用户表
- **根因**: LIKE 子句中的用户输入未经过滤拼接
- **修复方案**: LIKE 模式中的通配符作为参数传递，LIKE 值也使用 `?` 占位符
- **验证**: UNION 注入搜索 → "无搜索结果"；DROP 注入搜索 → 数据库完整，users 表仍在
- **后续**: 无

---

## 4. 补充防护：输入安全校验

除参数化查询外，新增纵深防御层：

| 防护措施 | 说明 |
|---------|------|
| `sanitize_input()` | 去除控制字符、前后空白、截断超长输入 |
| `is_safe_input()` | 检测 `'` `"` `;` `\` 等 SQL 危险字符，含则拒绝 |
| 注册重复提示 | 捕获 `sqlite3.IntegrityError`，提示"用户名已存在" |
| 控制台日志 | 参数化 SQL 日志记录查询参数（不含密码明文） |

---

## 5. 变更文件

| 文件 | 变更说明 |
|------|----------|
| `app.py` | 替换三处 f-string → 参数化查询；新增 `sanitize_input()` 和 `is_safe_input()`；注册增加输入校验和错误处理 |
| `templates/register.html` | 新增 `error` 变量渲染，可显示"非法字符"和"用户名已存在"提示 |

---

## 6. 验证结果

| 编号 | 测试项 | 预期 | 实际 | 状态 |
|------|--------|------|------|------|
| 1a | 未登录首页 | 显示"请先登录" | ✅ | 通过 |
| 1b | admin 正常登录 | 302 + 欢迎回来 | ✅ | 通过 |
| 1c | 注册新用户并登录 | 注册成功 + 登录成功 | ✅ | 通过 |
| 1d | 搜索功能 | 显示结果表格 | ✅ | 通过 |
| 1e | 无结果搜索 | 显示"无搜索结果" | ✅ | 通过 |
| 1f | 重复用户名注册 | 提示"用户名已存在" | ✅ | 通过 |
| 2a | 登录注入 `' OR '1'='1` | 提示"用户名或密码错误" | ✅ | 通过 |
| 2b | 注册注入 `admin'--` | 提示"非法字符" | ✅ | 通过 |
| 2c | 注册注入含分号 | 提示"非法字符" | ✅ | 通过 |
| 2d | 搜索 UNION 注入 | 无结果 / 无额外数据泄露 | ✅ | 通过 |
| 2e | 搜索 DROP 注入 | 数据库完好，表未被删除 | ✅ | 通过 |
| 3 | 退出登录 | 清除 session 回到未登录 | ✅ | 通过 |

---

## 7. 残余风险与建议

| 风险 | 建议 |
|------|------|
| 密码明文存储 | SQLite 中存储的是明文密码，建议使用 bcrypt/Argon2 哈希后存储 |
| 搜索结果使用 `LIKE` | `%` 和 `_` 通配符仍在 LIKE 模式中有效（非注入问题，属功能行为）。搜索大量数据时注意性能 |
| 数据库文件暴露 | `data/users.db` 位于项目目录下，生产环境应确保 `.gitignore` 包含 `*.db` 并设置文件权限 |
| HTTPS 缺失 | 密码在传输中为明文表单，生产环境必须启用 HTTPS |
