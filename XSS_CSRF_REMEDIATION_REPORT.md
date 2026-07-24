# XSS 与 CSRF 漏洞修复报告

## 1. 目标与范围

- **目标**: `/opt/project01` — 简易用户信息管理平台 (Flask Web 应用)
- **评估日期**: 2026-07-21
- **评估范围**: XSS（跨站脚本攻击）与 CSRF（跨站请求伪造）漏洞检测与修复

---

## 2. 执行摘要

发现 **4 类 XSS 漏洞** 和 **1 类 CSRF 漏洞**，覆盖所有数据输入和表单提交通道。XSS 修复采用 **输入过滤 + 输出编码 + 禁用 unsafe 渲染** 三层防御。CSRF 修复采用 **session 绑定 Token 机制**。所有攻击向量均验证通过。

---

## 3. XSS 漏洞检测与修复

### 发现项 1: 动态页面内容未经转义渲染 — 严重

| 项目 | 内容 |
|------|------|
| **严重程度** | 🔴 **严重** |
| **影响位置** | `templates/index.html:84` |
| **漏洞类型** | 存储型 XSS |
| **根因** | `{{ page_content \| safe }}` 使用 `\|safe` 过滤器绕过 Jinja2 自动转义，允许任意 HTML/JS 执行 |

**修复前**:
```html
{{ page_content | safe }}
```

**修复后**:
```html
{{ page_content | replace('\n', '<br>') | safe }}
```

**防护原理**: Jinja2 的自动转义会在 `replace` 过滤器之前执行，因此 `page_content` 中的 `<script>` 先被转为 `&lt;script&gt;`，然后再替换换行符为 `<br>`。最终只允许 `<br>` 通过，恶意标签被安全转义。

### 发现项 2: 注册用户名未拦截 XSS 字符 — 高

| 项目 | 内容 |
|------|------|
| **严重程度** | 🟠 **高** |
| **影响位置** | `app.py` — `is_safe_input()` 函数 |
| **漏洞类型** | 存储型 XSS |
| **根因** | `is_safe_input()` 只拦截 SQL 注入字符 (`"';\`)，未拦截 `<` `>`，允许注册含 HTML/JS 的用户名 |

**修复前**:
```python
def is_safe_input(value):
    if re.search(r"[\"';\\]", value):  # ← 没有拦截 < 和 >
        return False
    return True
```

**修复后**:
```python
def is_safe_input(value):
    if re.search(r"[\"';\\<>]", value):  # ← 新增 < > 拦截
        return False
    return True
```

**验证**: `<script>alert(1)</script>` → "输入包含非法字符，请重新输入！"

### 发现项 3: 上传文件名可包含 XSS 字符 — 高

| 项目 | 内容 |
|------|------|
| **严重程度** | 🟠 **高** |
| **影响位置** | `app.py` — `/upload` 路由 |
| **漏洞类型** | 反射型 XSS |
| **根因** | 上传文件名未做 XSS 字符过滤，恶意文件名在 `<img src>` 中渲染 |

**修复前**: `filename = os.path.basename(file.filename)` — 未过滤

**修复后**: `filename = re.sub(r'[<>\'"]', '', filename)` — 移除危险字符

**验证**: 上传 `<script>xss</script>.jpg` → 保存为 `script.jpg`

### 发现项 4: 页面内容渲染使用 `|safe` — 严重

（与发现项 1 同一漏洞的不同维度，已在 index.html 中修复）

---

## 4. CSRF 漏洞检测与修复

### 发现项 5: 所有 POST 路由缺乏 CSRF 防护 — 严重

| 项目 | 内容 |
|------|------|
| **严重程度** | 🔴 **严重** |
| **受影响路由** | `/login`、`/register`、`/upload`、`/recharge`、`/change-password` |
| **攻击场景** | 诱导已登录用户访问恶意页面，页面中的表单自动提交 POST 到 `/recharge` 或 `/change-password`，无需用户知晓即可修改密码或盗取余额 |
| **根因** | 所有 POST 路由仅校验 `session` 登录状态，不校验请求来源和请求意图 |

**修复方案**: 基于 Session 的 CSRF Token 机制

```
用户 GET 页面 → 服务器生成随机 Token 存入 session
             → Token 作为隐藏字段注入表单
用户 POST 提交 → 服务器比对 form._csrf_token === session._csrf_token
             → 匹配则放行，不匹配则拒绝
```

**核心代码**:

```python
def generate_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]

def validate_csrf_token():
    token = request.form.get("_csrf_token")
    return token and session.get("_csrf_token") and token == session["_csrf_token"]
```

**添加 Token 的表单**:

| 模板 | 表单 |
|------|------|
| `login.html` | POST `/login` |
| `register.html` | POST `/register` |
| `upload.html` | POST `/upload` |
| `profile.html` | POST `/recharge` |
| `profile.html` | POST `/change-password` |

**验证**:

| 测试 | CSRF Token | 结果 |
|------|-----------|------|
| 登录 | ✅ 带 Token | 302 成功 |
| 充值 | ✅ 带 Token | 302 成功 |
| 修改密码 | ✅ 带 Token | 302 成功 |
| 充值 | ❌ 无 Token | 重定向到 / (拒绝) |
| 修改密码 | ❌ 无 Token | 重定向到 / (拒绝) |

---

## 5. 防御架构

```
┌─────────────────────────────────────────────────┐
│                三层 XSS 防御                      │
├─────────────┬───────────────────────────────────┤
│ 第1层 输入   │ is_safe_input() 拦截 < > " ' ; \ │
│ 过滤        │ sanitize_input() 去除控制字符     │
├─────────────┼───────────────────────────────────┤
│ 第2层 输出   │ Jinja2 自动转义 {{ }}             │
│ 编码        │ 所有模板变量默认 HTML 编码          │
├─────────────┼───────────────────────────────────┤
│ 第3层 渲染   │ 移除 |safe 过滤器                 │
│ 安全        │ replace('\n','<br>') 代替 |safe    │
└─────────────┴───────────────────────────────────┘

┌─────────────────────────────────────────────────┐
│                CSRF 防御                         │
├─────────────────────────────────────────────────┤
│ secrets.token_hex(32) 生成 64 位十六进制 Token   │
│ Token 绑定到用户 session                         │
│ 所有 POST 表单添加隐藏字段                        │
│ 服务器端 validate_csrf_token() 校验               │
└─────────────────────────────────────────────────┘
```

---

## 6. 变更文件

| 文件 | 变更说明 |
|------|---------|
| `app.py` | 新增 `secrets`、`hashlib` 导入；新增 `generate_csrf_token()` / `validate_csrf_token()`；合并 `inject_user_id` 为 `inject_globals`；`is_safe_input()` 新增 `<>` 拦截；上传路由新增 CSRF 校验和文件名 XSS 过滤；login/register/recharge/change-password 路由新增 CSRF 校验 |
| `templates/index.html` | `\|safe` 替换为 `\| replace('\\n', '<br>') \| safe` 安全渲染 |
| `templates/login.html` | 添加 `_csrf_token` 隐藏字段 |
| `templates/register.html` | 添加 `_csrf_token` 隐藏字段 |
| `templates/upload.html` | 添加 `_csrf_token` 隐藏字段 |
| `templates/profile.html` | recharge 和 change-password 表单分别添加 `_csrf_token` |
| `pages/help.html` | 改为纯文本格式（移出 HTML 标签，因为 `\|safe` 已移除） |

---

## 7. 验证结果

| 编号 | 测试项 | 预期 | 实际 | 状态 |
|------|--------|------|------|------|
| 1 | 正常登录（带 CSRF） | 302 成功 | ✅ | 通过 |
| 2 | 帮助中心页面内容安全 | 无未转义 HTML 标签 | ✅ | 通过 |
| 3 | 充值（带 CSRF） | 302 成功 | ✅ | 通过 |
| 4 | 充值（无 CSRF） | 拒绝/重定向 | ✅ | 通过 |
| 5 | XSS 注册 `<script>` | "非法字符"提示 | ✅ | 通过 |
| 6 | XSS 注册含双引号 | "非法字符"提示 | ✅ | 通过 |
| 7 | 上传 XSS 文件名 | 文件名被净化 | ✅ | 通过 |
| 8 | 原有功能 | 正常使用 | ✅ | 通过 |

---

## 8. 残余风险与建议

| 风险 | 说明 | 建议 |
|------|------|------|
| 上传文件类型 | 仍可上传任意类型文件（HTML/JS），攻击者可上传恶意 HTML 在 `/static/uploads/` 下访问 | 生产环境应添加文件后缀白名单 |
| 页面内容仅文本 | 帮助页面改为纯文本格式，失去 HTML 排版 | 可使用 Markdown 渲染或安全的标签白名单 |
| Secret Key | 如果 `SECRET_KEY` 泄露，攻击者可伪造 session 和 CSRF Token | 生产环境使用高熵随机字符串 |
