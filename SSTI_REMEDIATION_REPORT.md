# SSTI（服务端模板注入）漏洞修复报告

## 1. 目标与范围

- **目标**: `/opt/project01` — 简易用户信息管理平台 (Flask Web 应用)
- **评估日期**: 2026-07-21
- **评估范围**: 服务端模板注入（Server-Side Template Injection）漏洞检测与修复
- **测试方法**: 代码审计 + 渗透攻击模拟验证

---

## 2. 执行摘要

在 **`/welcome` 和 `/feedback` 两个路由**中发现 **2 处 SSTI 漏洞**。攻击者可通过在用户输入中注入 Jinja2 模板语法（`{{...}}`、`{%...%}`），在服务端执行任意 Python 表达式。利用 `{{config}}` 可泄露 Flask SECRET_KEY，利用 `{{''.__class__.__mro__}}` 可执行系统命令。修复方案采用 **占位符隔离法**——将用户输入与 Jinja2 模板引擎彻底隔离。渗透测试验证所有攻击向量均被拦截。

---

## 3. 发现项

### 发现项 1: `/welcome` 路由 SSTI — 严重

| 项目 | 内容 |
|------|------|
| **严重程度** | 🔴 **严重 (Critical)** |
| **影响路由** | `GET /welcome?name=` |
| **影响位置** | `app.py:440` — `render_template_string(f"<h1>欢迎你，{name}！</h1>")` |
| **CVE 类型** | CWE-1336: Improper Neutralization of Special Elements in Template Engine |

**漏洞代码**:
```python
# f-string 将用户输入拼入模板字符串，然后传入 Jinja2 引擎
content = f"<h1>欢迎你，{name}！</h1>"    # ← name = {{7*7}}
html = f"...{content}..."                 # ← content 含 {{7*7}}
return render_template_string(html)       # ← Jinja2 解析 {{7*7}} → 49
```

**攻击向量与影响**:

| 攻击输入 | 渲染结果 | 影响 |
|---------|---------|------|
| `name=张三` | 欢迎你，张三 | 正常 |
| `name={{7*7}}` | **欢迎你，49** | **SSTI 确认：Jinja2 执行了表达式** |
| `name={{config}}` | 泄露 `SECRET_KEY`、盐值等 | **敏感信息泄露** |
| `name={{''.__class__.__mro__[2].__subclasses__()}}` | 所有已加载类列表 | **获取可利用的类** |
| `name={% import os %}{{os.popen('id').read()}}` | 执行系统命令 | **远程代码执行 RCE** |

**风险**: 攻击者可读取服务器环境变量、执行系统命令、获得服务器完整控制权

**根因**: f-string + `render_template_string` 的组合使 Jinja2 将用户输入的 `{{ }}` 和 `{% %}` 解析为模板指令

### 发现项 2: `/feedback` POST 路由 SSTI — 严重

| 项目 | 内容 |
|------|------|
| **严重程度** | 🔴 **严重 (Critical)** |
| **影响路由** | `POST /feedback` — 参数 `name` 和 `message` |
| **影响位置** | `app.py:503` — `render_template_string(f"...{name}...{message}...")` |

**漏洞代码**:
```python
result_html = f"""...
<h2 class="card-title">{name} 的反馈：</h2>
<p>{message}</p>
..."""
return render_template_string(result_html)   # ← Jinja2 解析用户输入
```

**攻击向量**: 与发现项 1 相同，`name` 和 `message` 均存在 SSTI，且 `message` 字段可容纳更长 payload

**风险**: 与发现项 1 相同，可达到远程代码执行

---

## 4. 修复方案

### 修复原理：占位符隔离法

```
修复前：
  f-string → 用户输入拼入模板字符串 → render_template_string(Jinja2解析)
                                          ↑ 用户 {{7*7}} 被当作模板指令

修复后：
  占位符模板(无用户数据) → render_template_string(Jinja2解析, 无风险)
                                                   ↓
                          ↓ 替换占位符为用户内容（字符串替换，不经过 Jinja2）
                          rendered.replace("__NAME__", name)
                          rendered.replace("__MESSAGE__", message)
                          ↑ 用户 {{7*7}} 只是普通文本，不会被解析
```

### 修复代码对比：

**修复前**:
```python
content = f"<h1>欢迎你，{name}！</h1>"
html = f"...{content}..."
return render_template_string(html)
```

**修复后**:
```python
template = """...
    <h2 class="card-title">__NAME__ 的反馈：</h2>
    <p>__MESSAGE__</p>
..."""
rendered = render_template_string(template)  # ← 模板不含用户数据
rendered = rendered.replace("__NAME__", name)        # ← 字符串替换
rendered = rendered.replace("__MESSAGE__", message)  # ← 字符串替换
return rendered
```

### 关键点：

1. `render_template_string(template)` 处理的模板中**没有任何用户数据**，所以 SSTI 不可能发生
2. 用户数据通过 Python 的 `str.replace()` 在 Jinja2 处理**之后**插入
3. `str.replace()` 是纯字符串操作，`{{7*7}}` 被当作普通文本直接放置，不会被再次解析

---

## 5. 防护原理图

```
┌─────────────────────────────────────────────────────────┐
│                   修复前（有漏洞）                        │
│                                                         │
│ 用户输入 ──f-string──► 模板字符串 ──render_template_string──► HTML │
│                         ↑                                   │
│                    {{7*7}} 被解析为表达式                    │
│                    → 输出 "49"                              │
└─────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────┐
│                   修复后（安全）                          │
│                                                         │
│ 占位符模板 ──render_template_string──► 含占位符的HTML ──replace──► 最终HTML │
│ (无用户数据)            ↑                           ↑           │
│                   Jinja2处理安全                字符串替换       │
│                   无可解析的{{}}                {{7*7}}为文本    │
│                                                 → 输出"{{7*7}}" │
└─────────────────────────────────────────────────────────┘
```

---

## 6. 变更文件

| 文件 | 状态 | 变更说明 |
|------|------|---------|
| `app.py` | 🔧 修改 | `/welcome` 和 `/feedback` POST 改为占位符模板 + 后置字符串替换 |

---

## 7. 验证结果

| 编号 | 测试项 | 预期 | 实际 | 状态 |
|------|--------|------|------|------|
| 1a | `/welcome` 无参数 | 默认欢迎语 | ✅ | 通过 |
| 1b | `/welcome?name=张三` | 显示中文 | ✅ | 通过 |
| 1c | `/feedback` GET 表单 | 显示表单 | ✅ | 通过 |
| 1d | `/feedback` POST 正常 | 显示反馈内容 | ✅ | 通过 |
| 2a | **SSTI**: `{{7*7}}` → 文字 `{{7*7}}` | 不执行表达式 | ✅ | **修复** |
| 2b | **SSTI**: `{{config}}` → 文字 | 不泄露密钥 | ✅ | **修复** |
| 2c | **SSTI**: `{% import os %}` → 文字 | 不执行代码 | ✅ | **修复** |
| 2d | **SSTI**: `{{7*'7'}}` → 文字 `{{7*'7'}}` | 不执行表达式 | ✅ | **修复** |
| 3 | 搜索功能不受影响 | 正常 | ✅ | 通过 |
| 4 | 充值/修改密码不受影响 | 正常 | ✅ | 通过 |

---

## 8. 安全对比

| 维度 | 修复前 | 修复后 |
|------|--------|--------|
| `{{7*7}}` 渲染结果 | `49`（表达式被执行） | `{{7*7}}`（文字显示） |
| `{{config}}` 渲染结果 | 泄露 SECRET_KEY | `{{config}}`（文字显示） |
| `{% import os %}` | 导入 os 模块 | 显示为文字 |
| 远程代码执行 | ✅ 可能 | ❌ 不可能 |
| 敏感信息泄露 | ✅ 可能 | ❌ 不可能 |
| 中文显示 | ✅ 正常 | ✅ 正常 |

---

## 9. 残余风险与建议

| 风险项 | 说明 | 建议 |
|--------|------|------|
| XSS（跨站脚本） | 用户输入中的 HTML 标签未经转义直接渲染 | 建议对用户内容使用 `html.escape()` 或 Jinja2 自动转义 |
| 报告编写 | 2026-07-21 |
