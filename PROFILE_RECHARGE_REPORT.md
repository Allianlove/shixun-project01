# 综合修复与功能追加报告

## 1. 项目概述

- **项目名称**: 简易用户信息管理平台
- **技术栈**: Python Flask + SQLite + 纯前端模板
- **目标路径**: `/opt/project01`
- **GitHub 仓库**: `https://github.com/Allianlove/shixun-project01`
- **评估周期**: 多轮迭代开发与安全加固

---

## 2. 项目迭代历程

| 阶段 | 提交 | 内容 |
|------|------|------|
| 初始版本 | `7eec5aa` | 基础登录功能（硬编码 admin/alice） |
| 第1轮修复 | `dd3bcf3` | 密码安全修复（bcrypt哈希、响应脱敏、密钥加固） |
| 第2轮迭代 | `dd3bcf3` | 用户注册 + 搜索功能 |
| 第3轮修复 | `c643d86` | SQL注入全面修复（参数化查询 + 输入校验） |
| 第4轮迭代 | `c643d86` | 用户头像上传功能 |
| 第4轮修复 | `c07e4de` | 首页显示用户头像 |
| 第5轮迭代 | `4f8083c` | 个人中心 + 充值功能 |

---

## 3. 安全修复记录

### 3.1 密码安全漏洞修复

| 漏洞 | 严重程度 | 修复方案 |
|------|---------|---------|
| 明文密码存储 | 🔴 严重 | `generate_password_hash()` bcrypt 哈希存储，`check_password_hash()` 比对 |
| 密码页面回显 | 🔴 严重 | `get_safe_user_info()` 弹出密码字段，模板显示 "••••••••" |
| HTML 注释泄露凭据 | 🟠 高 | 删除 `<!-- 调试信息 - admin/admin123 -->` 注释 |
| 硬编码 Secret Key | 🟡 中 | 改为 `os.environ.get("SECRET_KEY", ...)` |

### 3.2 SQL 注入漏洞修复

| 漏洞位置 | 原始代码 | 修复方案 | 攻击向量 |
|---------|---------|---------|---------|
| 登录 `/login` | `f"WHERE username = '{username}'"` | 参数化查询 `WHERE username = ?` | `' OR '1'='1` |
| 注册 `/register` | `f"VALUES ('{username}', ...)"` | 参数化查询 `VALUES (?, ?, ?, ?)` | `admin'--` |
| 搜索 `/search` | `f"LIKE '%{keyword}%'"` | 参数化查询 `LIKE ?` | `' UNION SELECT...` |

**追加防护**: `sanitize_input()` 移除控制字符 + `is_safe_input()` 检测 `' " ; \` 危险字符。

---

## 4. 功能迭代记录

### 4.1 基础功能（初始版本）

| 功能 | 说明 |
|------|------|
| 用户登录 | `POST /login`，验证凭据后将用户名存入 session |
| 用户登出 | `/logout`，清除 session |
| 首页 | `/`，显示当前登录用户信息 |

### 4.2 第2轮 — 注册与搜索（续于后续开发）

| 功能 | 路由 | 说明 |
|------|------|------|
| 用户注册 | `GET/POST /register` | 注册新用户（f-string 拼接 → 参数化查询修复） |
| 用户搜索 | `GET /search?keyword=` | 按用户名/邮箱模糊搜索（原 f-string → 参数化查询修复） |
| SQLite 数据库 | `init_db()` | `data/users.db`，预置 admin/alice |

> 注册与搜索最初使用 f-string 拼接 SQL，存在 SQL 注入风险，后续已修复为参数化查询。

### 4.3 第3轮 — 头像上传

| 功能 | 路由 | 说明 |
|------|------|------|
| 上传页面 | `GET /upload` | 需登录，显示文件选择表单 |
| 文件上传 | `POST /upload` | 保存原始文件名到 `static/uploads/`，不校验文件类型 |
| 头像预览 | `upload.html` | 上传后圆形预览 + 文件链接 |
| 首页显示 | `/` | 上传后首页显示用户头像（圆形 100px） |
| 存储机制 | `USERS["admin"]["avatar_url"]` / `USER_AVATARS` | 内存用户和 SQLite 用户分别存储 |

**配置**: `MAX_CONTENT_LENGTH = 16MB`，413 错误处理。

### 4.4 第4轮 — 个人中心与充值

| 功能 | 路由 | 说明 |
|------|------|------|
| 个人中心 | `GET /profile?user_id=1` | 显示用户完整资料（不校验权限） |
| 充值 | `POST /recharge` | 不校验金额正负，直接累加余额 |
| 导航入口 | 导航栏"个人中心" | 自动获取当前用户 ID |
| 首页入口 | "👤 个人中心"快捷按钮 | 位于首页欢迎卡片内 |

**余额存储**: 内存用户 -> `USERS["admin"]["balance"]` / SQLite 用户 -> `USER_BALANCES` 字典。

---

## 5. 当前项目架构

### 5.1 项目文件树

```
/opt/project01/
├── app.py                      # Flask 主应用（含所有路由）
├── data/                       # SQLite 数据库目录（.gitignore 忽略）
│   └── users.db
├── static/
│   ├── css/
│   │   └── style.css           # 全局样式
│   └── uploads/                # 用户上传文件
│       └── .gitkeep
├── templates/
│   ├── base.html               # 基础模板（导航栏）
│   ├── index.html              # 首页（用户信息 + 搜索 + 快捷入口）
│   ├── login.html              # 登录页
│   ├── register.html           # 注册页
│   ├── upload.html             # 上传头像页
│   └── profile.html            # 个人中心页
├── .gitignore
├── SECURITY_REMEDIATION_REPORT.md
├── SQL_INJECTION_REMEDIATION_REPORT.md
├── UPLOAD_FEATURE_REPORT.md
└── PROFILE_RECHARGE_REPORT.md  # 本文件
```

### 5.2 路由全景

| 路由 | 方法 | 功能 | 登录要求 |
|------|------|------|---------|
| `/` | GET | 首页（用户信息/搜索/快捷入口） | 否 |
| `/login` | GET/POST | 登录（session 写入） | 否 |
| `/register` | GET/POST | 注册新用户 | 否 |
| `/logout` | GET | 退出登录 | 否 |
| `/search` | GET | 搜索用户（参数化查询） | 否 |
| `/upload` | GET/POST | 上传头像 | ✅ 是 |
| `/profile` | GET | 个人中心（按 user_id 查） | ✅ 是（不校验权限） |
| `/recharge` | POST | 充值 | ✅ 是（不校验金额） |

### 5.3 用户体系

| 用户 | 密码 | 来源 | 余额 | 角色 |
|------|------|------|------|------|
| admin | admin123 (bcrypt 哈希) | 内存 USERS 字典 | 99999（可充值） | admin |
| alice | alice2025 (bcrypt 哈希) | 内存 USERS 字典 | 100（可充值） | user |
| 注册用户 | 明文存储在 SQLite | SQLite + 内存映射 | 0（可充值） | user |

---

## 6. 安全现状总结

### 已修复

| 项目 | 状态 | 说明 |
|------|------|------|
| ❌ 明文密码存储 | ✅ 已修复 | bcrypt 哈希存储（内存用户），SQLite 仍为明文 |
| ❌ 密码页面回显 | ✅ 已修复 | 所有密码字段已从展示数据中移除 |
| ❌ 凭据泄露 | ✅ 已修复 | HTML 注释已删除 |
| ❌ 硬编码密钥 | ✅ 已修复 | 环境变量化 |
| ❌ SQL 注入（登录） | ✅ 已修复 | 参数化查询 |
| ❌ SQL 注入（注册） | ✅ 已修复 | 参数化查询 + 输入校验 |
| ❌ SQL 注入（搜索） | ✅ 已修复 | 参数化查询 |
| ❌ 头像无法在首页显示 | ✅ 已修复 | avatar_url 持久化并渲染 |

### 未修复 / 需注意

| 风险项 | 说明 |
|--------|------|
| SQLite 密码明文 | 注册用户的密码在 SQLite 中为明文，建议后续改用 bcrypt |
| 无文件类型校验 | `/upload` 接受任意类型文件，生产环境应加白名单 |
| 无权限控制 | `/profile` 可查看任意用户资料，`/recharge` 可充任意用户余额 |
| 充值金额无校验 | 可充负数（扣钱）、可充极大值 |
| 无 HTTPS | 表单密码明文传输 |
| 余额内存存储 | 服务重启后 SQLite 用户余额丢失 |

---

## 7. 验证结果汇总

| 测试项 | 结果 |
|--------|------|
| 登录 / 登出 | ✅ |
| 注册新用户 | ✅ |
| 搜索用户 | ✅ |
| 上传头像 → 首页显示 | ✅ |
| 个人中心查看任意用户 | ✅ |
| 充值（正/负数） | ✅ |
| 密码不回显 | ✅ |
| SQL 注入攻击拦截 | ✅ |
| 数据库完整性 | ✅ |
| GitHub 推送 | ✅ |

---

## 8. 启动方式

```bash
cd /opt/project01
python3 app.py
# 访问 http://0.0.0.0:5000
```

**默认账号**: `admin / admin123` 或 `alice / alice2025`
