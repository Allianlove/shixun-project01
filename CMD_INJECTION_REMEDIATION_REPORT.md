# 命令执行漏洞（Command Injection）修复报告

## 1. 目标与范围

- **目标**: `/opt/project01` — 简易用户信息管理平台 (Flask Web 应用)
- **评估日期**: 2026-07-21
- **评估范围**: 命令执行（Command Injection / OS Command Injection）漏洞检测与修复
- **测试方法**: 代码审计 + 渗透攻击模拟验证

---

## 2. 执行摘要

在 **`/ping` 路由**中发现 **1 处命令执行漏洞**，严重程度为 **严重（Critical）**。攻击者可通过在 IP 输入框中注入 shell 元字符（`;`、`|`、`&&`、`` ` ``、`$()` 等）实现任意系统命令执行，完全控制服务器。

漏洞根因为：**`shell=True` + `f-string` 拼接用户输入**。修复方案采用 **三重防御**：① 取消 `shell=True` 改用参数列表 ② 输入格式白名单校验 ③ 结构化异常处理。渗透测试验证所有攻击向量均被拦截，正常功能完好。

---

## 3. 发现项

### 发现项 1: Ping 功能命令执行漏洞 — 严重

| 项目 | 内容 |
|------|------|
| **严重程度** | 🔴 **严重 (Critical)** |
| **CVE 分类** | CWE-78: Improper Neutralization of Special Elements used in an OS Command |
| **影响路由** | `POST /ping` |
| **影响位置** | `app.py:567-569` |

**漏洞代码**:
```python
cmd = f"ping -c 3 {ip}"                          # f-string 拼接用户输入
output = subprocess.check_output(cmd, shell=True, ...)  # shell=True 启用 shell 解释
```

**攻击向量与影响**:

| 攻击输入 | 实际执行的命令 | 影响 |
|---------|--------------|------|
| `127.0.0.1` | `ping -c 3 127.0.0.1` | 正常 |
| `127.0.0.1;id` | `ping -c 3 127.0.0.1;id` | **执行 id 命令，泄露用户身份 root** |
| `127.0.0.1\|ls` | `ping -c 3 127.0.0.1\|ls` | **列出当前目录文件** |
| `127.0.0.1\`cat /etc/passwd\`` | 反引号命令替换 | **读取系统密码文件** |
| `127.0.0.1$(cat /etc/shadow)` | `$()` 命令替换 | **读取 shadow 密码哈希** |
| `127.0.0.1 && wget ...` | 下载恶意程序 | **植入后门/挖矿程序** |

**漏洞原理**:
```
用户输入 ──f-string──► "ping -c 3 127.0.0.1;id"
                          ↓
subprocess.check_output(..., shell=True)
                          ↓
      /bin/sh -c "ping -c 3 127.0.0.1;id"
                          ↓
                ┌─────────┴──────────┐
              ping 127.0.0.1       id  ← 任意命令执行
```

**根因**: 
1. `shell=True` 将命令字符串传递给 `/bin/sh -c` 执行，shell 会解析 `;`、`|`、`&&`、`` ` ``、`$()` 等元字符
2. f-string 将用户输入直接嵌入命令字符串，攻击者可注入任意 shell 语法

---

## 4. 修复方案

### 三重防御架构

```
┌─────────────────────────────────────────────────────────┐
│                  第1层：取消 shell=True                   │
│  subprocess.check_output(["ping", "-c", "3", ip],        │
│                          shell=False)                    │
│  用列表传递参数，shell=False 直接 exec ping，无 shell 解释  │
├─────────────────────────────────────────────────────────┤
│                  第2层：白名单格式校验                      │
│  is_valid_target(ip) → 只允许合法 IP 或域名               │
│  IP: ipaddress.ip_address() 验证                         │
│  域名: 正则 + 拆分校验，拒绝任何 shell 元字符               │
├─────────────────────────────────────────────────────────┤
│                  第3层：结构化异常处理                      │
│  CalledProcessError → 显示 stderr                        │
│  TimeoutExpired → 显示超时提示                            │
│  其他异常 → 显示错误信息                                  │
└─────────────────────────────────────────────────────────┘
```

### 修复代码对比

**修复前**:
```python
cmd = f"ping -c 3 {ip}"
output = subprocess.check_output(cmd, shell=True, timeout=30, stderr=subprocess.STDOUT)
```

**修复后**:
```python
if not is_valid_target(ip):
    error = "无效的 IP 地址或域名格式！"
else:
    cmd = ["ping", "-c", "3", ip]
    output = subprocess.check_output(cmd, shell=False, timeout=30, stderr=subprocess.STDOUT)
```

### `is_valid_target()` 校验逻辑

```python
def is_valid_target(host):
    """验证 IP 地址或域名是否合法，防止命令注入"""
    # 1. IP 地址验证（IPv4 + IPv6）
    try:
        ipaddress.ip_address(host)  # 内置库，严格校验
        return True
    except ValueError:
        pass
    # 2. 域名验证：只允许字母/数字/点/连字符
    if re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-.]*[a-zA-Z0-9])?$', host):
        if '.' in host:              # 必须含 TLD
            parts = host.split('.')
            for p in parts:
                if len(p) > 63: return False
                if p[0] == '-' or p[-1] == '-': return False
            return re.match(r'^[a-zA-Z]{2,}$', parts[-1])  # TLD 校验
    return False
```

---

## 5. 防护原理对比

| 场景 | 用户输入 | 修复前 (`shell=True`) | 修复后 (`shell=False` + 参数列表) |
|------|---------|----------------------|----------------------------------|
| **正常** | `127.0.0.1` | `ping -c 3 127.0.0.1` ✅ | `ping -c 3 127.0.0.1` ✅ |
| **分号注入** | `127.0.0.1;id` | `ping -c 3 127.0.0.1;id` ❌ **执行** | `ping` 拒绝无效参数 ❌ **拦截** |
| **管道注入** | `127.0.0.1\|ls` | `ping` 输出通过管道给 `ls` ❌ **执行** | `ping` 拒绝无效参数 ❌ **拦截** |
| **与操作** | `127.0.0.1 && whoami` | 条件执行 ❌ **执行** | 格式校验拦截 ❌ **拦截** |
| **反引号** | `\`id\`` | shell 展开反引号 ❌ **执行** | `ping` 逐字传递 ⚠️ **安全** |

---

## 6. 变更文件

| 文件 | 变更说明 |
|------|---------|
| `app.py` | 新增 `import shlex, ipaddress`；新增 `is_valid_target()` 验证函数；`/ping` 路由改为 `shell=False` + 参数列表 + 格式校验 |

---

## 7. 验证结果

| 编号 | 测试项 | 预期 | 实际 | 状态 |
|------|--------|------|------|------|
| 1a | ping 127.0.0.1（正常） | 64 bytes 响应 | ✅ | 通过 |
| 1b | ping google.com（域名） | 正常执行 | ✅ | 通过 |
| 2a | `127.0.0.1;id` 分号注入 | 拦截 | ✅ | 通过 |
| 2b | `127.0.0.1\|ls` 管道注入 | 拦截 | ✅ | 通过 |
| 2c | `127.0.0.1 && whoami` 与操作注入 | 拦截 | ✅ | 通过 |
| 2d | `` 127.0.0.1\`id\` `` 反引号注入 | 拦截 | ✅ | 通过 |
| 2e | `127.0.0.1$(id)` 命令替换 | 拦截 | ✅ | 通过 |
| 3 | 无效域名格式 | 拦截 | ✅ | 通过 |
| 4 | 超长输入(300字符) | 拦截 | ✅ | 通过 |
| 5 | 空 IP | 不报错 | ✅ | 通过 |
| 6 | 原有功能（搜索/充值等） | 正常 | ✅ | 通过 |

---

## 8. 安全性对比

| 维度 | 修复前 | 修复后 |
|------|--------|--------|
| `shell=True` | ✅ 是（主漏洞源） | ❌ 否 |
| f-string 拼接 | ✅ 是 | ❌ 否（改用参数列表） |
| 输入验证 | ❌ 无 | ✅ `is_valid_target()` 白名单 |
| 命令注入风险 | 🔴 RCE 高风险 | 🟢 无风险 |
| 系统级权限泄露 | ✅ 可能 | ❌ 不可能 |
| 后门植入 | ✅ 可能 | ❌ 不可能 |

---

## 9. 其他命令执行风险检查

除 `/ping` 外，对项目其他代码进行了全面审查：

| 位置 | 是否存在命令执行风险 | 说明 |
|------|-------------------|------|
| `subprocess.check_output`（/ping） | 🔴 已修复 | 见本报告 |
| `os.makedirs()` | 🟢 无风险 | 参数为固定路径 |
| `os.path.join()` | 🟢 无风险 | 仅路径拼接，不执行 |
| `open()` / `file.save()` | 🟢 无风险 | 文件操作，非命令执行 |
| `render_template_string()` | 🟢 无风险 | SSTI 已在前次修复中解决 |
| SQL 参数化查询 | 🟢 无风险 | 非命令执行层面 |

**结论**: 项目中唯一的命令执行入口为 `/ping` 路由，已在本轮修复中彻底解决。

---

## 10. 残余风险与建议

| 风险项 | 说明 | 建议 |
|--------|------|------|
| ping 命令可用性 | 容器环境可能无 ping 命令 | 可使用 `socket` 库替代系统 ping |
| 域名 TLD 限制 | 校验要求 TLD 至少 2 位字母，极少数新 TLD 可能不匹配 | 更新 TLD 校验为动态列表 |
| 超时控制 | 30 秒超时可缓解 DoS，但仍占用线程 | 生产环境建议使用异步任务队列 |
