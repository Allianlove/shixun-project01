import os
import sqlite3
import subprocess
import platform
import shlex
from flask import Flask, render_template, render_template_string, request, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-key-2025-replace-in-production")
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16MB

USERS = {
    "admin": {
        "username": "admin",
        "password": generate_password_hash("admin123"),
        "role": "admin",
        "email": "admin@example.com",
        "phone": "13800138000",
        "balance": 99999,
        "avatar_url": None
    },
    "alice": {
        "username": "alice",
        "password": generate_password_hash("alice2025"),
        "role": "user",
        "email": "alice@example.com",
        "phone": "13900139001",
        "balance": 100,
        "avatar_url": None
    }
}

# 存储 SQLite 注册用户的头像路径（内存映射）
USER_AVATARS = {}
# 存储 SQLite 注册用户的余额（内存映射）
USER_BALANCES = {}

import logging
logging.basicConfig(level=logging.INFO, format="%(message)s")
sql_logger = logging.getLogger("sql_debug")

import re
import secrets
import hashlib
import ipaddress


def is_valid_target(host):
    """验证 IP 地址或域名是否合法，防止命令注入"""
    if not host or len(host) > 255:
        return False
    # 检查 IP 地址（IPv4 和 IPv6）
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # 检查域名格式
    domain_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$'
    if re.match(domain_pattern, host):
        return True
    return False


def generate_csrf_token():
    """生成 CSRF Token 并存入 session"""
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]


def validate_csrf_token():
    """校验 CSRF Token，失败时返回 False"""
    token = request.form.get("_csrf_token")
    stored = session.get("_csrf_token")
    if not token or not stored:
        return False
    return token == stored


@app.context_processor
def inject_globals():
    """向所有模板注入全局变量"""
    username = session.get("username")
    uid = None
    if username:
        conn = sqlite3.connect("data/users.db")
        c = conn.cursor()
        c.execute("SELECT id FROM users WHERE username = ?", (username,))
        row = c.fetchone()
        conn.close()
        if row:
            uid = row[0]
    return dict(current_user_id=uid, csrf_token=generate_csrf_token())


def sanitize_input(value, max_length=100):
    """过滤用户输入：去除前后空白、限制长度、移除危险控制字符"""
    if value is None:
        return ""
    value = str(value).strip()
    value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", value)  # 移除控制字符
    return value[:max_length]


def is_safe_input(value):
    """检查输入是否包含 SQL 注入或 XSS 危险字符"""
    if re.search(r"[\"';\\<>]", value):
        return False
    return True


def init_db():
    """初始化 SQLite 数据库，创建 users 表并插入默认用户"""
    os.makedirs("data", exist_ok=True)
    conn = sqlite3.connect("data/users.db")
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        email TEXT,
        phone TEXT
    )""")
    c.execute("INSERT OR IGNORE INTO users (username, password, email, phone) VALUES (?, ?, ?, ?)",
              ("admin", "admin123", "admin@example.com", "13800138000"))
    c.execute("INSERT OR IGNORE INTO users (username, password, email, phone) VALUES (?, ?, ?, ?)",
              ("alice", "alice2025", "alice@example.com", "13900139001"))
    conn.commit()
    conn.close()


def get_safe_user_info(username):
    """返回脱敏后的用户信息（不包含密码字段）"""
    if username in USERS:
        info = USERS[username].copy()
        info.pop("password", None)
        return info
    # 尝试从 SQLite 查询注册用户
    conn = sqlite3.connect("data/users.db")
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT username, email, phone FROM users WHERE username = ?", (username,))
    row = c.fetchone()
    conn.close()
    if row:
        info = dict(row)
        info["avatar_url"] = USER_AVATARS.get(username)
        info["balance"] = USER_BALANCES.get(username, 0)
        info["role"] = "user"
        return info
    return None


@app.route("/")
def index():
    username = session.get("username")
    user_info = get_safe_user_info(username)
    return render_template("index.html", user=user_info, search_results=None, keyword="",
                           page_content=None, page_error=None)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if not validate_csrf_token():
            return render_template("login.html", error="无效的请求，请重试！")
        username = sanitize_input(request.form.get("username"))
        password = sanitize_input(request.form.get("password"))
        # 先检查内存 USERS 字典（admin/alice，bcrypt 哈希密码）
        if username in USERS and check_password_hash(USERS[username]["password"], password):
            session["username"] = username
            return redirect("/")
        # 再检查 SQLite 数据库（注册用户，明文密码）
        conn = sqlite3.connect("data/users.db")
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        # 使用参数化查询防止 SQL 注入
        sql = "SELECT password FROM users WHERE username = ?"
        sql_logger.info(f"[LOGIN SQL]: {sql} [params: username={username}]")
        c.execute(sql, (username,))
        row = c.fetchone()
        conn.close()
        if row is not None and row["password"] == password:
            session["username"] = username
            return redirect("/")
        return render_template("login.html", error="用户名或密码错误！")
    registered = request.args.get("registered")
    return render_template("login.html", registered=registered)


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        if not validate_csrf_token():
            return render_template("register.html", error="无效的请求，请重试！")
        username = sanitize_input(request.form.get("username"))
        password = sanitize_input(request.form.get("password"))
        email = sanitize_input(request.form.get("email"))
        phone = sanitize_input(request.form.get("phone"))

        # 输入安全校验：拒绝包含 SQL 危险字符的输入
        if not is_safe_input(username) or not is_safe_input(password) \
           or not is_safe_input(email) or not is_safe_input(phone):
            return render_template("register.html", error="输入包含非法字符，请重新输入！")

        conn = sqlite3.connect("data/users.db")
        c = conn.cursor()
        # 使用参数化查询防止 SQL 注入
        sql = "INSERT INTO users (username, password, email, phone) VALUES (?, ?, ?, ?)"
        sql_logger.info(f"[REGISTER SQL]: {sql} [params: username={username}, email={email}, phone={phone}]")
        try:
            c.execute(sql, (username, password, email, phone))
            conn.commit()
        except sqlite3.IntegrityError:
            return render_template("register.html", error="用户名已存在！")
        finally:
            conn.close()
        return redirect("/login?registered=1")
    return render_template("register.html", error=error)


@app.route("/search")
def search():
    keyword = sanitize_input(request.args.get("keyword", ""))
    results = []

    if keyword:
        conn = sqlite3.connect("data/users.db")
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        # 使用参数化查询防止 SQL 注入
        like_pattern = f"%{keyword}%"
        sql = "SELECT id, username, email, phone FROM users WHERE username LIKE ? OR email LIKE ?"
        sql_logger.info(f"[SEARCH SQL]: {sql} [params: {like_pattern}]")
        c.execute(sql, (like_pattern, like_pattern))
        rows = c.fetchall()
        results = [dict(row) for row in rows]
        conn.close()

    username = session.get("username")
    user_info = get_safe_user_info(username)
    return render_template("index.html", user=user_info, search_results=results, keyword=keyword,
                           page_content=None, page_error=None)


@app.route("/upload", methods=["GET", "POST"])
def upload():
    """头像上传页面，需要登录才能访问"""
    if "username" not in session:
        return redirect("/login")
    username = session["username"]
    uploaded_file_url = None
    error = None
    if request.method == "POST":
        if not validate_csrf_token():
            return render_template("upload.html", uploaded_file_url=None, error="无效的请求，请重试！")
        file = request.files.get("file")
        if file and file.filename:
            filename = os.path.basename(file.filename)
            # 移除文件名中的 XSS 危险字符
            filename = re.sub(r'[<>\'"]', '', filename)
            if not filename:
                error = "文件名不合法！"
            else:
                save_dir = os.path.join(app.root_path, "static", "uploads")
                os.makedirs(save_dir, exist_ok=True)
                file.save(os.path.join(save_dir, filename))
                uploaded_file_url = f"/static/uploads/{filename}"
                # 将头像路径保存到用户记录
                if username in USERS:
                    USERS[username]["avatar_url"] = uploaded_file_url
                else:
                    USER_AVATARS[username] = uploaded_file_url
        else:
            error = "请先选择一个文件！"
    return render_template("upload.html", uploaded_file_url=uploaded_file_url, error=error)


@app.errorhandler(413)
def too_large(e):
    return render_template("upload.html", uploaded_file_url=None, error="文件过大！最大允许 16MB。"), 413


@app.route("/profile")
def profile():
    """个人中心，按 user_id 查询资料"""
    if "username" not in session:
        return redirect("/login")
    user_id = request.args.get("user_id", type=int)
    if user_id is None:
        return "缺少 user_id 参数", 400

    conn = sqlite3.connect("data/users.db")
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    sql = "SELECT id, username, email, phone FROM users WHERE id = ?"
    c.execute(sql, (user_id,))
    row = c.fetchone()
    conn.close()

    if row is None:
        return "用户不存在", 404

    user_data = dict(row)
    username = user_data["username"]

    # 合并余额
    if username in USERS:
        user_data["balance"] = USERS[username]["balance"]
        user_data["role"] = USERS[username].get("role", "user")
    else:
        user_data["balance"] = USER_BALANCES.get(username, 0)
        user_data["role"] = "user"

    # 合并头像
    if username in USERS:
        user_data["avatar_url"] = USERS[username].get("avatar_url")
    else:
        user_data["avatar_url"] = USER_AVATARS.get(username)

    same_password = request.args.get("same_password")
    return render_template("profile.html", profile_user=user_data, same_password=same_password)


@app.route("/recharge", methods=["POST"])
def recharge():
    """充值，不校验金额正负"""
    if "username" not in session:
        return redirect("/login")
    if not validate_csrf_token():
        return redirect("/")
    user_id = request.form.get("user_id", type=int)
    amount = request.form.get("amount", type=float, default=0)

    if user_id is None:
        return "缺少 user_id 参数", 400

    conn = sqlite3.connect("data/users.db")
    c = conn.cursor()
    c.execute("SELECT username FROM users WHERE id = ?", (user_id,))
    row = c.fetchone()
    conn.close()

    if row is None:
        return "用户不存在", 404

    username = row[0]

    if username in USERS:
        USERS[username]["balance"] = USERS[username]["balance"] + amount
    else:
        USER_BALANCES[username] = USER_BALANCES.get(username, 0) + amount

    return redirect(f"/profile?user_id={user_id}")


@app.route("/change-password", methods=["POST"])
def change_password():
    """修改密码，不校验原密码、不校验权限"""
    if "username" not in session:
        return redirect("/login")
    if not validate_csrf_token():
        return redirect("/")

    username = request.form.get("username")
    new_password = request.form.get("new_password")

    if not username or not new_password:
        return redirect("/")

    # 检查新密码是否与当前密码相同
    same_password = False
    if username in USERS:
        if check_password_hash(USERS[username]["password"], new_password):
            same_password = True
    else:
        conn = sqlite3.connect("data/users.db")
        c = conn.cursor()
        c.execute("SELECT password FROM users WHERE username = ?", (username,))
        row = c.fetchone()
        conn.close()
        if row and row[0] == new_password:
            same_password = True

    if same_password:
        conn2 = sqlite3.connect("data/users.db")
        c2 = conn2.cursor()
        c2.execute("SELECT id FROM users WHERE username = ?", (username,))
        row2 = c2.fetchone()
        conn2.close()
        user_id = row2[0] if row2 else 0
        return redirect(f"/profile?user_id={user_id}&same_password=1")

    # 更新内存 USERS 字典中的密码（admin/alice）
    if username in USERS:
        USERS[username]["password"] = generate_password_hash(new_password)

    # 更新 SQLite 数据库中的密码（注册用户）
    conn = sqlite3.connect("data/users.db")
    c = conn.cursor()
    sql = "UPDATE users SET password = ? WHERE username = ?"
    sql_logger.info(f"[CHANGE PASSWORD]: username={username}")
    c.execute(sql, (new_password, username))
    conn.commit()

    # 查询该用户的 id 以便重定向到个人中心
    c.execute("SELECT id FROM users WHERE username = ?", (username,))
    row = c.fetchone()
    conn.close()
    user_id = row[0] if row else 0

    return redirect(f"/profile?user_id={user_id}")


@app.route("/page")
def dynamic_page():
    """动态加载页面文件，限制读取范围在 pages/ 目录内"""
    name = request.args.get("name", "")
    page_content = None
    page_error = None

    if name:
        # 获取 pages/ 目录的绝对路径
        pages_dir = os.path.join(app.root_path, "pages")
        # 获取 pages/ 目录的真实路径（解析符号链接）
        pages_dir_real = os.path.realpath(pages_dir)

        # 尝试精确匹配
        file_path = os.path.join(pages_dir, name)
        file_real = os.path.realpath(file_path)
        # 检查是否在 pages/ 目录内且文件存在
        if file_real.startswith(pages_dir_real + os.sep) and os.path.isfile(file_real):
            with open(file_real, "r", encoding="utf-8") as f:
                page_content = f.read()
        else:
            # 尝试加 .html 后缀
            file_path = os.path.join(pages_dir, name + ".html")
            file_real = os.path.realpath(file_path)
            if file_real.startswith(pages_dir_real + os.sep) and os.path.isfile(file_real):
                with open(file_real, "r", encoding="utf-8") as f:
                    page_content = f.read()
            else:
                page_error = "页面不存在"

    username = session.get("username")
    user_info = get_safe_user_info(username)
    return render_template("index.html", user=user_info, search_results=None, keyword="",
                           page_content=page_content, page_error=page_error)


@app.route("/welcome")
def welcome():
    """个性化欢迎页面，使用 render_template_string（用户内容在模板处理后插入，防止 SSTI）"""
    name = request.args.get("name", "")
    if not name:
        content = "<h1>亲爱的用户，欢迎你！</h1>"
    else:
        content = f"<h1>欢迎你，{name}！</h1>"

    template = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>欢迎页 - 用户管理系统</title>
    <link rel="stylesheet" href="/static/css/style.css">
</head>
<body>
    <nav class="navbar">
        <div class="nav-brand">用户管理系统</div>
        <div class="nav-menu">
            <a href="/" class="nav-link">首页</a>
            <a href="/feedback" class="nav-link">反馈</a>
        </div>
    </nav>
    <main class="container">
        <div class="card" style="text-align:center;">
            __CONTENT__
            <p style="margin-top:20px;"><a href="/" class="form-link">← 返回首页</a></p>
        </div>
    </main>
</body>
</html>"""
    # render_template_string 处理不含用户输入的模板（无 SSTI 风险）
    rendered = render_template_string(template)
    # 用户内容在模板处理后插入（{{ }} 不被 Jinja2 解析）
    rendered = rendered.replace("__CONTENT__", content)
    return rendered


@app.route("/feedback", methods=["GET", "POST"])
def feedback():
    """反馈页面，使用 render_template_string（用户内容在模板处理后插入，防止 SSTI）"""
    if request.method == "POST":
        name = request.form.get("name", "")
        message = request.form.get("message", "")
        result_template = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>反馈结果 - 用户管理系统</title>
    <link rel="stylesheet" href="/static/css/style.css">
</head>
<body>
    <nav class="navbar">
        <div class="nav-brand">用户管理系统</div>
        <div class="nav-menu">
            <a href="/" class="nav-link">首页</a>
            <a href="/welcome" class="nav-link">欢迎页</a>
            <a href="/feedback" class="nav-link">反馈</a>
        </div>
    </nav>
    <main class="container">
        <div class="card">
            <h2 class="card-title">__NAME__ 的反馈：</h2>
            <div style="padding:20px 0;font-size:15px;color:#555;line-height:1.8;">
                <p>__MESSAGE__</p>
            </div>
            <p style="margin-top:20px;"><a href="/feedback" class="form-link">← 返回反馈页面</a></p>
        </div>
    </main>
</body>
</html>"""
        # render_template_string 处理不含用户输入的模板（无 SSTI 风险）
        rendered = render_template_string(result_template)
        # 用户内容在模板处理后插入（{{ }} 不被 Jinja2 解析）
        rendered = rendered.replace("__NAME__", name)
        rendered = rendered.replace("__MESSAGE__", message)
        return rendered

    form_template = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>反馈 - 用户管理系统</title>
    <link rel="stylesheet" href="/static/css/style.css">
</head>
<body>
    <nav class="navbar">
        <div class="nav-brand">用户管理系统</div>
        <div class="nav-menu">
            <a href="/" class="nav-link">首页</a>
            <a href="/welcome" class="nav-link">欢迎页</a>
            <a href="/feedback" class="nav-link">反馈</a>
        </div>
    </nav>
    <main class="container">
        <div class="card">
            <h2 class="card-title">用户反馈</h2>
            <form method="POST" action="/feedback" class="feedback-form">
                <div class="form-group">
                    <label for="name">姓名</label>
                    <input type="text" id="name" name="name" placeholder="请输入您的姓名" required>
                </div>
                <div class="form-group">
                    <label for="message">留言</label>
                    <textarea id="message" name="message" rows="5" placeholder="请输入您的反馈意见" required style="width:100%;padding:10px 14px;border:1px solid #ddd;border-radius:6px;font-size:14px;font-family:inherit;outline:none;"></textarea>
                </div>
                <button type="submit" class="btn btn-primary">提交反馈</button>
            </form>
            <p style="margin-top:20px;text-align:center;"><a href="/" class="form-link">← 返回首页</a></p>
        </div>
    </main>
</body>
</html>"""
    return render_template_string(form_template)


@app.route("/ping", methods=["GET", "POST"])
def ping():
    """Ping 网络诊断，使用参数化命令执行防止命令注入"""
    if "username" not in session:
        return redirect("/login")
    result = None
    error = None
    ip = ""
    if request.method == "POST":
        ip = request.form.get("ip", "").strip()
        if ip:
            # 验证目标是否合法
            if not is_valid_target(ip):
                error = "无效的 IP 地址或域名格式！"
            else:
                try:
                    cmd = ["ping", "-c", "3", ip]
                    output = subprocess.check_output(cmd, shell=False, timeout=30, stderr=subprocess.STDOUT)
                    result = output.decode("utf-8", errors="replace")
                except subprocess.CalledProcessError as e:
                    error = e.output.decode("utf-8", errors="replace")
                except subprocess.TimeoutExpired:
                    error = "Ping 超时（30 秒）"
                except Exception as e:
                    error = str(e)
    return render_template("ping.html", result=result, error=error, ip=ip)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    init_db()
    app.run(debug=True, host="0.0.0.0", port=5000)
