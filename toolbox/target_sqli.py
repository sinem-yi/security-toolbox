"""
toolbox/target_sqli.py
功能 8 专用靶场 —— 一个**故意写错**的、存在布尔盲注漏洞的本地小网站

============================================================
为什么自己写靶场，而不用 sqli-labs / DVWA
============================================================
那些靶场当然更好，但要装 Docker + PHP + MySQL，环境一重，注意力就从
"注入原理"跑到了"环境怎么搭"上。这个靶场只做一件事：
    用标准库起一个 HTTP 服务，把用户输入**原样拼进 SQL**，然后
    只告诉你"找到了几条"——不显示任何具体内容。
这正是布尔盲注的全部前提：
    1. 有注入点（字符串被拼进 SQL）
    2. 页面不回显数据，只有"有 / 没有"两种状态

============================================================
漏洞代码长这样（故意的，别抄）
============================================================
    sql = f"SELECT * FROM movies WHERE title LIKE '%{title}%'"
    用户输入直接进 SQL 语句，没有参数化 —— 这就是注入的根源

正确写法（参数化，输入永远当"数据"而不是"代码"）：
    cur.execute("SELECT * FROM movies WHERE title LIKE ?", (f"%{title}%",))

============================================================
合规声明
============================================================
这个靶场只监听 127.0.0.1（本机回环），外网访问不到；
数据是假数据；目标是练手和教学。
对任何不属于自己的网站做这类测试都是违法的。
============================================================
"""
import html
import sqlite3
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

DEFAULT_PORT = 8899

# ---------- 假数据（和爬虫抓到的电影呼应一下，顺便让表里有东西）----------
MOVIES = [
    (1, "霸王别姬", 9.5), (2, "这个杀手不太冷", 9.5), (3, "肖申克的救赎", 9.5),
    (4, "泰坦尼克号", 9.5), (5, "罗马假日", 9.1), (6, "唐伯虎点秋香", 9.2),
    (7, "乱世佳人", 9.3), (8, "喜剧之王", 9.2), (9, "楚门的世界", 9.3),
    (10, "狮子王", 9.1),
]
USERS = [
    (1, "admin", "abc123", "13800138000"),
    (2, "zhangsan", "p@ssw0rd", "13900139000"),
    (3, "lisi", "qwerty", "13700137000"),
]

# 必须用可重入锁（RLock）：_search 持锁后还要调 _get_db()，
# 而 _get_db() 内部也要拿同一把锁 —— 用普通 Lock 会自己把自己锁死。
_db_lock = threading.RLock()
_db = None
_last_sql = [""]           # 记录最后一次执行的 SQL（教学用：看注入到底改了什么）
_req_log = []              # 请求日志


def _get_db():
    """单例内存数据库（跨请求共享）+ 一把锁，避免多线程写冲突。"""
    global _db
    with _db_lock:
        if _db is None:
            _db = sqlite3.connect(":memory:", check_same_thread=False)
            cur = _db.cursor()
            cur.execute("CREATE TABLE movies (id INTEGER PRIMARY KEY, "
                        "title TEXT, score REAL)")
            cur.executemany("INSERT INTO movies VALUES (?,?,?)", MOVIES)
            cur.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, "
                        "name TEXT, password TEXT, phone TEXT)")
            cur.executemany("INSERT INTO users VALUES (?,?,?,?)", USERS)
            _db.commit()
        return _db


def get_last_sql():
    return _last_sql[0]


def get_log():
    return list(_req_log)


def clear_log():
    _req_log.clear()


PAGE_HOME = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>本地靶场 · 电影搜索</title>
<style>
body{font-family:"Microsoft YaHei",sans-serif;max-width:720px;margin:40px auto;padding:0 20px;color:#222}
input[name=title]{width:320px;padding:6px;font-size:14px}
button{padding:6px 18px;font-size:14px}
.hit{color:#3B6D11;font-weight:bold}
.miss{color:#888}
.tip{background:#F1EFE8;padding:10px 14px;border-radius:6px;font-size:13px;line-height:1.7}
code{background:#eee;padding:1px 5px;border-radius:3px}
</style></head><body>
<h2>电影搜索（本地靶场）</h2>
<form method="get" action="/search">
  <input name="title" placeholder="输入电影名关键词" value="">
  <button type="submit">搜索</button>
</form>
<p><a href="/source">查看漏洞源码</a></p>
<div class="tip">
  这是一个<b>故意留下 SQL 注入漏洞</b>的练习站，只监听本机 127.0.0.1。<br>
  搜索结果<b>只告诉你找到了几条</b>，不显示具体内容 —— 这就是「布尔盲注」的场景。<br>
  试试输入：<code>' AND 1=1 -- </code> 和 <code>' AND 1=2 -- </code>，观察结果差异。
</div>
</body></html>"""

PAGE_SOURCE = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>漏洞源码</title>
<style>body{font-family:Consolas,monospace;max-width:860px;margin:40px auto;padding:0 20px}
pre{background:#f6f6f6;padding:14px;border-radius:6px;overflow:auto}</style></head><body>
<h2>漏洞代码（别抄）</h2>
<pre>sql = f"SELECT * FROM movies WHERE title LIKE '%%{title}%%'"
cur.execute(sql)</pre>
<h2>正确写法（参数化）</h2>
<pre>cur.execute("SELECT * FROM movies WHERE title LIKE ?", (f"%%{title}%%",))</pre>
<p><a href="/">返回搜索页</a></p>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    """一个最小的 HTTP 处理器：首页、搜索、源码三个路由。"""

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/search":
            title = parse_qs(u.query).get("title", [""])[0]
            self._search(title)
        elif u.path == "/source":
            self._html(PAGE_SOURCE)
        else:
            self._html(PAGE_HOME)

    def log_message(self, *args):
        pass                      # 关掉默认日志，免得刷屏

    def _html(self, body, code=200):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _search(self, title):
        # 故意的漏洞：用户输入直接拼进 SQL
        sql = f"SELECT * FROM movies WHERE title LIKE '%{title}%'"
        _last_sql[0] = sql
        hit, err = 0, ""
        try:
            with _db_lock:
                cur = _get_db().cursor()
                cur.execute(sql)
                hit = len(cur.fetchall())
        except Exception as e:
            err = str(e)

        _req_log.append({
            "time": datetime.now().strftime("%H:%M:%S"),
            "title": title,
            "sql": sql,
            "hit": hit,
            "error": err,
        })

        if err:
            body = f'<p class="miss">SQL 执行出错：{html.escape(err)}</p>'
        elif hit:
            body = f'<p class="hit">找到 {hit} 条结果</p>'
        else:
            body = '<p class="miss">没有找到任何结果</p>'
        self._html(PAGE_HOME.replace(
            '<p><a href="/source">查看漏洞源码</a></p>',
            f'{body}<p><a href="/source">查看漏洞源码</a></p>'))


def start_server(port: int = DEFAULT_PORT):
    """启动靶场（后台线程），返回 server 对象，调用 shutdown() 可停止。"""
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


if __name__ == "__main__":
    url = f"http://127.0.0.1:{DEFAULT_PORT}"
    print(f"靶场已启动：{url}")
    print("手动试试：")
    print(f"  {url}/search?title=' AND 1=1 -- ")
    print(f"  {url}/search?title=' AND 1=2 -- ")
    print("Ctrl+C 结束")
    start_server()
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\n已停止")
