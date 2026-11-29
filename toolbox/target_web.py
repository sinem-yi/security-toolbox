"""
toolbox/target_web.py
功能 13a 专用靶场 —— 一个**故意把敏感文件暴露出来**的本地小网站

============================================================
这个靶场要教会你什么
============================================================
真实网站上线时，开发者常常"顺手"把不该公开的东西留在了 Web 目录下：
    .git/          整个代码仓库（里面可能有写死的密钥、历史提交）
    .env           数据库账号密码（明文）
    backup.sql     数据库备份（全站用户数据）
    www.zip        整站源码打包
    config.php.bak 编辑器自动生成的备份文件
    /admin/        后台入口
这些文件**没有任何链接指向它们**，所以正常访问网站的人永远看不到。
但只要猜对了路径，服务器就会老老实实地把它们交出来 —— 这就是目录扫描。

============================================================
本靶场的核心机关：软 404（Soft 404）
============================================================
"路径不存在"这件事，服务器有两种表达方式：

  硬 404（老实）：
      HTTP/1.1 404 Not Found
      → 扫一眼状态码就知道不存在，扫描器很好写。

  软 404（不老实，本靶场默认使用这个）：
      HTTP/1.1 200 OK
      <html><h1>页面不存在</h1>...</html>
      → 状态码是 200！如果扫描器只看状态码，"整个网站的每一条路径都存在"，
        结果全是假货。这就是新手写目录扫描器最常见的翻车点。

怎么识破？看**响应体长度**：
  不存在的路径，服务器返回的都是同一张"页面不存在"的页面，长度恒定。
  真实存在的页面，长度各不相同。
所以正确做法是：**先用一串随机路径量出"不存在时有多长"**，
再把长度和它一致的结果全部丢掉。

这个思路和功能 12 子域名爆破里的「泛解析检测」是一模一样的：
    泛解析  = 随机子域名也能解析出 IP   → 拿随机名字试一次就识破
    软 404  = 随机路径也能返回 200      → 拿随机路径试一次就识破
**同一个套路，换个靶面再来一次。** 这就是渗透测试里反复出现的思维方式。

本靶场留了开关 set_soft404(False) 可以切成硬 404，
教学时可以现场切换，亲眼看到"只看状态码"的扫描器是怎么集体误报的。

============================================================
合规声明
============================================================
只监听 127.0.0.1（本机回环），外网访问不到；数据全是假的。
对任何不属于自己的网站做目录扫描都是违法的。
============================================================
"""
import io
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

DEFAULT_PORT = 8900          # 与功能 8 注入靶场的 8899 错开，两个靶场可以同时开着

# 软 404 开关：True = 不存在也返回 200（陷阱模式）；False = 老实返回 404
_soft404 = [True]

UA_NOTE = ""


def set_soft404(enabled: bool):
    """切换软 404 模式（教学用：切换后重扫一次，对比结果的差别）。"""
    _soft404[0] = bool(enabled)


def is_soft404():
    return _soft404[0]


# ============================================================
# 页面内容
# ============================================================
def _page(title, body):
    return ('<!DOCTYPE html>\n<html lang="zh-CN"><head><meta charset="utf-8">'
            f'<title>{title}</title><style>'
            'body{font-family:"Microsoft YaHei",sans-serif;max-width:760px;'
            'margin:40px auto;padding:0 20px;color:#222;line-height:1.7}'
            'code{background:#eee;padding:1px 5px;border-radius:3px}'
            '.tip{background:#F1EFE8;padding:10px 14px;border-radius:6px;'
            'font-size:13px}</style></head><body>\n'
            f'{body}\n</body></html>')


HOME = _page("星海科技 · 官方网站", """
<h2>星海科技</h2>
<p>我们是一家做企业级数据服务的公司。（这是一个练习用的假网站）</p>
<ul>
  <li><a href="/about.html">关于我们</a></li>
  <li><a href="/news.html">新闻动态</a></li>
  <li><a href="/contact.html">联系方式</a></li>
</ul>
<div class="tip">
  这是功能 13a「目录扫描」的专用靶场。表面上看只有上面 3 个页面，<br>
  但 Web 目录里还留着开发者忘了删的东西 —— 用字典把它们猜出来。
</div>
""")

ABOUT = _page("关于我们 · 星海科技", """
<h2>关于我们</h2><p>成立于 2019 年，专注企业级数据中台建设。</p>
<p><a href="/">返回首页</a></p>
""")

NEWS = _page("新闻动态 · 星海科技", """
<h2>新闻动态</h2><p>2024-05：新版数据中台发布。</p>
<p><a href="/">返回首页</a></p>
""")

CONTACT = _page("联系方式 · 星海科技", """
<h2>联系我们</h2><p>电话：010-12345678<br>邮箱：hi@xinghai.example</p>
<p><a href="/">返回首页</a></p>
""")

# robots.txt：本意是告诉搜索引擎"别爬这些"，结果等于**把敏感路径画成地图给人看**
ROBOTS = """User-agent: *
Disallow: /admin/
Disallow: /backup/
Disallow: /test/
Disallow: /api/
Disallow: /config.php.bak

# 上面这几行是管理员写给搜索引擎看的，
# 但任何人都下载得到这个文件 —— 相当于把后台入口主动报了出来。
"""

# ---- 高危：源码仓库 ----
GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = false
\tbare = false
[remote "origin"]
\turl = https://github.com/xinghai-tech/official-website.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "master"]
\tremote = origin
\tmerge = refs/heads/master
[user]
\tname = zhangwei
\temail = zhangwei@xinghai.example
"""

GIT_HEAD = "ref: refs/heads/master\n"

# ---- 高危：环境变量（明文账号密码）----
ENV_FILE = """APP_NAME=星海官网
APP_ENV=production
APP_DEBUG=false

DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=xinghai_web
DB_USERNAME=root
DB_PASSWORD=Xh@2024#ProdSecret

REDIS_HOST=127.0.0.1
REDIS_PASSWORD=redis_prod_888

MAIL_USER=noreply@xinghai.example
MAIL_PASSWORD=mailpass_2024
ALIYUN_ACCESS_KEY=LTAI5tFakeKeyForDemoOnly
"""

# ---- 高危：数据库备份 ----
DB_SQL = """-- MySQL dump 10.13  Distrib 8.0.32
-- 演示用假数据，字段结构照抄真实电商后台

CREATE TABLE `users` (
  `id` int NOT NULL AUTO_INCREMENT,
  `username` varchar(64) NOT NULL,
  `password_hash` varchar(128) NOT NULL,
  `phone` varchar(20) DEFAULT NULL,
  `id_card` varchar(32) DEFAULT NULL,
  PRIMARY KEY (`id`)
);

INSERT INTO `users` VALUES
  (1,'admin','$2y$10$8Kj3..../hash1...','13800138000','110101199001011234'),
  (2,'zhangwei','$2y$10$2Lp9..../hash2...','13900139000','110101199203054321'),
  (3,'lisi','$2y$10$7Qw1..../hash3...','13700137000','110101198807126543');

-- 注：真实泄露里这里会有几万条手机号 + 身份证号。
"""

# ---- 高危：编辑器备份文件 ----
CONFIG_BAK = """<?php
// 这个文件是 editplus 自动存下的备份，开发者忘了删
return [
    'db_host' => '127.0.0.1',
    'db_user' => 'root',
    'db_pass' => 'Xh@2024#ProdSecret',
    'db_name' => 'xinghai_web',
    'secret_key' => 'sk_live_8f3a9c2b1d7e4560',
];
"""

WEB_CONFIG = """<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <connectionStrings>
    <add name="DefaultConnection"
         connectionString="Server=127.0.0.1;Database=xinghai_web;Uid=root;Pwd=Xh@2024#ProdSecret;" />
  </connectionStrings>
  <appSettings>
    <add key="UploadPath" value="D:\\\\www\\\\uploads" />
  </appSettings>
</configuration>
"""

SVN_ENTRIES = """<?xml version="1.0" encoding="utf-8"?>
<wc-entries>
  <entry kind="dir" name="" revision="417" url="svn://10.0.0.7/xinghai/trunk"/>
</wc-entries>
"""

# ---- 中危 ----
PHPINFO = _page("phpinfo()", """
<h2>phpinfo() 调试页</h2>
<p>PHP Version 7.4.33 &nbsp;|&nbsp; System: Windows NT &nbsp;|&nbsp;
   extension_dir: C:\\php\\ext</p>
<p>这个页面会暴露 PHP 版本、加载的扩展、真实磁盘路径、环境变量。
   版本一旦爆出 CVE，攻击者直接照着打。</p>
<p><a href="/">返回首页</a></p>
""")

ADMIN_LOGIN = _page("后台登录", """
<h2>星海后台管理系统</h2>
<form method="post">
  <div>账号：<input name="user"></div>
  <div>密码：<input name="pass" type="password"></div>
  <div><button>登录</button></div>
</form>
<div class="tip">后台入口本身不算漏洞，但它是暴力破解的靶心 —— 见功能 11。</div>
""")

SWAGGER = """{
  "swagger": "2.0",
  "info": {"title": "星海内部 API", "version": "1.0"},
  "host": "api.xinghai.example",
  "paths": {
    "/v1/user/list": {"get": {"summary": "用户列表（无需鉴权）"}},
    "/v1/order/export": {"get": {"summary": "订单导出"}},
    "/v1/internal/migrate": {"post": {"summary": "内部数据迁移"}}
  }
}
"""

# ---- 目录列表（Directory Listing）：目录没放 index.html，服务器把文件全列出来 ----
def _listing(path, names):
    rows = "".join(f'<li><a href="{path}{n}">{n}</a></li>' for n in names)
    return _page(f"Index of {path}", f"""
<h2>Index of {path}</h2>
<ul>{rows}</ul>
<div class="tip">这一页叫「目录列表泄露」：目录下没有 index.html，
    服务器就把里面的文件全列了出来 —— 等于把家底摊开给你看。</div>
""")


BACKUP_LISTING = _listing("/backup/", ["db.sql", "www.zip", "2024-05-01.tar.gz"])
UPLOAD_LISTING = _listing("/uploads/", ["contract_2024.pdf", "salary.xlsx"])
TEST_LISTING = _listing("/test/", ["phpinfo.php.bak", "debug.php"])
API_LISTING = _listing("/api/", ["swagger.json", "v1/"])

# ---- 软 404 页面：注意内容固定、不含用户请求的路径，所以长度恒定 ----
SOFT404 = _page("页面不存在 - 星海科技", """
<h2>404 · 页面不存在</h2>
<p>抱歉，你访问的页面不存在或已被删除。</p>
<p><a href="/">返回首页</a></p>
""")

HARD404 = _page("404 Not Found", """
<h2>404 Not Found</h2>
<p>The requested URL was not found on this server.</p>
""")


def _make_zip():
    """真的打一个 zip 出来 —— 让"源码泄露"这件事可以下载、可以解压看。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("index.html", HOME)
        z.writestr("about.html", ABOUT)
        z.writestr("config/database.php", CONFIG_BAK)
        z.writestr("admin/login.php", ADMIN_LOGIN)
        z.writestr("README.md", "# 星海官网源码\n\n内部仓库，请勿外传。\n")
    return buf.getvalue()


ZIP_BYTES = _make_zip()          # 启动时生成一次，之后每次请求都返回同一份（长度恒定）
TARGZ_BYTES = b"FakeTarball\x00" * 40


# ============================================================
# 路由表：路径 -> (状态码, Content-Type, 内容)
# ============================================================
def _txt(s):
    return ("text/plain; charset=utf-8", s.encode("utf-8"))


def _htm(s):
    return ("text/html; charset=utf-8", s.encode("utf-8"))


def _routes():
    r = {}
    r["/"] = (200, *_htm(HOME))
    r["/index.html"] = (200, *_htm(HOME))
    r["/about.html"] = (200, *_htm(ABOUT))
    r["/news.html"] = (200, *_htm(NEWS))
    r["/contact.html"] = (200, *_htm(CONTACT))
    r["/robots.txt"] = (200, *_txt(ROBOTS))

    # 后台
    r["/admin/"] = (403, *_htm(_page("403 Forbidden", "<h2>403 · 禁止访问</h2>"
                                     "<p>这个目录不允许直接浏览。</p>")))
    r["/admin/login.php"] = (200, *_htm(ADMIN_LOGIN))

    # 备份目录（目录 + 文件）
    r["/backup/"] = (200, *_htm(BACKUP_LISTING))
    r["/backup/db.sql"] = (200, *_txt(DB_SQL))
    r["/backup/www.zip"] = (200, "application/zip", ZIP_BYTES)
    r["/backup/2024-05-01.tar.gz"] = (200, "application/gzip", TARGZ_BYTES)

    # 源码 / 配置泄露（高危）
    r["/.git/config"] = (200, *_txt(GIT_CONFIG))
    r["/.git/HEAD"] = (200, *_txt(GIT_HEAD))
    r["/.env"] = (200, *_txt(ENV_FILE))
    r["/.svn/entries"] = (200, *_txt(SVN_ENTRIES))
    r["/web.config"] = (200, *_txt(WEB_CONFIG))
    r["/config.php.bak"] = (200, *_txt(CONFIG_BAK))

    # 中危
    r["/phpinfo.php"] = (200, *_htm(PHPINFO))
    r["/test/"] = (200, *_htm(TEST_LISTING))
    r["/test/phpinfo.php.bak"] = (200, *_htm(PHPINFO))
    r["/api/"] = (200, *_htm(API_LISTING))
    r["/api/swagger.json"] = (200, "application/json", SWAGGER.encode("utf-8"))
    r["/uploads/"] = (200, *_htm(UPLOAD_LISTING))
    r["/server-status"] = (403, *_htm(_page("403 Forbidden", "<h2>403</h2>")))
    return r


ROUTES = _routes()

# 目录：请求不带尾斜杠时，真实服务器会 301 到带斜杠的版本
DIRS = ["/admin/", "/backup/", "/test/", "/api/", "/uploads/"]

# 故意暴露服务器指纹（信息泄露的教学点：扫描器可以从响应头读到）
# 注意：BaseHTTPRequestHandler 默认会把自己的 Server 头也加上，
# 这里把两个类属性改掉，让指纹看起来像一台真的 nginx + PHP 机器。
EXTRA_HEADERS = [
    ("X-Powered-By", "PHP/7.4.33"),
]


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx/1.18.0"
    sys_version = ""              # 去掉默认的 "Python/3.x" 尾巴
    def do_GET(self):
        path = urlparse(self.path).path

        # 目录不带尾斜杠 -> 301（和 nginx 的行为一致）
        if not path.endswith("/"):
            for d in DIRS:
                if path == d.rstrip("/"):
                    self._redirect(path + "/")
                    return

        hit = ROUTES.get(path)
        if hit is None:
            # 不存在的路径
            if is_soft404():
                # 陷阱：仍然返回 200，只有量长度才能识破
                self._send(200, *_htm(SOFT404))
            else:
                self._send(404, *_htm(HARD404))
            return

        self._send(*hit)

    def do_HEAD(self):
        self.do_GET()

    def log_message(self, *args):
        pass                      # 关掉默认日志，免得刷屏

    def _send(self, code, ctype, data: bytes):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in EXTRA_HEADERS:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, location):
        self.send_response(301)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        for k, v in EXTRA_HEADERS:
            self.send_header(k, v)
        self.end_headers()


def start_server(port: int = DEFAULT_PORT):
    """启动靶场（后台线程），返回 server 对象，调用 shutdown() 可停止。"""
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


if __name__ == "__main__":
    url = f"http://127.0.0.1:{DEFAULT_PORT}"
    print(f"Web 靶场已启动：{url}")
    print()
    print("手动试试（注意三条路径的状态码差别）：")
    print(f"  {url}/.env             -> 200，明文数据库密码")
    print(f"  {url}/admin/           -> 403，存在但不让看")
    print(f"  {url}/backup           -> 301，跳转说明是目录")
    print(f"  {url}/no-such-page-xyz -> 软404：状态码是 200！")
    print()
    print("Ctrl+C 结束")
    start_server()
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\n已停止")
