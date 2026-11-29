"""
toolbox/core_dirscan.py
功能 13a：目录 / 敏感文件扫描 —— 纯算法层（不依赖 GUI，可单独测试）

============================================================
原理
============================================================
Web 服务器的工作方式，本质上是"把 URL 路径映射到磁盘上的文件"。
    http://site/about.html   ->  /var/www/about.html
文件在，服务器就返回内容；文件不在，就返回"不存在"。

问题在于：网站只会给访问者**链出去**的那几个页面做入口，
其余留在目录里的东西没有任何链接指向 —— 但**它们依然能被访问**。
    .git/         整个代码仓库（含历史提交里删掉的密钥）
    .env          数据库账号密码（明文）
    backup.sql    数据库备份（全站用户数据）
    www.zip       整站源码
    config.php.bak  编辑器自动备份
这些就是"被遗忘的房间"。目录扫描 = 拿字典挨个敲门，听回声判断房间里有没有东西。

============================================================
状态码的语义（背下来，这是扫描器的眼睛）
============================================================
    200    存在，且能访问        → 最想要的结果
    301/302 重定向              → 多半是目录（服务器补了个尾斜杠）
    401    需要登录              → 存在，但要凭证
    403    存在，但拒绝访问      → **好消息**：说明这儿有东西，只是不让看
    404    不存在                → 但小心下面说的"软 404"
    5xx    服务端炸了            → 可能这个路径真的存在、只是处理时报错

============================================================
本模块最大的坑：软 404（Soft 404）
============================================================
很多网站为了"友好"，不存在的页面也返回 200，只是内容是一张
"页面不存在"的提示页。如果扫描器只看状态码 —— 结果全场 200，全是假货。

识破方法和功能 12 子域名爆破里的「泛解析检测」是同一招：
    先请求一串**随机路径**（这串字符不可能真实存在），
    量出"不存在时服务器返回多长"，
    之后凡是长度和它一样的，一律判"不存在"。

    泛解析  = 随机子域名也能解析出 IP  → 随机名字试探
    软 404  = 随机路径也能返回 200     → 随机路径试探
**换了个靶面，招式一模一样。**

============================================================
合规声明
============================================================
只对自有站点或已明确授权的目标使用。默认靶场是本机 127.0.0.1:8900。
未经授权扫描他人网站属于违法行为。
============================================================
"""
import random
import re
import string
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit, urljoin

import requests

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")

# 每个线程独享一个 Session：requests 的 Session 不是线程安全的
_local = threading.local()


def _session():
    s = getattr(_local, "s", None)
    if s is None:
        s = requests.Session()
        # 环境里配了 HTTP_PROXY，不关掉的话连 127.0.0.1 也会被发去代理然后超时
        s.trust_env = False
        s.headers["User-Agent"] = UA
        _local.s = s
    return s


class Throttle:
    """全局节流器：保证任意两次请求之间至少间隔 interval 秒。

    为什么不在每个线程里 sleep？
        8 个线程各 sleep 0.5 秒，整体速率是 8/0.5 = 16 次/秒，节流失效。
    必须是全局的时间戳控制，速率才真的是 1/interval 次/秒。
    """

    def __init__(self, qps):
        self.interval = 1.0 / qps if qps and qps > 0 else 0.0
        self._lock = threading.Lock()
        self._next_at = 0.0

    def wait(self):
        if self.interval <= 0:
            return
        with self._lock:
            now = time.time()
            at = max(now, self._next_at)
            self._next_at = at + self.interval
        wait = at - time.time()
        if wait > 0:
            time.sleep(wait)


# ============================================================
# 输入处理
# ============================================================
def normalize_base(text: str) -> str:
    """
    把用户输入洗成一个干净的站点根地址（不带结尾斜杠）。
    能处理：127.0.0.1:8900 / http://127.0.0.1:8900/ / HTTPS://Site.com/a/b?x=1
    """
    if not text:
        return ""
    s = text.strip()
    if not re.match(r"^https?://", s, re.I):
        s = "http://" + s            # 没写协议就默认 http
    u = urlsplit(s)
    if not u.netloc:
        return ""
    return f"{u.scheme.lower()}://{u.netloc}"


def normalize_path(word: str) -> str:
    """字典里的一条 -> 规范路径（保证以 / 开头）。"""
    w = (word or "").strip()
    if not w:
        return ""
    if not w.startswith("/"):
        w = "/" + w
    return w


# ============================================================
# 请求
# ============================================================
def fetch(url: str, timeout: float = 5.0, throttle=None) -> dict:
    """
    发一次 GET（**不跟随重定向** —— 否则 301 就被吃掉了，看不到"这是个目录"）。

    返回统一结构，不抛异常：
        {"url","status","length","location","server","powered","error","body"}
        body 只保留前 4KB，够做关键词匹配，又不会占太多内存。
    """
    out = {"url": url, "status": 0, "length": 0, "location": "",
           "server": "", "powered": "", "error": "", "body": ""}
    try:
        if throttle:
            throttle.wait()
        r = _session().get(url, timeout=timeout, allow_redirects=False)
        out["status"] = r.status_code
        out["length"] = len(r.content)
        out["location"] = r.headers.get("Location", "")
        out["server"] = r.headers.get("Server", "")
        out["powered"] = r.headers.get("X-Powered-By", "")
        out["body"] = r.text[:4096]
    except requests.exceptions.Timeout:
        out["error"] = "超时"
    except requests.exceptions.ConnectionError:
        out["error"] = "连接失败"
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    return out


# ============================================================
# 基准探测：这个网站"不存在"的时候长什么样
# ============================================================
def probe_baseline(base: str, timeout: float = 5.0, rounds: int = 2) -> dict:
    """
    先摸清目标网站的脾气，返回：
        {
          "ok":             bool  站点能不能连上
          "error":          str   连不上时的原因
          "soft404":        bool  是不是软 404（不存在也返回 200）
          "notfound_status": int  硬 404 时的状态码（如 404），没有就是 None
          "lengths":        [int] 软 404 页面的长度（几个随机路径量出来的）
          "home":           dict  首页的响应（顺手把服务器指纹带回来）
        }
    """
    base = normalize_base(base)
    out = {"ok": False, "error": "", "soft404": False,
           "notfound_status": None, "lengths": [], "samples": [], "home": None}
    if not base:
        out["error"] = "目标地址为空"
        return out

    home = fetch(base + "/", timeout=timeout)
    out["home"] = home
    if home["error"]:
        out["error"] = f"无法连接 {base}：{home['error']}"
        return out
    out["ok"] = True

    lengths, statuses, samples = [], [], []
    for _ in range(max(1, rounds)):
        rnd = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
        r = fetch(base + "/" + rnd, timeout=timeout)
        if r["error"]:
            continue
        statuses.append(r["status"])
        if r["status"] == 200:
            lengths.append(r["length"])
            # 同时留一份内容样本（只取前 512 字符，够比对又不占内存）
            samples.append({"length": r["length"], "body": r["body"][:512]})

    if lengths:
        # 随机路径都能返回 200 —— 实锤软 404，记下它的长度和内容样本
        out["soft404"] = True
        out["lengths"] = sorted(set(lengths))
        out["samples"] = samples
    non200 = [s for s in statuses if s != 200]
    if non200:
        # 取出现次数最多的那个非 200 状态码当作"不存在"的标志
        out["notfound_status"] = max(set(non200), key=non200.count)
    return out


def _looks_like_notfound(length: int, body: str, baseline: dict,
                         tol_ratio: float = 0.05, tol_min: int = 32) -> bool:
    """
    这个响应是不是"页面不存在"那张页？

    只比长度是不够的：真实页面偶尔长度和 404 页就差几个字节
    （比如 about.html 是 524 字节、404 页是 534 字节），光比长度会**误杀真实页面**。
    所以分两步：
        1. 长度得跟基准差不多（差太多一定不是同一张页）
        2. 长度接近时再比对内容 —— 内容都一样，才是真的"不存在"
    """
    for s in baseline.get("samples", []):
        base_len = s["length"]
        tol = max(tol_min, int(base_len * tol_ratio))
        if abs(length - base_len) <= tol and body[:512] == s["body"]:
            return True
    # 有些站点没留下样本（比如随机路径恰好超时），退回只比长度
    if not baseline.get("samples"):
        for base in baseline.get("lengths", []):
            tol = max(tol_min, int(base * tol_ratio))
            if abs(length - base) <= tol:
                return True
    return False


def judge(r: dict, baseline: dict) -> tuple:
    """
    判定一个响应算不算"找到了东西"。
    返回 (是否命中, 人话判据)
    """
    if r["error"]:
        return False, r["error"]

    st = r["status"]
    nf = baseline.get("notfound_status")

    if nf and st == nf:
        return False, f"HTTP {st} · 不存在"
    if st in (401, 403):
        return True, f"HTTP {st} · 存在，但拒绝访问"
    if st in (301, 302, 303, 307, 308):
        return True, f"HTTP {st} · 重定向（多半是目录）"
    if 500 <= st < 600:
        return True, f"HTTP {st} · 服务端报错（路径可能真的存在）"
    if st == 200:
        if baseline.get("soft404") and _looks_like_notfound(
                r["length"], r["body"], baseline):
            return False, "软 404（返回 200，但内容和「不存在」页面一模一样）"
        return True, "HTTP 200 · 可访问"
    if st == 0:
        return False, "无响应"
    return False, f"HTTP {st}"


# ============================================================
# 风险分级
# ============================================================
HIGH_RULES = [
    (".git/", "Git 仓库泄露：能还原整套源码与提交历史"),
    (".svn/", "SVN 仓库泄露"),
    (".hg/", "Mercurial 仓库泄露"),
    (".env", "环境变量文件：数据库口令 / 云密钥明文"),
    (".sql", "数据库备份：整表数据都在里面"),
    (".bak", "编辑器备份文件：常含配置原文"),
    (".old", "旧版备份文件"),
    (".swp", "vim 交换文件：可能含源码片段"),
    (".zip", "整站源码打包"),
    (".rar", "整站源码打包"),
    (".tar", "打包备份"),
    (".gz", "打包备份"),
    ("7z", "打包备份"),
    ("web.config", "IIS 配置：数据库连接串明文"),
    ("wp-config", "WordPress 配置：数据库口令"),
    ("id_rsa", "SSH 私钥泄露"),
    ("htpasswd", "账号口令文件"),
    ("credential", "凭据文件"),
    ("secret", "疑似密钥文件"),
    ("dump", "数据导出文件"),
    (".log", "日志文件：可能含账号、路径、报错细节"),
]

MEDIUM_RULES = [
    ("admin", "后台入口：暴力破解的靶心"),
    ("administrator", "后台入口"),
    ("manage", "管理入口"),
    ("login", "登录页"),
    ("signin", "登录页"),
    ("dashboard", "控制台"),
    ("console", "控制台"),
    ("phpinfo", "PHP 配置页：泄露版本与真实磁盘路径"),
    ("info.php", "探针脚本：泄露环境信息"),
    ("backup", "备份目录"),
    ("test", "测试环境：常常没有防护"),
    ("debug", "调试接口"),
    ("swagger", "API 文档：等于把接口清单交出来"),
    ("api-doc", "API 文档"),
    (".idea", "IDE 配置：暴露项目结构"),
    (".vscode", "IDE 配置"),
    ("upload", "上传目录：可能有 Webshell"),
    ("server-status", "服务器状态页"),
    ("install", "安装脚本：可能可被重放"),
    ("phpmyadmin", "数据库管理后台"),
    ("solr", "搜索引擎后台"),
    ("actuator", "Spring 监控端点"),
    # 注意：这里必须写全名，不能只写 ".ht" ——
    # 否则 "/index.html" 会因为中间含 ".ht"（index.ht-ml）被误判成 Apache 配置文件。
    (".htaccess", "Apache 配置文件：可能含重写规则与访问限制"),
    (".ds_store", "macOS 目录索引：泄露文件名"),
    ("robots.txt", "robots.txt：等于把后台路径主动画成地图交出来"),
]


def risk_of(path: str, status: int, body: str = "") -> tuple:
    """
    给一条命中的路径定级。
    返回 ("高危"/"中危"/"低危", ["风险说明", ...])
    """
    p = (path or "").lower()
    reasons = []
    level = "低危"

    for key, why in HIGH_RULES:
        if key in p:
            reasons.append(why)
    for key, why in MEDIUM_RULES:
        if key in p:
            reasons.append(why)

    # 目录列表泄露：目录下没放 index 页，服务器把文件全列了出来
    if body and re.search(r"index of\s|directory listing|parent directory",
                          body, re.I):
        reasons.append("目录列表泄露：整个目录的文件被直接列出")

    if any(key in p for key, _ in HIGH_RULES):
        level = "高危"
    elif reasons:
        level = "中危"
    elif status in (401, 403):
        level = "中危"
        reasons.append("路径存在但被拒绝访问（可能可绕过）")

    if not reasons:
        reasons.append("路径可访问（信息收集）")
    return level, reasons


# ============================================================
# 主扫描
# ============================================================
def scan(base: str, words=None, max_workers: int = 20, timeout: float = 5.0,
         qps: float = 0, check_soft404: bool = True, baseline: dict = None,
         progress_cb=None, result_cb=None, stop_event=None):
    """
    目录扫描主函数（多线程）。

    baseline 可以外部传进来（页面层先探测一次把基准显示给用户看，
    再传给本函数，省得重复探测）。不传就自己探测。

    回调风格与前面所有 core_* 完全一致：
        progress_cb(done, total)
        result_cb(result)      只回调"命中"的结果
        stop_event             threading.Event

    返回 (命中列表, 基准信息)
    """
    base = normalize_base(base)
    if not base:
        raise ValueError("目标地址为空，无法扫描")
    if words is None:
        words = DEFAULT_PATHS

    # ---- 第一步：先做基准探测（这一步决定后面会不会全是假货）----
    if baseline is None:
        if check_soft404:
            baseline = probe_baseline(base, timeout=timeout)
            if not baseline["ok"]:
                raise ConnectionError(baseline["error"])
        else:
            baseline = {"ok": True, "soft404": False, "notfound_status": None,
                        "lengths": [], "samples": [], "home": None}

    # ---- 第二步：准备目标列表 ----
    paths, seen = [], set()
    for w in words:
        p = normalize_path(w)
        if not p or p in seen:
            continue
        seen.add(p)
        paths.append(p)
    total = len(paths)

    throttle = Throttle(qps)
    results, done = [], 0

    def work(path):
        if stop_event and stop_event.is_set():
            return None
        r = fetch(base + path, timeout=timeout, throttle=throttle)
        hit, why = judge(r, baseline)
        r["path"] = path
        r["hit"] = hit
        r["why"] = why
        if hit:
            r["level"], r["reasons"] = risk_of(path, r["status"], r["body"])
        return r

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = [ex.submit(work, p) for p in paths]
        for f in as_completed(futures):
            if stop_event and stop_event.is_set():
                break
            r = f.result()
            if r is None:
                continue
            done += 1
            if progress_cb:
                progress_cb(done, total)
            if r["hit"]:
                results.append(r)
                if result_cb:
                    result_cb(r)

    # 按危险度排序：高危在前，同级别按路径排
    order = {"高危": 0, "中危": 1, "低危": 2}
    results.sort(key=lambda x: (order.get(x["level"], 3), x["path"]))
    return results, baseline


def load_wordlist(path: str):
    """从文本文件读字典（一行一个），空行和 # 开头的注释会跳过。"""
    words = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            w = line.strip()
            if w and not w.startswith("#"):
                words.append(w)
    return words


def save_csv(results, path: str):
    """把扫描结果导出成 CSV（Excel 打开不乱码）。"""
    import csv
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["路径", "状态码", "大小(字节)", "等级", "判据", "风险说明"])
        for r in results:
            w.writerow([r["path"], r["status"], r["length"], r["level"],
                        r["why"], "；".join(r["reasons"])])


# ============================================================
# 内置字典：真实渗透里最常用的那些路径
# ============================================================
DEFAULT_PATHS = [
    # ---- 后台 / 管理入口 ----
    "admin", "admin/", "admin/index.php", "admin/login.php", "admin/admin.php",
    "administrator", "administrator/", "manage", "manage/", "manager/",
    "login", "login.php", "signin", "user/login", "member/login",
    "dashboard", "console", "panel", "cpanel", "backend", "houtai",
    "system", "wp-admin", "wp-login.php", "webadmin",

    # ---- 源码 / 版本控制（最致命）----
    ".git/", ".git/config", ".git/HEAD", ".git/index", ".git/logs/HEAD",
    ".gitignore", ".svn/", ".svn/entries", ".svn/wc.db", ".hg/", ".bzr/",
    "CVS/", ".idea/", ".vscode/",

    # ---- 配置 / 凭据 ----
    ".env", ".env.bak", ".env.local", ".env.production", "env",
    "config.php", "config.php.bak", "config.inc.php", "config.yml",
    "config.json", "configuration.php", "settings.py", "settings.ini",
    "database.yml", "application.yml", "application.properties",
    "web.config", "httpd.conf", "nginx.conf", ".htaccess", ".htpasswd",
    "wp-config.php", "wp-config.php.bak", "id_rsa", "docker-compose.yml",
    ".aws/credentials",

    # ---- 备份 / 打包 ----
    "backup", "backup/", "backup.sql", "backup.zip", "backup.tar.gz",
    "backup/db.sql", "backup/www.zip", "backup/database.sql",
    "www.zip", "wwwroot.zip", "www.rar", "site.zip", "web.zip",
    "site.tar.gz", "web.tar.gz", "archive.zip", "old.zip", "bak.zip",
    "db.sql", "data.sql", "dump.sql", "database.sql", "1.sql", "sql/",
    "wwwroot.rar", "htdocs.zip", "public.zip", "code.zip", "source.zip",

    # ---- 日志 ----
    "error.log", "access.log", "debug.log", "php_error.log", "logs/",
    "log/", "logs/access.log", "logs/error.log", "runtime.log",

    # ---- 探针 / 调试 ----
    "phpinfo.php", "info.php", "test.php", "test/", "debug.php", "env.php",
    "server-status", "server-info", "status", "health", ".DS_Store",
    "phpinfo.php.bak", "probe.php", "i.php",

    # ---- 文档 / 接口 ----
    "api/", "api/v1", "api/v1/", "api/swagger.json", "api-docs",
    "swagger.json", "swagger-ui.html", "swagger/", "v2/api-docs",
    "doc/", "docs/", "readme.md", "README.md", "CHANGELOG.md",
    "robots.txt", "sitemap.xml", ".well-known/security.txt",

    # ---- 静态 / 上传 ----
    "upload/", "uploads/", "upload.php", "files/", "file/", "images/",
    "img/", "static/", "assets/", "js/", "css/", "media/", "download/",

    # ---- 常见页面 ----
    "index.php", "index.html", "index.asp", "default.asp", "main.php",
    "about.html", "news.html", "contact.html", "search.php", "search",
    "user/", "member/", "install/", "install.php", "setup.php", "upgrade.php",
    "phpmyadmin", "pma", "adminer.php", "solr/", "jenkins", "actuator",
    "actuator/env", "tomcat/manager/html", "manager/html", "console/",

    # ---- 其他常见遗留 ----
    "tmp/", "temp/", "cache/", "old/", "new/", "demo/", "dev/", "beta/",
    "sql_backup/", "db/", "data/", "conf/", "include/", "inc/",
    "vendor/", "node_modules/", "composer.json", "package.json", "LICENSE",
]
