"""
toolbox/core_ip.py
功能 5（IP 查询：地理位置）+ 功能 6（IP 信息查询：网络归属）的纯算法层
不依赖 GUI，可单独测试 / 命令行复用。

原理：
  互联网上的 IP 不是随便发的，而是"层层下发"的：
    IANA（全球总库） -> 五大 RIR（亚太 APNIC 等） -> 运营商/机房 -> 用户
  每一层都会登记"这一段 IP 分给了谁"，于是就有了可查的归属数据库。
  本模块调的是公开的 ip-api.com，它把 whois 数据 + 商业地理库整合成一个 JSON 接口。

  免费版限制：45 次/分钟（按来源 IP 计），且只支持 http（https 要付费）。
"""
import ipaddress
import socket
import threading
import time

import requests
from concurrent.futures import ThreadPoolExecutor, as_completed

# 只取用得上的字段，少了网络传输也少
API_URL = "http://ip-api.com/json/{ip}"
FIELDS = ("status,message,country,countryCode,region,regionName,city,"
          "district,zip,lat,lon,timezone,isp,org,as,asname,query")
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36")

# 免费接口限速：45 次/分钟。批量查询时在请求之间插一个最小间隔，
# 免得扫一半被接口掐断（单条查询不启用，避免无谓等待）。
MIN_INTERVAL = 1.4
_rate_lock = threading.Lock()
_last_call = [0.0]


def _throttle():
    """全局节流：保证两次请求之间至少间隔 MIN_INTERVAL 秒"""
    with _rate_lock:
        wait = _last_call[0] + MIN_INTERVAL - time.time()
        if wait > 0:
            time.sleep(wait)
        _last_call[0] = time.time()


def classify_ip(text: str) -> str:
    """
    本地先判断 IP 的"性质"，不用发网络请求（课 1 的知识点）。

    返回: "global"   公网地址，能查到归属
          "private"  内网地址（192.168.x / 10.x / 172.16-31.x）
          "loopback" 回环地址（127.0.0.1，指向本机自己）
          "reserved" 保留/组播等特殊地址
          "invalid"  根本不是 IP
    """
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return "invalid"
    if addr.is_loopback:
        return "loopback"
    if addr.is_private:
        return "private"
    if addr.is_multicast or addr.is_reserved or not addr.is_global:
        return "reserved"     # 组播 / 保留段 / 文档示例段等，不参与公网路由
    return "global"


KIND_HINT = {
    "loopback": "这是回环地址，指向你本机自己（课 1 讲过），公网查不到归属。",
    "private":  "这是内网地址（局域网专用），公网数据库里没有它的记录。",
    "reserved": "这是保留/特殊用途地址，不参与公网路由。",
    "invalid":  "这不是一个合法的 IP 地址。",
}


def to_ip(text: str):
    """
    把用户输入统一成 IP。支持直接写域名（先做一次 DNS 解析——课 1 的 DNS）。
    解析不了就原样返回，交给 classify_ip 判为 invalid。
    """
    text = text.strip()
    if not text:
        return ""
    try:
        ipaddress.ip_address(text)      # 本身就是 IP
        return text
    except ValueError:
        pass
    try:
        return socket.gethostbyname(text)   # 当域名解析
    except OSError:
        return text


def query_ip(ip: str, timeout: float = 8.0, throttle: bool = False):
    """
    查一个 IP 的地理位置 + 网络归属。

    返回统一结构（成功失败都返回，调用方不用 try/except 包一堆）：
        {
          "ok":    True / False,
          "ip":    实际查询的 IP,
          "kind":  global / private / loopback / reserved / invalid,
          "data":  {国家/省份/城市/经纬度/时区/ISP/组织/ASN...}   成功时有
          "error": 失败原因                                      失败时有
        }
    """
    ip = to_ip(ip)
    kind = classify_ip(ip)

    # 非公网地址：直接给结论，不浪费一次请求
    if kind != "global":
        return {"ok": False, "ip": ip, "kind": kind,
                "error": KIND_HINT.get(kind, "无法查询的地址")}

    if throttle:
        _throttle()

    try:
        r = requests.get(API_URL.format(ip=ip),
                         params={"fields": FIELDS, "lang": "zh-CN"},
                         headers={"User-Agent": UA},
                         timeout=timeout)
        d = r.json()
    except requests.Timeout:
        return {"ok": False, "ip": ip, "kind": kind, "error": "请求超时，检查网络后再试"}
    except Exception as e:                       # 断网 / DNS 挂了 / 接口返回非 JSON
        return {"ok": False, "ip": ip, "kind": kind,
                "error": f"请求失败：{type(e).__name__}"}

    if d.get("status") != "success":
        # 接口最常见的失败：rate limit（查太快被限流）
        return {"ok": False, "ip": ip, "kind": kind,
                "error": d.get("message") or "接口返回失败"}

    return {"ok": True, "ip": ip, "kind": kind, "data": d}


def query_self(timeout: float = 8.0):
    """
    查"我自己的公网 IP"。
    技巧：不传 IP 时，接口返回的就是发起请求那一方的地址——
    也就是你家路由器对外的那个公网 IP（和 ipconfig 看到的内网 IP 不是一回事）。
    """
    try:
        r = requests.get(API_URL.format(ip=""),
                         params={"fields": FIELDS, "lang": "zh-CN"},
                         headers={"User-Agent": UA}, timeout=timeout)
        d = r.json()
    except Exception as e:
        return {"ok": False, "ip": "", "kind": "global",
                "error": f"请求失败：{type(e).__name__}"}
    if d.get("status") != "success":
        return {"ok": False, "ip": "", "kind": "global",
                "error": d.get("message") or "接口返回失败"}
    return {"ok": True, "ip": d.get("query", ""), "kind": "global", "data": d}


def split_ips(text: str):
    """
    把输入框里的一坨文本拆成 IP/域名列表。
    支持逗号、空格、分号、换行混着写（用户怎么粘贴都能认）。
    """
    out = []
    for part in text.replace(",", " ").replace(";", " ").replace("\n", " ").split():
        part = part.strip()
        if part and part not in out:
            out.append(part)
    return out


def query_many(items, max_workers=5, timeout=8.0,
               progress_cb=None, result_cb=None, stop_event=None):
    """
    批量查询（多线程 + 全局节流）。
    回调风格与 core_scan 完全一致：progress_cb(done,total) / result_cb(result) / stop_event
    """
    total = len(items)
    done = 0
    results = []

    def work(x):
        if stop_event and stop_event.is_set():
            return None
        return query_ip(x, timeout=timeout, throttle=True)

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = [ex.submit(work, x) for x in items]
        for f in as_completed(futures):
            if stop_event and stop_event.is_set():
                break
            res = f.result()
            if res is None:
                continue
            done += 1
            results.append(res)
            if result_cb:
                result_cb(res)
            if progress_cb:
                progress_cb(done, total)
    return results


# ---- 给界面用的字段映射：把接口返回的英文 key 翻成中文标签 ----
GEO_FIELDS = [            # 功能 5：地理位置
    ("country",     "国家/地区"),
    ("countryCode", "国家代码"),
    ("regionName",  "省/州"),
    ("city",        "城市"),
    ("district",    "区县"),
    ("zip",         "邮编"),
    ("lat",         "纬度"),
    ("lon",         "经度"),
    ("timezone",    "时区"),
]

NET_FIELDS = [            # 功能 6：网络归属
    ("isp",    "运营商 ISP"),
    ("org",    "组织机构"),
    ("as",     "ASN 自治域号"),
    ("asname", "ASN 名称"),
    ("country",     "国家/地区"),
    ("regionName",  "省/州"),
    ("city",        "城市"),
]
