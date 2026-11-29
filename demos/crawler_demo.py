# -*- coding: utf-8 -*-
"""
功能 2 原型 · 抓 scrape.center 电影列表
这是 Python 综合项目工具箱 的最小爬虫 demo。
核心 3 步：① 伪装浏览器 ② 发请求拿 HTML ③ 用正则抠数据

运行：python crawler_demo.py
"""
import requests
import re
import time


# ① 伪装成浏览器 —— 就是你在 F12 里抓到的那串 User-Agent
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36")


def crawl_movies():
    """抓第 1 页电影列表，返回 (状态码, 电影名列表)"""
    # ② 发请求拿页面
    t0 = time.time()
    r = requests.get(
        "https://ssr1.scrape.center/",
        headers={"User-Agent": UA},
        timeout=15,
    )
    t_req = time.time() - t0

    # ③ 用正则抠出电影名（class=m-b-sm 的 h2 标签里的文本）
    t1 = time.time()
    raw = re.findall(
        r'<h2[^>]*class="m-b-sm"[^>]*>([^<]+)</h2>',
        r.text,
    )
    t_parse = time.time() - t1

    # 顺手把 "中文 - 英文" 拆开，更好看
    movies = []
    for item in raw:
        parts = item.split(" - ", 1)
        movies.append((parts[0].strip(), parts[1].strip() if len(parts) > 1 else ""))

    return r.status_code, movies, t_req, t_parse


if __name__ == "__main__":
    print("=" * 52)
    print("  爬虫 demo · scrape.center 电影列表")
    print("=" * 52)

    code, movies, t_req, t_parse = crawl_movies()

    print(f"\n[请求] 状态码 {code}，耗时 {t_req * 1000:.0f} ms")
    print(f"[解析] 匹配到 {len(movies)} 部，耗时 {t_parse * 1000:.1f} ms\n")

    for i, (cn, en) in enumerate(movies, 1):
        line = f"  {i:>2}. {cn}"
        if en:
            line += f"  ({en})"
        print(line)

    print("\n" + "=" * 52)
    print("✓ 跑通了 —— 这就是功能 2 的最小核心。")
    print("  下一步可以加的：分页 / 多线程 / 存到文件 / 抓详情页。")
