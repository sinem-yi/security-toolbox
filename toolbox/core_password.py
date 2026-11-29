"""
toolbox/core_password.py
功能 1 的纯算法层（不依赖 GUI，可单独测试 / 复用）
"""
import secrets
import string

# ---- 4 种字符池 ----
CHARSETS = {
    "digits":       string.digits,
    "letters":      string.ascii_letters,
    "alphanumeric": string.digits + string.ascii_letters,
    "all":          string.digits + string.ascii_letters + "!@#$%^&*()_+-=[]{}|;:,.<>?",
}

AMBIGUOUS = "0OoIl1"

# ---- 内置弱密码字典（top 50 + 中文常见 + 生日） ----
COMMON_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789",
    "12345", "1234", "111111", "1234567", "dragon",
    "123123", "baseball", "abc123", "football", "monkey",
    "letmein", "shadow", "master", "666666", "qwertyuiop",
    "123321", "mustang", "121212", "654321", "superman",
    "admin", "root", "pass", "p@ssw0rd", "administrator",
    "login", "user", "test", "guest", "welcome",
    "admin123", "root123", "123qwe", "qwe123", "1qaz2wsx",
    "qq123456", "abc123456", "aa123456", "zxcvbnm", "asdfgh",
    "woaini", "5201314", "1314520", "woaini520", "520520",
    "iloveyou", "aaa123", "abc000",
    "19900101", "19890101", "20000101", "19910101", "19880101",
}

# ---- 评分 → (等级, 颜色) ----
STRENGTH_LEVELS = [
    (5, "很强", "#3B6D11"),
    (4, "强",   "#1D9E75"),
    (3, "中",   "#BA7517"),
    (2, "弱",   "#D85A30"),
    (0, "极弱", "#A32D2D"),
]


def generate_password(length: int = 16, charset: str = "all",
                      exclude_ambiguous: bool = False) -> str:
    """用 secrets（密码学随机）从字符池抽 length 个字符"""
    if charset not in CHARSETS:
        raise ValueError("charset 必须是: digits / letters / alphanumeric / all")
    pool = CHARSETS[charset]
    if exclude_ambiguous:
        for ch in AMBIGUOUS:
            pool = pool.replace(ch, "")
    if not pool:
        raise ValueError("字符池为空，请放宽字符集选项")
    return "".join(secrets.choice(pool) for _ in range(length))


def check_strength(password: str) -> tuple:
    """返回 (score 0-5, level, color, [details])"""
    details = []
    score = 0

    # 维度 1：长度（>=20 额外加分，让满分 5 分可达）
    n = len(password)
    if n >= 20:
        score += 3; details.append(f"✓ 长度 {n}（>=20，优秀）")
    elif n >= 16:
        score += 2; details.append(f"✓ 长度 {n}（>=16，加分）")
    elif n >= 12:
        score += 1; details.append(f"• 长度 {n}（>=12，合格）")
    elif n >= 8:
        details.append(f"• 长度 {n}（>=8，偏短）")
    else:
        score -= 1; details.append(f"✗ 长度 {n}（<8，太短）")

    # 维度 2：字符种类
    has_digit  = any(c.isdigit() for c in password)
    has_lower  = any(c.islower() for c in password)
    has_upper  = any(c.isupper() for c in password)
    has_symbol = any(not c.isalnum() for c in password)
    variety = sum([has_digit, has_lower, has_upper, has_symbol])
    kinds = []
    if has_digit:  kinds.append("数字")
    if has_lower:  kinds.append("小写")
    if has_upper:  kinds.append("大写")
    if has_symbol: kinds.append("符号")
    if variety >= 3:
        score += 2; details.append(f"✓ 字符种类 {variety} 种（{'+'.join(kinds)}）")
    elif variety >= 2:
        score += 1; details.append(f"• 字符种类 {variety} 种（{'+'.join(kinds)}）")
    else:
        details.append(f"✗ 字符种类 {variety} 种（{'+'.join(kinds) if kinds else '无'}）")

    # 维度 3：弱密码字典（最致命）
    if password.lower() in COMMON_PASSWORDS:
        score = 0
        details.append("✗ 在常见弱密码字典中（致命）")

    level, color = "弱", "#A32D2D"
    for threshold, lvl, clr in STRENGTH_LEVELS:
        if score >= threshold:
            level, color = lvl, clr
            break
    return score, level, color, details
