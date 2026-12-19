"""匿名官方页面/JS取证；仅放行本人管理登录流程。"""

import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

LOGIN_URL = "https://www.erp321.com/login.aspx"
ENTRY_URL = "https://www.erp321.com/epaas"
LOGIN_TERMS = {
    "agreement_url": "https://app.jushuitan.com/doc/regUserAgreement.html",
    "privacy_url": "https://app.jushuitan.com/doc/regPrivacy.html",
}
LOGIN_ASSETS = {
    "https://src.erp321.com/erp-login-react/jushuitan.ico",
    "https://src.erp321.com/erp-login-react/images/login/erp/login_subimg_202606081740.jpg",
    "https://src.erp321.com/erp-login-react/static/beian.ef881569.png",
    "https://src.erp321.com/erp-login-react/images/login/erp/logo.png",
    "https://gias.jd.com/js/td.js",
    "https://cdn.erp321.cn/cdn/expire-1-Y/fingerprintjs/3.3.3/umd/fingerprintjs.min.js",
    "https://g.alicdn.com/sj/securesdk/0.0.3/securesdk_v2.js",
    "https://g.alicdn.com/AWSC/WebUMID/1.88.4/um.js",
}
# 2026-12-19: 聚水潭每次前端发版都会更换登录页构建产物的内容哈希（如
# umi.<hash>.js、p__login__index.<hash>.async.js、145.<hash>.async.js）。
# 逐个登记旧文件名会在发版后把登录脚本全部拦掉、表单空白，因此改为匹配
# 「登录页专用目录 + 内容哈希文件名 + 静态后缀」；仍只允许 HTTPS、固定
# 域名与目录，禁止查询串、锚点、子目录、目录穿越及非静态后缀。
LOGIN_BUNDLE_PREFIX = "https://src.erp321.com/erp-login-react/"
LOGIN_BUNDLE_PATH = "/erp-login-react/"
LOGIN_BUNDLE_HASHED_FILE = re.compile(
    r"[A-Za-z0-9_~-]+(?:\.[0-9a-f]{8,32})+(?:\.(?:async|chunk))?\.(?:js|css)")
# The exact SDK source constructs these two numeric cache-busting variants.
# No other query keys, redirects, business paths, or similarly named hosts are allowed.
LOGIN_ASSET_QUERY_RULES = {
    "https://g.alicdn.com/sd/pointman/js/pt2.js": ("_", r"[0-9]{1,10}"),
    "https://g.alicdn.com/sj/securesdk/0.0.3/securesdk_v2.js": ("timestamp", r"[0-9]{13}"),
}


def _is_login_bundle_asset(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except (TypeError, ValueError):
        return False
    if (parts.scheme != "https" or parts.netloc != "src.erp321.com"
            or not parts.path.startswith(LOGIN_BUNDLE_PATH) or parts.query or parts.fragment):
        return False
    name = parts.path[len(LOGIN_BUNDLE_PATH):]
    return "/" not in name and LOGIN_BUNDLE_HASHED_FILE.fullmatch(name) is not None


def is_login_asset(url: str) -> bool:
    if url in LOGIN_ASSETS or _is_login_bundle_asset(url):
        return True
    try:
        parts = urlsplit(url)
        base = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        rule = LOGIN_ASSET_QUERY_RULES.get(base)
        if rule is None or parts.fragment:
            return False
        pairs = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=True)
        return len(pairs) == 1 and pairs[0][0] == rule[0] and re.fullmatch(rule[1], pairs[0][1]) is not None
    except (TypeError, ValueError):
        return False


# Public login JS sets baseURL='//api.erp321.com' for this host, withCredentials=True.
# Only login operations are listed: account switching/deletion/password reset are excluded.
AUTH_POST_URLS = {"https://api.erp321.com" + path for path in (
    "/erp/webapi/UserApi/WebLogin/Passport",
    "/usercenter/AuthApi/WebLogin/SendVerificationV2",
    "/usercenter/AuthApi/WebLogin/VerificationV2",
    "/erp/webapi/UserApi/WebLogin/AuthProtection",
    "/erp/webapi/UserApi/WebLogin/SendIdaasVerification",
    "/erp/webapi/UserApi/WebLogin/IdaasVerification",
    "/usercenter/UnionApi/SendIdaasVerification",
    "/usercenter/UnionApi/IdaasVerification",
)}
CAPTCHA_URL = "https://www.erp321.com/ValidCode.aspx"
