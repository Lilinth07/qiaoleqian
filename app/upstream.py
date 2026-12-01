"""雨课堂上游客户端 —— 全部接口与请求头来自真实账号实测校准（2026-11-30）。

关键实测结论：
  · 认证 = Cookie: sessionid=<32位hex>（不是 localStorage 里的 UUID 版 Auth）
  · 必需头 = xtbz / Xt-Agent: web / X-Client: web / uv-id: 0 / university-id: 0
  · 签到 = POST /api/v3/lesson/checkin  {"source":14, "lessonId":"<字符串>"}
  · 课程 = GET  /v2/api/web/courses/list?identity=2
  · 在课 = GET  /api/v3/classroom/on-lesson
"""
from __future__ import annotations

import asyncio
import base64
import io
import json
import logging
import os
import re
import time
from typing import Any, Optional

import httpx

log = logging.getLogger("ykt.upstream")

REGIONS = {
    "standard":   {"name": "普通版",     "domain": "www.yuketang.cn"},
    "hetang":     {"name": "荷塘雨课堂", "domain": "pro.yuketang.cn"},
    "changjiang": {"name": "长江雨课堂", "domain": "changjiang.yuketang.cn"},
    "huanghe":    {"name": "黄河雨课堂", "domain": "huanghe.yuketang.cn"},
}

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0")

# 上游错误码 → 人类可读
ERR_MSG = {
    50000: "登录已失效，请重新扫码",
    50016: "课堂不存在或不在签到时间内",
    50019: "未绑定学校身份，请先在雨课堂绑定",
    50070: "课堂已结束",
    50100: "签到已结束或已签到",
    50004: "课堂已结束（LESSON_END）",
    50400: "请求参数有误",
}

# 业务层无需重试的致命错误
FATAL = {50000}


class UpstreamError(Exception):
    """上游错误，携带完整上下文便于排查。

    raw     : 上游返回的原始响应文本（截断）
    request : 本次请求的摘要（method / url / body）
    """

    def __init__(self, code: int, msg: str, status: int = 502,
                 raw: str = "", request: str = ""):
        self.code = code
        self.msg = msg
        self.status = status
        self.raw = raw or ""
        self.request = request or ""
        super().__init__(msg)

    def as_detail(self) -> dict:
        d = {"code": "api_error", "upstream": self.code, "message": self.msg}
        if self.raw:
            d["raw"] = self.raw[:400]
        if self.request:
            d["request"] = self.request[:300]
        return d

    def debug(self, limit: int = 800) -> str:
        return (f"code={self.code} msg={self.msg} "
                f"req=[{self.request[:300]}] raw=[{self.raw[:limit]}]")


def resolve_domain(region: str) -> str:
    r = REGIONS.get(region or "standard")
    if not r:
        raise UpstreamError(-1, f"未知区域 {region}", 400)
    return r["domain"]


def make_client(domain: str, sessionid: Optional[str] = None,
                timeout: float = 20.0) -> httpx.AsyncClient:
    headers = {
        "User-Agent": UA,
        "xtbz": "ykt",
        "Xt-Agent": "web",
        "X-Client": "web",
        "uv-id": "0",
        "university-id": "0",
        "Accept": "application/json, text/plain, */*",
        "Referer": f"https://{domain}/v2/web/index",
        "Origin": f"https://{domain}",
    }
    cookies = {"login_type": "WX"}
    if sessionid:
        cookies["sessionid"] = sessionid
    return httpx.AsyncClient(
        timeout=httpx.Timeout(timeout, connect=10.0),
        headers=headers,
        cookies=cookies,
        follow_redirects=True,
    )


# 出站并发闸门：所有用户的雨课堂请求共用同一个出口 IP，
# 必须限流，否则用户一多就会触发上游风控（连坐）。
_MAX_OUTBOUND = int(os.environ.get("YKT_MAX_OUTBOUND", "8"))
_OUTBOUND = asyncio.Semaphore(_MAX_OUTBOUND)


def _req_summary(method: str, url: str, kw: dict) -> str:
    """把一次请求压成一行摘要，方便写进错误里。"""
    body = ""
    if kw.get("json") is not None:
        try:
            body = json.dumps(kw["json"], ensure_ascii=False)
        except Exception:
            body = str(kw["json"])
    elif kw.get("data") is not None:
        body = str(kw["data"])
    elif kw.get("params"):
        body = json.dumps(kw["params"], ensure_ascii=False)
    s = f"{method} {url}"
    if body:
        s += " body=" + body
    return s


class YktClient:
    """一个实例对应一个用户的雨课堂会话，绝不共享。"""

    def __init__(self, sessionid: str, domain: str = "www.yuketang.cn"):
        self.sessionid = sessionid
        self.domain = domain
        self.base = f"https://{domain}"

    async def _req(self, method: str, path: str, *, retry: int = 2,
                   **kw) -> Any:
        url = path if path.startswith("http") else f"{self.base}{path}"
        summary = _req_summary(method, url, kw)

        async with _OUTBOUND:
            async with make_client(self.domain, self.sessionid) as c:
                r = None
                for attempt in range(retry + 1):
                    try:
                        r = await c.request(method, url, **kw)
                        break
                    except (httpx.ConnectError, httpx.ReadTimeout,
                            httpx.RemoteProtocolError) as e:
                        if attempt >= retry:
                            raise UpstreamError(-1, f"雨课堂无响应：{type(e).__name__}",
                                                504, raw=str(e), request=summary)
                        await asyncio.sleep(0.6 * (2 ** attempt))

        # 保留原始响应文本，失败时原样带出去
        try:
            body_text = r.text or ""
        except Exception:
            body_text = ""

        if r.status_code == 401:
            raise UpstreamError(50000, ERR_MSG[50000], 401,
                                raw=body_text[:2000], request=summary)
        if r.status_code == 429:
            raise UpstreamError(429, "雨课堂限流，请稍后再试", 429,
                                raw=body_text[:2000], request=summary)
        if r.status_code >= 500:
            raise UpstreamError(r.status_code, f"雨课堂服务异常 {r.status_code}", 502,
                                raw=body_text[:2000], request=summary)

        try:
            j = r.json()
        except Exception:
            raise UpstreamError(-1, "雨课堂返回了非 JSON 内容", 502,
                                raw=body_text[:2000], request=summary)

        # v3 风格 {code,msg,data}
        if "code" in j:
            code = j.get("code", 0)
            if code != 0:
                raise UpstreamError(
                    code, ERR_MSG.get(code) or j.get("msg") or f"雨课堂错误 {code}",
                    400, raw=body_text[:2000], request=summary)
            return j.get("data")

        # v2 风格 {errcode,errmsg,data}
        if "errcode" in j:
            ec = j.get("errcode", 0)
            if ec != 0:
                raise UpstreamError(ec, j.get("errmsg") or f"雨课堂错误 {ec}",
                                    400, raw=body_text[:2000], request=summary)
            return j.get("data")

        # 旧风格 {success,msg,...}
        if j.get("success") is False:
            raise UpstreamError(-2, j.get("msg") or "雨课堂返回失败", 400,
                                raw=body_text[:2000], request=summary)
        return j.get("data", j)
    # ---------------- 账号 ----------------
    async def basic_info(self) -> dict:
        return await self._req("GET", "/api/v3/user/basic-info") or {}

    # ---------------- 课程 / 课堂 ----------------
    async def courses(self) -> list:
        d = await self._req("GET", "/v2/api/web/courses/list?identity=2")
        return (d or {}).get("list") or []

    async def on_lesson(self) -> list:
        d = await self._req("GET", "/api/v3/classroom/on-lesson")
        return (d or {}).get("onLessonClassrooms") or []

    async def on_lesson_courses(self) -> list:
        d = await self._req("GET", "/v/course_meta/on_lesson_courses")
        return (d or {}).get("on_lessons") or []

    async def classroom_info(self, classroom_id: str) -> dict:
        return await self._req("GET", f"/v2/api/web/classrooms/{classroom_id}?role=5") or {}

    async def activities(self, classroom_id: str, limit: int = 20) -> list:
        d = await self._req(
            "GET",
            f"/v2/api/web/logs/learn/{classroom_id}?actype=-1&page=0&offset={limit}&sort=-1",
        )
        return (d or {}).get("activities") or []

    # ---------------- 进入课堂 ----------------
    async def enter_lesson(self, lesson_id: str, source: int = 14) -> dict:
        """模拟"进入课堂"：拉一次课堂信息，让服务端记录学生已入场。

        课堂页前端加载时就会调这个（GET_PRESENTATION_LIST = /v/lesson/lesson_info_v2），
        动态二维码签到场景下，服务端可能会校验学生是否已在课堂内。
        """
        return await self._req("GET", "/v/lesson/lesson_info_v2",
                               params={"lesson_id": str(lesson_id), "source": source})

    # ---------------- 签到 ----------------
    async def checkin(self, lesson_id: str, source: int = 14, **extra) -> dict:
        """普通签到：source=14 是网页端实测值；lessonId 必须是字符串。"""
        return await self._req("POST", "/api/v3/lesson/checkin",
                               json={"source": source, "lessonId": str(lesson_id), **extra})

    async def checkin_by_code(self, invite_code: str, source: int = 14) -> dict:
        """动态二维码签到。

        与普通签到参数完全不同 —— 前端源码：
            if (code) { params['inviteCode'] = code; params['joinIfNotIn'] = true; }
            else      { params['lessonId']  = this.lessonID; }
        即：带凭证时不传 lessonId。inviteCode 来自扫码 URL 的 ?code= 参数。
        """
        return await self._req("POST", "/api/v3/lesson/checkin",
                               json={"source": source,
                                     "inviteCode": str(invite_code),
                                     "joinIfNotIn": True})

    # ---------------- 课件 / 题目 / 答题 ----------------
    async def lesson_base(self, lesson_id: str) -> dict:
        return await self._req("GET", f"/api/v3/lesson/basic-info?lessonId={lesson_id}") or {}

    async def presentation(self, presentation_id: str) -> dict:
        return await self._req(
            "GET", f"/api/v3/lesson/presentation/fetch?presentationId={presentation_id}") or {}

    async def problems(self, presentation_id: str) -> dict:
        return await self._req(
            "GET", f"/api/v3/lesson/problem/choice-detail?presentationId={presentation_id}") or {}

    async def answer(self, problem_id: str, problem_type: int, result: Any,
                     dt: int = 8) -> dict:
        # dt = 思考耗时，切勿给 0（0 秒答对是最明显的机器人特征）
        return await self._req("POST", "/api/v3/lesson/problem/answer",
                               json={"problemId": problem_id,
                                     "problemType": problem_type,
                                     "result": result, "dt": max(3, int(dt))})

    async def close(self):
        pass


# ---------------- 扫码登录（三步，实测通过） ----------------
QR_TTL = 280
PRE_INFO = "/api/v3/user/login/app-web-pre-info"
CONFIRM = "/api/v3/user/login/app-web-login"


def render_qr_data_uri(content: str) -> str:
    import qrcode
    q = qrcode.QRCode(version=None,
                      error_correction=qrcode.constants.ERROR_CORRECT_M,
                      box_size=10, border=4)
    q.add_data(content)
    q.make(fit=True)
    img = q.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


async def qr_pre_info(domain: str) -> tuple[str, str, str]:
    """返回 (qrContent, upstream_token, qr_data_uri)"""
    async with make_client(domain, timeout=25.0) as c:
        r = await c.get(f"https://{domain}{PRE_INFO}")
    try:
        j = r.json()
    except Exception:
        raise UpstreamError(-1, "取二维码失败：响应非 JSON", 502)
    if j.get("code") != 0 or not (j.get("data") or {}).get("qrContent"):
        raise UpstreamError(j.get("code", -1), j.get("msg") or "取二维码失败", 400)
    d = j["data"]
    qr_content = d["qrContent"]
    tok = d["token"]
    return qr_content, tok, render_qr_data_uri(qr_content)


async def qr_confirm_once(domain: str, upstream_tok: str, timeout: float = 35.0) -> Optional[dict]:
    """长轮询一次。返回 None 表示还没扫码（上游挂起/超时）。

    返回结构：
      {"user": {"id","name"}, "auth": "<UUID>", "cookies": {响应头里下发的 cookie}}
    注意：auth 是 UUID，不能直接当 cookie sessionid 用，必须再换一次。
    """
    try:
        async with make_client(domain, timeout=timeout) as c:
            r = await c.post(f"https://{domain}{CONFIRM}", json={"token": upstream_tok})
            resp_cookies = dict(c.cookies)
            set_cookie = r.headers.get("set-cookie", "")
        j = r.json()
    except (httpx.ReadTimeout, httpx.ConnectError, httpx.RemoteProtocolError):
        return None
    except Exception as e:
        log.warning("qr_confirm_once: %s", e)
        return None

    if j.get("code") == 0 and j.get("data"):
        d = j["data"]
        auth = d.get("Auth") or d.get("auth") or ""
        uid = str(d.get("UserID") or d.get("user_id") or "")
        if auth or resp_cookies.get("sessionid"):
            return {
                "user": {"id": uid, "name": d.get("Name") or d.get("name") or ""},
                "auth": auth,
                "cookies": resp_cookies,
                "set_cookie": set_cookie,
            }
    return None


async def exchange_cookie(user_id: str, auth: str, domain: str) -> Optional[str]:
    """用 {UserID, Auth} 换真正的 cookie sessionid（32 位 hex）。

    雨课堂网页端扫码成功后就做这一步：POST /pc/web_login → Set-Cookie。
    换不到返回 None。
    """
    if not user_id or not auth:
        return None
    try:
        async with make_client(domain, timeout=25.0) as c:
            r = await c.post(
                f"https://{domain}/pc/web_login",
                data={"UserID": str(user_id), "Auth": auth},
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Referer": f"https://{domain}/web",
                    "Origin": f"https://{domain}",
                },
            )
            sid = c.cookies.get("sessionid")
            if not sid:
                sc = r.headers.get("set-cookie", "")
                m = re.search(r"sessionid=([^;,\s]+)", sc)
                if m:
                    sid = m.group(1)
        log.info("exchange_cookie: status=%s sid=%s", r.status_code, (sid or "无")[:10])
        return sid or None
    except Exception as e:
        log.warning("exchange_cookie failed: %s", e)
        return None


async def resolve_session(domain: str, data: dict) -> Optional[str]:
    """把扫码结果解析成可用的 cookie sessionid，按可靠度依次尝试：

      1) 响应头直接下发的 sessionid（最可靠）
      2) 用 {UserID, Auth} 走 /pc/web_login 换
      3) Auth 直接当 cookie（兜底，旧版本可能这样）
    换到后会用 basic-info 实测验证，验证通过才返回。
    """
    cands: list[tuple[str, str]] = []

    ck = (data.get("cookies") or {}).get("sessionid")
    if ck:
        cands.append((ck, "resp-cookie"))
    if data.get("set_cookie"):
        m = re.search(r"sessionid=([^;,\s]+)", data["set_cookie"])
        if m:
            cands.append((m.group(1), "set-cookie-header"))

    auth = data.get("auth") or ""
    uid = (data.get("user") or {}).get("id") or ""
    if auth and uid:
        got = await exchange_cookie(uid, auth, domain)
        if got:
            cands.append((got, "web_login"))

    if auth:
        cands.append((auth, "auth-as-cookie"))

    seen = set()
    for sid, how in cands:
        if not sid or sid in seen:
            continue
        seen.add(sid)
        try:
            info = await YktClient(sid, domain).basic_info()
            if info and info.get("id"):
                log.info("resolve_session: 采用 %s（sid=%s…）", how, sid[:10])
                return sid
            log.info("resolve_session: %s 验证失败（无 id）", how)
        except UpstreamError as e:
            log.info("resolve_session: %s 验证失败 code=%s", how, e.code)
    return None


def decode_qr_image(data_uri: str) -> str:
    """从上传的二维码截图里解出内容。"""
    from PIL import Image
    from pyzbar.pyzbar import decode

    raw = data_uri.split(",", 1)[1] if "," in data_uri else data_uri
    img = Image.open(io.BytesIO(base64.b64decode(raw)))
    if img.mode != "RGB":
        img = img.convert("RGB")
    if max(img.size) < 400:
        img = img.resize((img.width * 3, img.height * 3), Image.LANCZOS)
    for cand in (img, img.convert("L")):
        res = decode(cand)
        if res:
            return res[0].data.decode("utf-8", "ignore")
    raise ValueError("图片里没识别到二维码，换个清晰的截图试试")
