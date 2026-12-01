"""巧乐签 · 升级版后端

Auth   : Cookie sessionid(32hex) → 雨课堂；X-Token → 本站会话
License: 一次性卡密（仅作发放记录，不控制任何功能）
Admin  : /admin，密码登录，可批量生成一次性卡密
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from typing import Any, Optional

from fastapi import Cookie, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel

import upstream as up
from db import db

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("ykt")

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

ADMIN_PASSWORD = os.environ.get("YKT_ADMIN_PASSWORD", "Gjz265502@")
ADMIN_COOKIE = "ykt_admin"
ADMIN_TTL = 8 * 3600
SESSION_TTL_DAYS = int(os.environ.get("YKT_SESSION_TTL_DAYS", "30"))

app = FastAPI(title="巧乐签", version="3.0.0", docs_url=None, redoc_url=None, openapi_url=None)

# ---------------------------------------------------------------- 工具
def _pwd_hash(pwd: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", pwd.encode(), salt, 120_000)


_ADMIN_SALT = b"qiao-le-qian-v3-salt"


def check_admin_pwd(pwd: str) -> bool:
    return hmac.compare_digest(_pwd_hash(pwd, _ADMIN_SALT), _pwd_hash(ADMIN_PASSWORD, _ADMIN_SALT))


_fail: dict[str, list[float]] = {}


def rate_ok(ip: str) -> bool:
    now = time.time()
    arr = [t for t in _fail.get(ip, []) if now - t < 600]
    _fail[ip] = arr
    return len(arr) < 8


def rate_hit(ip: str) -> None:
    _fail.setdefault(ip, []).append(time.time())


def client_ip(req: Request) -> str:
    xff = req.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return req.client.host if req.client else ""


def new_token() -> str:
    return secrets.token_urlsafe(24)


def gen_code() -> str:
    """QLQ-XXXX-XXXX-XXXX，排除易混淆字符"""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    parts = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)]
    return "QLQ-" + "-".join(parts)


# ---------------------------------------------------------------- 鉴权依赖
def get_user(x_token: Optional[str] = Header(None)) -> Optional[dict]:
    if not x_token:
        return None
    u = db.get_user(x_token)
    if not u:
        raise HTTPException(401, {"code": "session_expired", "message": "登录已失效，请重新扫码"})
    db.touch_user(x_token)
    return u


def lic_public(lic: Optional[dict], device_id: Optional[str] = None) -> dict:
    now = int(time.time())
    if not lic:
        return {"ok": False, "active": False, "checked": False, "plan": "none",
                "planName": "未授权", "daysLeft": 0, "secondsLeft": 0,
                "reason": "no_device" if not device_id else "none",
                "pending": False}
    exp = lic.get("expire_at") or 0
    left = max(0, exp - now)
    active = left > 0
    plan = lic.get("plan") or "none"
    name = {"pending": "待激活", "trial": "体验", "day": "按天", "week": "按周",
            "month": "按月", "quarter": "按季", "half": "半年", "life": "永久"}.get(plan, plan)
    return {"ok": True, "active": active, "checked": True, "plan": plan, "planName": name,
            "trial": plan == "trial", "pending": plan == "pending",
            "expireAt": exp, "secondsLeft": left, "daysLeft": left // 86400,
            "expireAtText": time.strftime("%Y-%m-%d", time.localtime(exp)) if exp else ""}


# 付费墙已移除：所有功能对所有已登录用户开放。
# 但卡密是「准入凭证」：未核销的设备不能登录雨课堂。


def check_access(device_id: Optional[str]) -> Optional[dict]:
    """设备是否已核销卡密且在有效期内。"""
    d = (device_id or "").strip()
    if not d:
        return None
    lic = db.get_license(None, d)
    if not lic:
        return None
    if (lic.get("expire_at") or 0) <= int(time.time()):
        return None
    return lic


def require_access(device_id: Optional[str]) -> dict:
    lic = check_access(device_id)
    if not lic:
        raise HTTPException(403, {
            "code": "no_access",
            "message": "请先输入兑换码解锁",
        })
    return lic


# ---------------------------------------------------------------- 基础
@app.get("/health")
async def health():
    return {"ok": True, "t": int(time.time())}


@app.get("/")
async def index():
    return {"service": "qiaoleqian", "version": "3.0.0", "h5": "/app"}


@app.get("/app")
async def h5():
    return FileResponse(os.path.join(STATIC, "app.html"), media_type="text/html; charset=utf-8")


@app.get("/admin")
async def admin_page():
    return FileResponse(os.path.join(STATIC, "admin.html"), media_type="text/html; charset=utf-8")


# ================================================================ 登录
@app.get("/api/login/qr/regions")
async def qr_regions():
    return {"regions": [{"key": k, "name": v["name"], "domain": v["domain"]}
                        for k, v in up.REGIONS.items()]}


class QrIn(BaseModel):
    region: str = "standard"


_poll_tasks: dict[str, asyncio.Task] = {}


async def _poll_upstream(ticket: str, domain: str, tok: str):
    deadline = time.time() + up.QR_TTL
    while time.time() < deadline:
        t = db.get_ticket(ticket)
        if not t or t["status"] != "pending":
            return
        res = await up.qr_confirm_once(domain, tok)
        if res:
            db.finish_ticket(ticket, res)
            return
        await asyncio.sleep(1.0)
    db.expire_ticket(ticket)


@app.post("/api/login/qr")
async def login_qr(body: QrIn, x_device: Optional[str] = Header(None)):
    require_access(x_device)          # ★ 未核销卡密不能生成登录二维码
    domain = up.resolve_domain(body.region)
    try:
        qr_content, tok, data_uri = await up.qr_pre_info(domain)
    except up.UpstreamError as e:
        raise HTTPException(e.status if e.status < 500 else 502, e.as_detail())

    ticket = secrets.token_hex(16)
    db.put_ticket(ticket, body.region, domain, tok, up.QR_TTL, device_id=x_device or "")
    _poll_tasks[ticket] = asyncio.create_task(_poll_upstream(ticket, domain, tok))
    db.gc_tickets()
    return {"ok": True, "ticket": ticket, "region": body.region,
            "regionName": up.REGIONS[body.region]["name"], "domain": domain,
            "qr": data_uri, "expiresIn": up.QR_TTL}


@app.get("/api/login/qr/status")
async def login_qr_status(ticket: str, x_device: Optional[str] = Header(None)):
    t = db.get_ticket(ticket)
    if not t:
        raise HTTPException(404, {"code": "not_found", "message": "二维码不存在或已过期"})

    # ★ 票据归属校验：ticket 绑定创建它的设备，防止别人拿 ticket 换走登录态
    owner = (t.get("device_id") or "").strip()
    if owner and owner != (x_device or "").strip():
        db.log("ticket_mismatch", f"ticket={ticket[:8]}… owner={owner[:8]}… got={(x_device or '')[:8]}…")
        raise HTTPException(403, {"code": "ticket_forbidden",
                                  "message": "这个二维码不属于当前设备，请刷新重新生成"})

    if t["status"] == "pending" and t["expire_at"] < int(time.time()):
        db.expire_ticket(ticket)

    if t["status"] == "pending":
        return {"status": "pending", "region": t["region"],
                "secondsLeft": max(0, t["expire_at"] - int(time.time()))}
    if t["status"] == "expired":
        return {"status": "expired"}

    res = json.loads(t["result"] or "{}")
    domain = t["domain"]

    # 幂等：同一个 ticket 只发一次 token，重复轮询直接返回同一个
    if res.get("issued_token"):
        return {"status": "done", "token": res["issued_token"],
                "user": res.get("issued_user") or {}}

    require_access(x_device)          # ★ 卡密到期或未核销则不发 token

    # 扫码返回的 Auth 是 UUID，不能直接当 cookie 用，必须换成真正的 sessionid
    sid = await up.resolve_session(domain, res)
    if not sid:
        db.log("qr_login_fail", f"region={t['region']} 未能换取有效 sessionid")
        return {"status": "error", "message": "登录凭证无效，请重新扫码"}

    info: dict = {}
    try:
        info = await up.YktClient(sid, domain).basic_info()
    except up.UpstreamError as e:
        log.warning("qr login basic_info failed: %s", e.msg)

    if not info or not info.get("id"):
        db.log("qr_login_fail", "basic-info 验证未通过")
        return {"status": "error", "message": "雨课堂账号验证失败，请重新扫码"}

    token = new_token()
    # 同一雨课堂账号只保留一条会话，旧 token 自动失效
    db.ex("DELETE FROM users WHERE ykt_uid=? AND domain=?", (str(info.get("id")), domain))
    db.upsert_user(token, sid, domain, x_device or "", info)
    db.log("qr_login", f"uid={info.get('id')} name={info.get('name')} sid={sid[:8]}…")

    user_public = {"name": info.get("name") or "", "id": info.get("id") or "",
                   "school": info.get("school") or "",
                   "department": info.get("department") or ""}
    # 落盘 so 后续重复轮询复用同一个 token
    res["issued_token"] = token
    res["issued_user"] = user_public
    db.ex("UPDATE qr_tickets SET result=? WHERE ticket=?",
          (json.dumps(res, ensure_ascii=False), ticket))

    return {"status": "done", "token": token, "user": user_public}


class LoginIn(BaseModel):
    sessionid: str
    domain: str = "www.yuketang.cn"


@app.post("/api/login")
async def login(body: LoginIn, x_device: Optional[str] = Header(None)):
    require_access(x_device)          # ★ 未核销卡密不能登录
    sid = body.sessionid.strip()
    if not sid:
        raise HTTPException(400, {"code": "bad_request", "message": "请先填写 sessionid"})
    domain = body.domain.strip() or "www.yuketang.cn"
    if not any(v["domain"] == domain for v in up.REGIONS.values()):
        raise HTTPException(400, {"code": "bad_request", "message": "不支持的雨课堂区域"})

    try:
        c = up.YktClient(sid, domain)
        info = await c.basic_info()
    except up.UpstreamError as e:
        raise HTTPException(e.status if e.status < 500 else 502, e.as_detail())

    if not info or not info.get("id"):
        raise HTTPException(400, {"code": "api_error", "message": "sessionid 无效或已过期"})

    token = new_token()
    db.ex("DELETE FROM users WHERE ykt_uid=? AND domain=?", (str(info.get("id")), domain))
    db.upsert_user(token, sid, domain, x_device or "", info)
    db.log("sid_login", f"uid={info.get('id')} name={info.get('name')}")
    return {"ok": True, "token": token,
            "user": {"name": info.get("name") or "", "id": info.get("id") or "",
                     "school": info.get("school") or "",
                     "department": info.get("department") or ""}}


@app.post("/api/logout")
async def logout(x_token: Optional[str] = Header(None)):
    if x_token:
        db.ex("DELETE FROM users WHERE token=?", (x_token,))
    return {"ok": True}


@app.get("/api/me")
async def me(user: Optional[dict] = None, x_token: Optional[str] = Header(None)):
    u = get_user(x_token)
    if not u:
        raise HTTPException(401, {"code": "no_token", "message": "未登录"})
    return {"user": {"name": u["ykt_name"], "id": u["ykt_uid"], "school": u["school"],
                     "department": u["dept"], "domain": u["domain"]}}


# ================================================================ 授权
class LicIn(BaseModel):
    deviceId: str
    email: str = ""


def _client_of(user: dict) -> up.YktClient:
    return up.YktClient(user["sessionid"], user["domain"])


@app.post("/api/license/status")
async def license_status(body: LicIn, x_token: Optional[str] = Header(None),
                         x_device_dup: Optional[str] = Header(None, alias="X-Device")):
    user = get_user(x_token) if x_token else None
    device = body.deviceId or x_device_dup or ""
    lic = db.get_license(user["token"] if user else None, device)
    st = lic_public(lic, device)
    st["deviceId"] = device
    st["message"] = ""
    return st


class VerifyIn(BaseModel):
    code: str
    deviceId: str = ""


@app.get("/api/license/check")
async def license_check(x_device: Optional[str] = Header(None)):
    """前端启动时问：这台设备解锁了吗？"""
    lic = check_access(x_device)
    if not lic:
        return {"activated": False}
    left = max(0, (lic.get("expire_at") or 0) - int(time.time()))
    return {"activated": True, "daysLeft": left // 86400, "secondsLeft": left,
            "expireAt": lic.get("expire_at"), "plan": lic.get("plan")}


@app.post("/api/license/verify")
async def license_verify(body: VerifyIn, x_device: Optional[str] = Header(None)):
    """核销一次性卡密，把准入权绑到这台设备上。"""
    device = (body.deviceId or x_device or "").strip()
    code = (body.code or "").strip().upper()

    if not device:
        raise HTTPException(400, {"code": "bad_request", "message": "缺少设备标识，请刷新页面"})
    if not code:
        raise HTTPException(400, {"code": "bad_request", "message": "请输入兑换码"})

    c = db.get_code(code)
    if not c:
        raise HTTPException(400, {"code": "invalid_code", "message": "兑换码不存在"})
    if c["used"]:
        raise HTTPException(400, {"code": "code_used", "message": "这个兑换码已被使用"})

    if not db.consume_code(code, device):
        raise HTTPException(400, {"code": "code_used", "message": "手慢了，这个码刚被用掉"})

    db.extend_license(None, device, c["plan"], int(c["days"]))
    lic = db.get_license(None, device)
    exp = (lic.get("expire_at") or 0) if lic else 0
    left = max(0, exp - int(time.time()))
    db.log("verify_code", f"code={code} plan={c['plan']} days={c['days']} device={device[:10]}")
    return {"ok": True, "message": f"解锁成功，有效期 {c['days']} 天",
            "days": c["days"], "daysLeft": left // 86400, "expireAt": exp,
            "expireAtText": time.strftime("%Y-%m-%d", time.localtime(exp)) if exp else ""}


@app.get("/api/license/plans")
async def license_plans():
    return {"plans": [
        {"key": "day",     "name": "按天",  "days": 1,     "price": 2.88,  "tag": ""},
        {"key": "week",    "name": "按周",  "days": 7,     "price": 9.88,  "tag": ""},
        {"key": "month",   "name": "按月",  "days": 30,    "price": 16.88, "tag": "最受欢迎"},
        {"key": "quarter", "name": "按季",  "days": 90,    "price": 39.88, "tag": "省 21%"},
        {"key": "half",    "name": "半年",  "days": 180,   "price": 68.88, "tag": "省 32%"},
        {"key": "life",    "name": "永久",  "days": 36500, "price": 128.0, "tag": "一次买断"},
    ]}


class RedeemIn(BaseModel):
    deviceId: str
    code: str
    email: str = ""


@app.post("/api/license/redeem")
async def license_redeem(body: RedeemIn, x_token: Optional[str] = Header(None),
                         x_device: Optional[str] = Header(None)):
    user = get_user(x_token) if x_token else None
    device = body.deviceId or x_device or ""
    code = (body.code or "").strip().upper()
    if not code:
        raise HTTPException(400, {"code": "bad_request", "message": "请输入兑换码"})

    c = db.get_code(code)
    if not c:
        raise HTTPException(400, {"code": "invalid_code", "message": "兑换码不存在"})
    if c["used"]:
        raise HTTPException(400, {"code": "code_used", "message": "这个兑换码已被使用（一次性有效）"})

    owner = user["token"] if user else device
    if not owner:
        raise HTTPException(400, {"code": "bad_request", "message": "缺少设备标识"})

    # 原子消费
    if not db.consume_code(code, owner):
        raise HTTPException(400, {"code": "code_used", "message": "手慢了，这个码刚被别人用掉"})

    db.extend_license(user["token"] if user else None, None if user else device,
                      c["plan"], int(c["days"]))
    db.log("redeem", f"code={code} plan={c['plan']} days={c['days']} by={owner[:12]}")
    lic = db.get_license(user["token"] if user else None, None if user else device)
    st = lic_public(lic, device)
    return {"ok": True, "message": f"兑换成功，获得 {c['days']} 天", **st}


# ================================================================ 业务
@app.get("/api/courses")
async def courses(x_token: Optional[str] = Header(None),
                  x_device: Optional[str] = Header(None)):
    u = get_user(x_token)
    if not u:
        raise HTTPException(401, {"code": "no_token", "message": "请先登录"})
    try:
        lst = await _client_of(u).courses()
    except up.UpstreamError as e:
        raise HTTPException(e.status if e.status < 500 else 502, e.as_detail())

    out = []
    for c in lst:
        course = c.get("course") or {}
        out.append({
            "classroomId": c.get("classroom_id"),
            "courseId": course.get("id"),
            "name": course.get("name") or c.get("name"),
            "teacher": ((c.get("teacher") or {}).get("name")) or "",
            "studentsCount": c.get("students_count"),
            "term": c.get("term"),
        })
    return {"list": out}


@app.get("/api/lesson/now")
async def lesson_now(x_token: Optional[str] = Header(None),
                     x_device: Optional[str] = Header(None)):
    u = get_user(x_token)
    if not u:
        raise HTTPException(401, {"code": "no_token", "message": "请先登录"})
    c = _client_of(u)
    try:
        lessons = await c.on_lesson()
    except up.UpstreamError as e:
        log.warning("/api/lesson/now 失败 %s", e.debug(800))
        raise HTTPException(e.status if e.status < 500 else 502, e.as_detail())

    if not lessons:
        return {"lesson": None, "onLesson": [], "signOpen": False,
                "message": "当前没有进行中的课堂"}

    cur = lessons[0]
    lid = cur.get("lessonId") or cur.get("lesson_id") or cur.get("id")
    return {"lesson": {"lessonId": str(lid),
                       "name": cur.get("courseName") or cur.get("name") or "当前课堂",
                       "teacher": cur.get("teacherName") or "",
                       "classroomId": cur.get("classroomId") or cur.get("classroom_id"),
                       "raw": cur},
            "onLesson": lessons,
            "signOpen": bool(cur.get("signOpen") or cur.get("sign_open")),
            "signed": False}


class SignIn(BaseModel):
    lessonId: Any
    source: int = 14


@app.post("/api/sign")
async def sign(body: SignIn, x_token: Optional[str] = Header(None),
               x_device: Optional[str] = Header(None)):
    u = get_user(x_token)
    if not u:
        raise HTTPException(401, {"code": "no_token", "message": "请先登录"})

    lid = str(body.lessonId)
    try:
        log_arr = json.loads(u["sign_log"] or "[]")
    except Exception:
        log_arr = []
    if any(str(x.get("lessonId")) == lid for x in log_arr):
        return {"ok": True, "data": None, "already": True,
                "message": "这节课已经签过了"}

    c = _client_of(u)
    order = [body.source] if body.source else []
    for s in SOURCE_CANDIDATES:
        if s not in order:
            order.append(s)

    errs = []
    for src in order:
        try:
            r = await c.checkin(lid, source=src)
            _source_ok[lid] = src
            db.append_signlog(u["token"], lid)
            db.log("sign", f"token={u['token'][:10]} lesson={lid} source={src}")
            return {"ok": True, "data": r, "source": src, "message": "签到成功"}
        except up.UpstreamError as e:
            errs.append((src, e))
            if e.code in up.FATAL:
                log.warning("手动签到：会话失效 %s", e.debug(400))
                raise HTTPException(401, e.as_detail())
            if e.code == 50100:
                db.append_signlog(u["token"], lid)
                return {"ok": True, "data": None, "already": True,
                        "source": src, "message": e.msg}
            # 其他错误：换下一个 source

    detail = " | ".join(
        f"src={s}: code={e.code} req=[{e.request[:160]}] raw=[{e.raw[:500]}]"
        for s, e in errs)
    log.warning("手动签到失败 lesson=%s tried=%s -> %s", lid, order, detail)

    last = errs[-1][1] if errs else None
    if last:
        d = last.as_detail()
        d["tried"] = [{"source": s, "code": e.code, "msg": e.msg} for s, e in errs]
        raise HTTPException(last.status if last.status < 500 else 502, d)
    raise HTTPException(502, {"code": "api_error", "message": "签到失败"})

@app.post("/api/sign/qr-image")
async def sign_qr_image(body: QrImageIn, x_token: Optional[str] = Header(None),
                        x_device: Optional[str] = Header(None)):
    u = get_user(x_token)
    if not u:
        raise HTTPException(401, {"code": "no_token", "message": "请先登录"})
    try:
        text = up.decode_qr_image(body.image)
    except Exception as e:
        raise HTTPException(400, {"code": "decode_failed", "message": str(e)})
    parsed = _parse_qr(text)
    try:
        r = await _do_qr_checkin(u, parsed, body.source)
    except up.UpstreamError as e:
        log.warning("扫码签到失败 %s", e.debug(1200))
        raise HTTPException(e.status if e.status < 500 else 502, e.as_detail())
    except HTTPException:
        raise HTTPException(400, {"code": "bad_qr",
                                  "message": f"识别到「{text[:60]}」但里面没有可用参数"})
    r["raw"] = text[:120]
    return r

@app.get("/api/state")
async def state(x_token: Optional[str] = Header(None),
                x_device: Optional[str] = Header(None)):
    u = get_user(x_token)
    if not u:
        return {"signLog": [], "hasAuth": False, "user": None, "domain": "www.yuketang.cn"}
    try:
        log_arr = json.loads(u["sign_log"] or "[]")
    except Exception:
        log_arr = []
    return {"signLog": log_arr, "hasAuth": True, "domain": u["domain"],
            "user": {"name": u["ykt_name"], "id": u["ykt_uid"], "school": u["school"]}}


@app.get("/api/lesson/timeline")
async def timeline(lessonId: str, x_token: Optional[str] = Header(None),
                   x_device: Optional[str] = Header(None)):
    u = get_user(x_token)
    if not u:
        raise HTTPException(401, {"code": "no_token", "message": "请先登录"})
    try:
        return await _client_of(u).lesson_base(lessonId)
    except up.UpstreamError as e:
        raise HTTPException(e.status if e.status < 500 else 502, e.as_detail())


@app.get("/api/slides")
async def slides(presentationId: str, x_token: Optional[str] = Header(None),
                 x_device: Optional[str] = Header(None)):
    u = get_user(x_token)
    if not u:
        raise HTTPException(401, {"code": "no_token", "message": "请先登录"})
    try:
        return await _client_of(u).presentation(presentationId)
    except up.UpstreamError as e:
        raise HTTPException(e.status if e.status < 500 else 502, e.as_detail())


@app.get("/api/problems")
async def problems(presentationId: str, x_token: Optional[str] = Header(None),
                   x_device: Optional[str] = Header(None)):
    u = get_user(x_token)
    if not u:
        raise HTTPException(401, {"code": "no_token", "message": "请先登录"})
    try:
        return await _client_of(u).problems(presentationId)
    except up.UpstreamError as e:
        raise HTTPException(e.status if e.status < 500 else 502, e.as_detail())


class AnswerIn(BaseModel):
    problemId: Any
    problemType: int = 1
    result: Any = None
    dt: Optional[int] = None


@app.post("/api/answer")
async def answer(body: AnswerIn, x_token: Optional[str] = Header(None),
                 x_device: Optional[str] = Header(None)):
    u = get_user(x_token)
    if not u:
        raise HTTPException(401, {"code": "no_token", "message": "请先登录"})
    try:
        return await _client_of(u).answer(
            str(body.problemId), body.problemType, body.result,
            dt=body.dt if body.dt is not None else 8)
    except up.UpstreamError as e:
        raise HTTPException(e.status if e.status < 500 else 502, e.as_detail())


# ================================================================ 自动签到
_auto: dict[str, asyncio.Task] = {}

# 签到 source 代表"从哪个客户端入口进来"，不同值服务端校验策略可能不同。
# 14 = 网页课堂页（实测）；21 = 参考实现使用；其余为候选。
SOURCE_CANDIDATES = (14, 21, 5, 1)
_source_ok: dict[str, int] = {}        # lessonId -> 已验证可用的 source


class AutoIn(BaseModel):
    interval: int = 20
    mock: bool = False


def _pick_lesson_id(x: dict) -> str:
    return str(x.get("lessonId") or x.get("lesson_id") or x.get("id") or "")


async def _auto_loop(token: str, interval: int, mock: bool):
    st = {"running": True, "checks": 0, "signed": 0, "interval": interval,
          "lastCheck": 0, "lastMsg": "", "log": []}
    handled: set[str] = set()          # 已确认无需再试的 lessonId
    attempts: dict[str, int] = {}      # 每个 lessonId 的尝试次数
    last_state = None                  # 日志降噪

    def add(kind: str, msg: str):
        st["log"] = (st["log"] + [{"at": int(time.time()), "kind": kind, "msg": msg}])[-40:]
        st["lastMsg"] = msg
        st["lastCheck"] = int(time.time())

    add("info", "自动签到已启动")
    while True:
        try:
            u = db.get_user(token)
            if not u:
                add("error", "会话已失效，自动签到停止")
                db.patch_autosign(token, running=False, lastMsg="会话已失效")
                return

            if mock:
                st["checks"] += 1
                if last_state != "mock":
                    add("warn", "[模拟] 检测到课堂，跳过真实签到")
                    last_state = "mock"
            else:
                # 已签过的 lessonId（落库，跨任务重启依然有效）
                try:
                    signed_ids = {str(x.get("lessonId")) for x in json.loads(u["sign_log"] or "[]")}
                except Exception:
                    signed_ids = set()

                c = up.YktClient(u["sessionid"], u["domain"])
                try:
                    lessons = await c.on_lesson()
                except up.UpstreamError as e:
                    if e.code in up.FATAL:
                        add("error", f"登录已失效，自动签到停止：{e.msg}")
                        st["running"] = False; db.patch_autosign(token, **st)
                        return
                    log.warning("on_lesson 失败 token=%s %s", token[:10], e.debug(800))
                    raise
                st["checks"] += 1

                if not lessons:
                    if last_state != "idle":
                        add("info", "暂无进行中的课堂")
                        last_state = "idle"
                else:
                    cur = lessons[0]
                    lid = _pick_lesson_id(cur)
                    name = cur.get("courseName") or cur.get("name") or "课堂"

                    # 首次遇到该课堂时把原始字段写进日志，便于核对 lessonId 是否解析正确
                    if last_state != ("seen", lid):
                        add("info", "课堂原始数据：" + json.dumps(cur, ensure_ascii=False)[:280])
                        last_state = ("seen", lid)

                    if not lid:
                        add("warn", "检测到课堂但解析不出 lessonId")
                    elif lid in signed_ids or lid in handled:
                        if last_state != ("signed", lid):
                            add("info", f"{name} 已签过，跳过（lessonId={lid}）")
                            last_state = ("signed", lid)
                    else:
                        n_try = attempts.get(lid, 0)
                        if n_try >= 10:
                            handled.add(lid)
                            add("warn", f"{name} 已连续失败 {n_try} 次，本轮放弃")
                        else:
                            attempts[lid] = n_try + 1
                            # 依次尝试不同 source，命中即记住
                            order = []
                            pref = _source_ok.get(lid)
                            if pref:
                                order.append(pref)
                            for s in SOURCE_CANDIDATES:
                                if s not in order:
                                    order.append(s)

                            errs = []
                            done = False
                            for src in order:
                                try:
                                    await c.checkin(lid, source=src)
                                    _source_ok[lid] = src
                                    done = True
                                    st["signed"] += 1
                                    handled.add(lid)
                                    last_state = ("signed", lid)
                                    add("ok", f"已签到：{name}"
                                              f"（lessonId={lid}, source={src}）")
                                    db.append_signlog(token, lid)
                                    break
                                except up.UpstreamError as e:
                                    errs.append((src, e))
                                    if e.code in up.FATAL:
                                        add("error", f"登录失效：{e.msg}")
                                        st["running"] = False
                                        db.patch_autosign(token, **st)
                                        return
                                    if e.code == 50100:      # 已签到 / 签到已结束
                                        handled.add(lid)
                                        last_state = ("signed", lid)
                                        add("info", f"{name} 雨课堂记录已签过：{e.msg}")
                                        db.append_signlog(token, lid)
                                        done = True
                                        break
                                    # 其他错误：换下一个 source 再试

                            if not done:
                                if errs:
                                    # 每个 source 的完整响应都记下来，便于比对差异
                                    detail = " | ".join(
                                        f"src={s}: code={e.code} req=[{e.request[:160]}] "
                                        f"raw=[{e.raw[:500]}]"
                                        for s, e in errs)
                                    log.warning("签到失败 lesson=%s name=%s tried=%s -> %s",
                                                lid, name, order, detail)
                                    codes = ", ".join(f"{s}:{e.code}" for s, e in errs)
                                    add("warn", f"{name} 第 {attempts[lid]} 次失败 "
                                                f"[{codes}]（详情见服务端日志）")
                                else:
                                    add("warn", f"{name} 第 {attempts[lid]} 次失败（无错误信息）")
        except asyncio.CancelledError:
            add("info", "自动签到已停止")
            raise
        except Exception as e:
            add("error", f"异常：{type(e).__name__}: {e}")

        db.patch_autosign(token, **st)
        await asyncio.sleep(max(10, interval))

@app.post("/api/autosign/start")
async def autosign_start(body: AutoIn, x_token: Optional[str] = Header(None),
                         x_device: Optional[str] = Header(None)):
    u = get_user(x_token)
    if not u:
        raise HTTPException(401, {"code": "no_token", "message": "请先登录"})
    tok = u["token"]
    old = _auto.pop(tok, None)
    if old and not old.done():
        old.cancel()
    interval = max(30, min(300, body.interval or 30))   # 下限 30s：多用户共用一个出口 IP
    _auto[tok] = asyncio.create_task(_auto_loop(tok, interval, body.mock))
    return {"running": True, "interval": interval}


@app.post("/api/autosign/stop")
async def autosign_stop(x_token: Optional[str] = Header(None)):
    u = get_user(x_token)
    if not u:
        raise HTTPException(401, {"code": "no_token", "message": "请先登录"})
    t = _auto.pop(u["token"], None)
    if t and not t.done():
        t.cancel()
    db.patch_autosign(u["token"], running=False)
    return {"running": False}


@app.get("/api/autosign/status")
async def autosign_status(x_token: Optional[str] = Header(None)):
    u = get_user(x_token)
    if not u:
        return {"running": False, "checks": 0, "signed": 0, "interval": 20, "log": []}
    try:
        st = json.loads(u["autosign"] or "{}")
    except Exception:
        st = {}
    st.setdefault("interval", 20)
    st.setdefault("log", [])
    st["running"] = u["token"] in _auto and not _auto[u["token"]].done()
    return st


# ================================================================ 管理后台
def admin_ok(sid: Optional[str]) -> bool:
    if not sid:
        return False
    r = db.q1("SELECT * FROM admin_sessions WHERE sid=?", (sid,))
    if not r:
        return False
    if r["expire_at"] < int(time.time()):
        db.ex("DELETE FROM admin_sessions WHERE sid=?", (sid,))
        return False
    return True


def need_admin(sid: Optional[str] = Cookie(None, alias=ADMIN_COOKIE)):
    if not admin_ok(sid):
        raise HTTPException(401, {"code": "admin_unauthorized", "message": "请先登录管理后台"})


class AdminLogin(BaseModel):
    password: str


@app.post("/admin/api/login")
async def admin_login(body: AdminLogin, req: Request, resp: Response):
    ip = client_ip(req)
    if not rate_ok(ip):
        raise HTTPException(429, {"code": "too_many", "message": "尝试次数过多，请 10 分钟后再试"})
    if not check_admin_pwd(body.password or ""):
        rate_hit(ip)
        db.log("admin_login_fail", "", ip)
        raise HTTPException(401, {"code": "bad_password", "message": "密码错误"})

    sid = secrets.token_urlsafe(32)
    now = int(time.time())
    db.ex("INSERT INTO admin_sessions(sid,created_at,expire_at,ip) VALUES(?,?,?,?)",
          (sid, now, now + ADMIN_TTL, ip))
    db.ex("DELETE FROM admin_sessions WHERE expire_at<?", (now,))
    db.log("admin_login", "ok", ip)
    resp.set_cookie(ADMIN_COOKIE, sid, max_age=ADMIN_TTL, httponly=True,
                    samesite="lax", secure=False, path="/")
    return {"ok": True}


@app.post("/admin/api/logout")
async def admin_logout(resp: Response, sid: Optional[str] = Cookie(None, alias=ADMIN_COOKIE)):
    if sid:
        db.ex("DELETE FROM admin_sessions WHERE sid=?", (sid,))
    resp.delete_cookie(ADMIN_COOKIE, path="/")
    return {"ok": True}


@app.get("/admin/api/stats")
async def admin_stats(sid: Optional[str] = Cookie(None, alias=ADMIN_COOKIE)):
    need_admin(sid)
    users = db.q1("SELECT COUNT(*) n FROM users")["n"]
    alive = db.q1("SELECT COUNT(*) n FROM users WHERE last_seen>?",
                  (int(time.time()) - SESSION_TTL_DAYS * 86400,))["n"]
    cs = db.code_stats()
    return {"users": {"total": users, "alive": alive, "ttlDays": SESSION_TTL_DAYS},
            "codes": cs,
            "recent": db.recent_logs(20)}


@app.get("/admin/api/codes")
async def admin_codes(sid: Optional[str] = Cookie(None, alias=ADMIN_COOKIE),
                      used: Optional[int] = None, limit: int = 200, offset: int = 0):
    need_admin(sid)
    rows = db.list_codes(used, min(limit, 500), max(0, offset))
    for r in rows:
        r["code"] = r["code"]
    return {"items": rows, "stats": db.code_stats()}


class GenCodes(BaseModel):
    count: int = 1
    plan: str = "month"
    days: int = 30
    note: str = ""


@app.post("/admin/api/codes/generate")
async def admin_gen_codes(body: GenCodes, req: Request,
                          sid: Optional[str] = Cookie(None, alias=ADMIN_COOKIE)):
    need_admin(sid)
    n = max(1, min(200, body.count))
    days = max(1, min(36500, body.days))
    batch = time.strftime("%Y%m%d%H%M%S")
    made = []
    tries = 0
    while len(made) < n and tries < n * 20:
        tries += 1
        code = gen_code()
        if db.get_code(code):
            continue
        try:
            db.add_code(code, body.plan, days, batch, body.note)
            made.append(code)
        except Exception:
            continue
    db.log("gen_codes", f"count={len(made)} plan={body.plan} days={days} batch={batch}",
           client_ip(req))
    return {"ok": True, "batch": batch, "count": len(made), "codes": made}


@app.delete("/admin/api/codes/{code}")
async def admin_del_code(code: str, req: Request,
                         sid: Optional[str] = Cookie(None, alias=ADMIN_COOKIE)):
    need_admin(sid)
    n = db.ex("DELETE FROM codes WHERE code=? AND used=0", (code.upper().strip(),))
    db.log("del_code", f"code={code} n={n}", client_ip(req))
    return {"ok": n == 1, "message": "已删除" if n else "未删除（不存在或已使用）"}


@app.get("/admin/api/users")
async def admin_users(sid: Optional[str] = Cookie(None, alias=ADMIN_COOKIE),
                      limit: int = 100):
    need_admin(sid)
    rows = db.q("SELECT token,ykt_uid,ykt_name,school,domain,created_at,last_seen,sign_log "
                "FROM users ORDER BY last_seen DESC LIMIT ?", (min(limit, 500),))
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["signCount"] = len(json.loads(d.pop("sign_log") or "[]"))
        except Exception:
            d["signCount"] = 0
        d["token"] = d["token"][:10] + "…"
        out.append(d)
    return {"items": out}


@app.on_event("startup")
async def _startup():
    log.info("巧乐签 v3.0.0 启动，DB=%s", os.environ.get("YKT_DB", "/data/ykt.db"))
    log.info("管理后台 /admin 已就绪（卡密为准入凭证）")
    # 恢复重启前正在运行的自动签到任务，避免容器重建后用户需手动重开
    n = 0
    try:
        for r in db.q("SELECT token, autosign FROM users"):
            try:
                st = json.loads(r["autosign"] or "{}")
            except Exception:
                continue
            if st.get("running"):
                tok = r["token"]
                iv = int(st.get("interval") or 30)
                old = _auto.pop(tok, None)
                if old and not old.done():
                    old.cancel()
                _auto[tok] = asyncio.create_task(_auto_loop(tok, iv, False))
                n += 1
    except Exception as e:
        log.warning("恢复自动签到任务失败：%s", e)
    if n:
        log.info("已恢复 %d 个自动签到任务", n)