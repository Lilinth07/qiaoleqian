"""SQLite 数据层 —— 单文件库，无外部依赖。"""
import sqlite3
import threading
import time
import json
import os
from typing import Any, Optional

from crypto import dec, enc

DB_PATH = os.environ.get("YKT_DB", "/data/ykt.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    token       TEXT PRIMARY KEY,
    sessionid   TEXT NOT NULL,
    domain      TEXT NOT NULL DEFAULT 'www.yuketang.cn',
    device_id   TEXT,
    ykt_uid     TEXT,
    ykt_name    TEXT,
    school      TEXT,
    dept        TEXT,
    created_at  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    sign_log    TEXT NOT NULL DEFAULT '[]',
    autosign    TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_users_seen ON users(last_seen);

CREATE TABLE IF NOT EXISTS licenses (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    token       TEXT,
    device_id   TEXT,
    plan        TEXT NOT NULL DEFAULT 'pending',
    expire_at   INTEGER NOT NULL DEFAULT 0,
    trial_at    INTEGER,
    email       TEXT DEFAULT '',
    note        TEXT DEFAULT '',
    updated_at  INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_lic_token ON licenses(token) WHERE token IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_lic_device ON licenses(device_id);

CREATE TABLE IF NOT EXISTS codes (
    code        TEXT PRIMARY KEY,
    plan        TEXT NOT NULL,
    days        INTEGER NOT NULL,
    used        INTEGER NOT NULL DEFAULT 0,
    used_by     TEXT,
    used_at     INTEGER,
    created_at  INTEGER NOT NULL,
    batch       TEXT,
    note        TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_codes_used ON codes(used);
CREATE INDEX IF NOT EXISTS idx_codes_batch ON codes(batch);

CREATE TABLE IF NOT EXISTS qr_tickets (
    ticket      TEXT PRIMARY KEY,
    region      TEXT NOT NULL,
    domain      TEXT NOT NULL,
    upstream_tok TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending',
    result      TEXT,
    device_id   TEXT DEFAULT '',
    created_at  INTEGER NOT NULL,
    expire_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    sid         TEXT PRIMARY KEY,
    created_at  INTEGER NOT NULL,
    expire_at   INTEGER NOT NULL,
    ip          TEXT
);

CREATE TABLE IF NOT EXISTS admin_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          INTEGER NOT NULL,
    action      TEXT NOT NULL,
    detail      TEXT DEFAULT '',
    ip          TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_log_at ON admin_log(at);
"""


class DB:
    def __init__(self, path: str = DB_PATH):
        self.path = path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            # 老库补列（幂等）
            for stmt in (
                "ALTER TABLE qr_tickets ADD COLUMN device_id TEXT DEFAULT ''",
            ):
                try:
                    self._conn.execute(stmt)
                except sqlite3.OperationalError:
                    pass
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.commit()

    # ---------- 低层 ----------
    def q(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, args).fetchall()

    def q1(self, sql: str, args: tuple = ()) -> Optional[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, args).fetchone()

    def ex(self, sql: str, args: tuple = ()) -> int:
        with self._lock:
            cur = self._conn.execute(sql, args)
            self._conn.commit()
            return cur.rowcount

    # ---------- users ----------
    def get_user(self, token: str) -> Optional[dict]:
        r = self.q1("SELECT * FROM users WHERE token=?", (token,))
        if not r:
            return None
        d = dict(r)
        d["sessionid"] = dec(d.get("sessionid"))   # 落盘是密文，取用前解密
        return d

    def upsert_user(self, token: str, sessionid: str, domain: str, device_id: str = "",
                    info: Optional[dict] = None) -> None:
        now = int(time.time())
        info = info or {}
        sid_enc = enc(sessionid)                   # ★ 敏感字段加密落盘
        old = self.get_user(token)
        if old is None:
            self.ex(
                "INSERT INTO users(token,sessionid,domain,device_id,ykt_uid,ykt_name,school,dept,"
                "created_at,last_seen,sign_log,autosign) VALUES(?,?,?,?,?,?,?,?,?,?,'[]','{}')",
                (token, sid_enc, domain, device_id,
                 str(info.get("id") or ""), info.get("name") or "",
                 info.get("school") or "", info.get("department") or "", now, now),
            )
        else:
            self.ex(
                "UPDATE users SET sessionid=?,domain=?,device_id=?,ykt_uid=?,ykt_name=?,"
                "school=?,dept=?,last_seen=? WHERE token=?",
                (sid_enc, domain, device_id or old.get("device_id") or "",
                 str(info.get("id") or old.get("ykt_uid") or ""),
                 info.get("name") or old.get("ykt_name") or "",
                 info.get("school") or old.get("school") or "",
                 info.get("department") or old.get("dept") or "",
                 now, token),
            )

    def touch_user(self, token: str) -> None:
        self.ex("UPDATE users SET last_seen=? WHERE token=?", (int(time.time()), token))

    def append_signlog(self, token: str, lesson_id: str) -> None:
        u = self.get_user(token)
        if not u:
            return
        try:
            log = json.loads(u["sign_log"] or "[]")
        except Exception:
            log = []
        lid = str(lesson_id)
        if any(str(x.get("lessonId")) == lid for x in log):
            return          # 同一课堂只记一次，避免重复追加
        log.append({"at": int(time.time()), "lessonId": lid})
        log = log[-100:]
        self.ex("UPDATE users SET sign_log=? WHERE token=?", (json.dumps(log, ensure_ascii=False), token))

    def patch_autosign(self, token: str, **kw) -> None:
        u = self.get_user(token)
        if not u:
            return
        try:
            st = json.loads(u["autosign"] or "{}")
        except Exception:
            st = {}
        st.update(kw)
        if "log" in st:
            st["log"] = st["log"][-40:]
        self.ex("UPDATE users SET autosign=? WHERE token=?", (json.dumps(st, ensure_ascii=False), token))

    # ---------- licenses ----------
    def get_license(self, token: Optional[str], device_id: Optional[str]) -> Optional[dict]:
        if token:
            r = self.q1("SELECT * FROM licenses WHERE token=?", (token,))
            if r:
                return dict(r)
        if device_id:
            r = self.q1("SELECT * FROM licenses WHERE device_id=? ORDER BY updated_at DESC LIMIT 1",
                        (device_id,))
            if r:
                return dict(r)
        return None

    def create_pending(self, token: Optional[str], device_id: Optional[str]) -> dict:
        now = int(time.time())
        self.ex("INSERT INTO licenses(token,device_id,plan,expire_at,updated_at) VALUES(?,?,'pending',0,?)",
                (token, device_id, now))
        return dict(self.get_license(token, device_id))

    def start_trial(self, token: str, days: int) -> None:
        now = int(time.time())
        lic = self.q1("SELECT * FROM licenses WHERE token=?", (token,))
        if lic is None:
            self.ex("INSERT INTO licenses(token,plan,expire_at,trial_at,updated_at) VALUES(?,'trial',?,?,?)",
                    (token, now + days * 86400, now, now))
        elif not lic["trial_at"]:
            self.ex("UPDATE licenses SET plan='trial',expire_at=?,trial_at=?,updated_at=? WHERE token=?",
                    (now + days * 86400, now, now, token))

    def extend_license(self, token: Optional[str], device_id: Optional[str],
                       plan: str, days: int) -> None:
        now = int(time.time())
        lic = self.get_license(token, device_id)
        base = now
        if lic and lic["expire_at"] and lic["expire_at"] > now and plan != "life":
            base = lic["expire_at"]
        new_exp = base + days * 86400 if plan != "life" else now + 36500 * 86400
        if lic is None:
            self.ex("INSERT INTO licenses(token,device_id,plan,expire_at,updated_at) VALUES(?,?,?,?,?)",
                    (token, device_id, plan, new_exp, now))
        else:
            self.ex("UPDATE licenses SET plan=?,expire_at=?,updated_at=? WHERE id=?",
                    (plan, new_exp, now, lic["id"]))

    # ---------- codes ----------
    def add_code(self, code: str, plan: str, days: int, batch: str = "", note: str = "") -> None:
        self.ex("INSERT INTO codes(code,plan,days,created_at,batch,note) VALUES(?,?,?,?,?,?)",
                (code, plan, days, int(time.time()), batch, note))

    def get_code(self, code: str) -> Optional[dict]:
        r = self.q1("SELECT * FROM codes WHERE code=?", (code.upper().strip(),))
        return dict(r) if r else None

    def consume_code(self, code: str, by: str) -> bool:
        """原子消费：只有 used=0 才能抢到。"""
        n = self.ex("UPDATE codes SET used=1,used_by=?,used_at=? WHERE code=? AND used=0",
                    (by, int(time.time()), code.upper().strip()))
        return n == 1

    def list_codes(self, used: Optional[int] = None, limit: int = 200,
                   offset: int = 0) -> list[dict]:
        if used is None:
            rows = self.q("SELECT * FROM codes ORDER BY created_at DESC LIMIT ? OFFSET ?",
                          (limit, offset))
        else:
            rows = self.q("SELECT * FROM codes WHERE used=? ORDER BY created_at DESC LIMIT ? OFFSET ?",
                          (used, limit, offset))
        return [dict(r) for r in rows]

    def code_stats(self) -> dict:
        r = self.q1("SELECT COUNT(*) total, SUM(used) used FROM codes")
        total = r["total"] or 0
        used = r["used"] or 0
        return {"total": total, "used": used, "unused": total - used}

    # ---------- tickets ----------
    def put_ticket(self, ticket: str, region: str, domain: str, tok: str, ttl: int,
                   device_id: str = "") -> None:
        now = int(time.time())
        self.ex("INSERT INTO qr_tickets(ticket,region,domain,upstream_tok,status,device_id,"
                "created_at,expire_at) VALUES(?,?,?,?,'pending',?,?,?)",
                (ticket, region, domain, tok, device_id or "", now, now + ttl))

    def get_ticket(self, ticket: str) -> Optional[dict]:
        r = self.q1("SELECT * FROM qr_tickets WHERE ticket=?", (ticket,))
        return dict(r) if r else None

    def finish_ticket(self, ticket: str, result: dict) -> None:
        self.ex("UPDATE qr_tickets SET status='done',result=? WHERE ticket=?",
                (json.dumps(result, ensure_ascii=False), ticket))

    def expire_ticket(self, ticket: str) -> None:
        self.ex("UPDATE qr_tickets SET status='expired' WHERE ticket=? AND status='pending'", (ticket,))

    def gc_tickets(self, older_than: int = 3600) -> None:
        self.ex("DELETE FROM qr_tickets WHERE created_at < ?", (int(time.time()) - older_than,))

    # ---------- admin ----------
    def log(self, action: str, detail: str = "", ip: str = "") -> None:
        self.ex("INSERT INTO admin_log(at,action,detail,ip) VALUES(?,?,?,?)",
                (int(time.time()), action, detail[:500], ip))

    def recent_logs(self, limit: int = 50) -> list[dict]:
        return [dict(r) for r in self.q("SELECT * FROM admin_log ORDER BY id DESC LIMIT ?", (limit,))]


db = DB()
