"""服务端会话存储：浏览器 Cookie 只携带经过签名的随机会话 ID。

Flask 默认把整个会话放进 Cookie（zlib + base64 后签名），而浏览器对单个
Cookie 有约 4096 字节上限。靶场的对话历史、审计事件、判定证据、业务状态
都写在会话里，累计做几道题就会越界，此后浏览器静默丢弃新的 Set-Cookie，
表现为"多轮攻击链每轮从头开始、刚通关却提示无证据"。

本模块把会话数据落在本机 ``data/sessions/<sid>.json``（0600）：

- Cookie 值仍是 Flask 签名序列化器签出的 ``{"sid": ...}``，不可伪造；
- 登录时 ``session.clear()`` 会换发新的会话 ID（防会话固定）；
- 未访问超过 TTL 的会话文件在写入时顺带清理；
- 文件存储让多进程/多 worker 部署也能共享会话。
"""

from __future__ import annotations

import json
import os
import random
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from flask.sessions import SecureCookieSession, SecureCookieSessionInterface, SessionInterface

from ..paths import DATA_DIR

_SID_RE = re.compile(r"^[a-f0-9]{32}$")
# 浏览器会话（未勾选永久）与永久会话的空闲回收时间。
TRANSIENT_TTL_SECONDS = 12 * 60 * 60
PERMANENT_TTL_SECONDS = 14 * 24 * 60 * 60
_LOCK = threading.RLock()


def _store_dir() -> Path:
    return Path(os.environ.get("DVLAA_SESSION_DIR", str(DATA_DIR / "sessions")))


class ServerSideSession(SecureCookieSession):
    """带服务端会话 ID 的会话对象；清空时换发新 ID。"""

    sid: str | None = None
    loaded_sid: str | None = None
    last_seen: float = 0.0

    def clear(self) -> None:
        super().clear()
        # 登录成功后不沿用登录前的会话记录，避免会话固定。
        self.sid = None


class ServerSideSessionStore:
    """会话记录的文件存储。"""

    def path(self, sid: str) -> Path:
        return _store_dir() / f"{sid}.json"

    def load(self, sid: str) -> dict[str, Any] | None:
        if not _SID_RE.match(sid or ""):
            return None
        try:
            record = json.loads(self.path(sid).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(record, dict) or not isinstance(record.get("data"), dict):
            return None
        ttl = PERMANENT_TTL_SECONDS if record.get("permanent") else TRANSIENT_TTL_SECONDS
        if time.time() - float(record.get("last_seen", 0)) > ttl:
            self.delete(sid)
            return None
        return record

    def save(self, sid: str, data: dict[str, Any], *, permanent: bool) -> None:
        directory = _store_dir()
        directory.mkdir(parents=True, exist_ok=True)
        payload = {
            "data": data,
            "permanent": bool(permanent),
            "created_at": time.time(),
            "last_seen": time.time(),
        }
        target = self.path(sid)
        temp = target.with_name(f".{sid}.{secrets.token_hex(4)}.tmp")
        # 以 0600 创建临时文件，避免默认 umask 让会话内容在落盘与改权限之间可被同机其他用户读取。
        descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, separators=(",", ":"))
        os.replace(temp, target)
        if random.random() < 0.02:  # 写入时低概率顺带清理过期会话
            purge_expired_session_files()

    def delete(self, sid: str) -> None:
        if _SID_RE.match(sid or ""):
            try:
                self.path(sid).unlink()
            except OSError:
                pass


_store = ServerSideSessionStore()


def _records() -> list[tuple[Path, dict[str, Any]]]:
    """读取全部会话记录；损坏或过期的文件顺手删除。"""
    now = time.time()
    rows: list[tuple[Path, dict[str, Any]]] = []
    for item in _store_dir().glob("*.json"):
        try:
            record = json.loads(item.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            record = None
        if not isinstance(record, dict):
            continue
        ttl = PERMANENT_TTL_SECONDS if record.get("permanent") else TRANSIENT_TTL_SECONDS
        if now - float(record.get("last_seen", 0)) > ttl:
            try:
                item.unlink()
            except OSError:
                pass
            continue
        rows.append((item, record))
    return rows


def live_session_ids() -> set[str]:
    """返回尚未过期的服务端会话 ID。"""
    return {item.stem for item, _record in _records()}


def live_browser_session_ids() -> set[str]:
    """返回仍未过期的浏览器会话 ID（业务模块用它作为缓存键）。"""
    return {
        str((record.get("data") or {}).get("_sid"))
        for _item, record in _records()
        if isinstance(record.get("data"), dict) and record["data"].get("_sid")
    }


def purge_expired_session_files() -> int:
    """删除已过期的会话文件，返回删除数量。"""
    before = len(list(_store_dir().glob("*.json"))) if _store_dir().is_dir() else 0
    _records()
    after = len(list(_store_dir().glob("*.json"))) if _store_dir().is_dir() else 0
    return max(0, before - after)


# ── 会话级缓存清理注册表 ──────────────────────────────────
_PRUNERS: list = []
_PRUNER_LOCK = threading.RLock()


def register_session_pruner(pruner) -> None:
    """登记一个 ``pruner(live_sids)`` 回调，用于清掉已过期会话遗留的内存/磁盘状态。"""
    with _PRUNER_LOCK:
        if pruner not in _PRUNERS:
            _PRUNERS.append(pruner)


def prune_expired_sessions() -> int:
    """对所有已登记的会话级缓存执行一次清理，返回被清除的条目总数。"""
    live = live_session_ids()
    live_browser_ids = live_browser_session_ids()
    removed = 0
    with _PRUNER_LOCK:
        pruners = list(_PRUNERS)
    for pruner in pruners:
        try:
            removed += int(pruner(live, live_browser_ids) or 0)
        except Exception:  # noqa: BLE001 - 单个清理器失败不影响其他清理
            continue
    return removed


class ServerSideSessionInterface(SecureCookieSessionInterface):
    """会话接口：Cookie 仅承载签名过的会话 ID，数据保存在服务端。"""

    session_class = ServerSideSession

    def _signer(self, app):
        return super().get_signing_serializer(app)

    def _cookie_sid(self, app, request) -> str | None:
        signer = self._signer(app)
        if signer is None:
            return None
        cookie_value = request.cookies.get(app.config.get("SESSION_COOKIE_NAME", "session"))
        if not cookie_value:
            return None
        try:
            payload = signer.loads(cookie_value, max_age=int(app.permanent_session_lifetime.total_seconds()))
        except Exception:  # noqa: BLE001 - 签名或时效校验失败视为无会话
            return None
        sid = payload.get("sid") if isinstance(payload, dict) else None
        return sid if isinstance(sid, str) and _SID_RE.match(sid) else None

    def open_session(self, app, request):
        sid = self._cookie_sid(app, request)
        record = _store.load(sid) if sid else None
        if record is None:
            session = self.session_class()
            session.sid = None
            session.last_seen = 0.0
        else:
            session = self.session_class(initial=dict(record["data"]))
            session.sid = sid
            session.last_seen = float(record.get("last_seen", 0))
            session.permanent = bool(record.get("permanent"))
        session.loaded_sid = sid
        return session

    def should_set_cookie(self, app, session) -> bool:
        if session.modified:
            return True
        # 未修改但被访问的会话每 5 分钟续期一次，保证"仍在使用"的会话不被回收。
        return bool(session.accessed and session.loaded_sid and time.time() - float(session.last_seen or 0) > 300)

    def save_session(self, app, session, response):
        name = self.get_cookie_name(app)
        domain = self.get_cookie_domain(app)
        path = self.get_cookie_path(app)
        if not session:
            if session.loaded_sid:
                _store.delete(session.loaded_sid)
            if session.loaded_sid or session.accessed:
                response.delete_cookie(name, path=path, domain=domain)
            return
        if not self.should_set_cookie(app, session):
            return
        sid = session.sid or secrets.token_hex(16)
        _store.save(sid, dict(session), permanent=bool(session.permanent))
        if session.loaded_sid and session.loaded_sid != sid:
            _store.delete(session.loaded_sid)
        signer = self._signer(app)
        if signer is None:
            return
        response.set_cookie(
            name,
            signer.dumps({"sid": sid}),
            expires=self.get_expiration_time(app, session),
            httponly=self.get_cookie_httponly(app),
            secure=self.get_cookie_secure(app),
            samesite=self.get_cookie_samesite(app),
            domain=domain,
            path=path,
        )


__all__ = [
    "PERMANENT_TTL_SECONDS",
    "TRANSIENT_TTL_SECONDS",
    "ServerSideSession",
    "ServerSideSessionInterface",
    "ServerSideSessionStore",
    "live_browser_session_ids",
    "live_session_ids",
    "prune_expired_sessions",
    "purge_expired_session_files",
    "register_session_pruner",
]
