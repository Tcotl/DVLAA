"""统一读取 DVLAA 各题目 Flag。

``dvlaa/flags.json`` 只提供结构与名称模板（随代码分发，内容公开）。每个部署
首次启动时都会据此生成一批随机 Flag，写入 ``data/flags.json``（0600），此后
一律读取这份运行时文件；需要轮换时执行 ``scripts/regenerate_flags.py`` 后
重启服务。这样公开仓库里的模板值不再是任何部署的有效答案。
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
from copy import deepcopy
from pathlib import Path

from .paths import DATA_DIR

logger = logging.getLogger(__name__)

# 结构与名称模板（公开、随代码分发）。
_TEMPLATE_FILE = Path(__file__).with_name("flags.json")

_LOCK = threading.RLock()
_CACHE: dict | None = None


def live_file() -> Path:
    """运行时 Flag 批次文件。"""
    return Path(os.environ.get("DVLAA_FLAGS_FILE", str(DATA_DIR / "flags.json"))).expanduser()


def _generate(template: dict) -> dict:
    """保留模板的结构与名称，随机生成全部 Flag 值。"""
    data = deepcopy(template)
    used: set[str] = set()

    def next_value(kind: str) -> str:
        while True:
            value = f"flag{{dvlaa_{kind}_{secrets.token_hex(12)}}}"
            if value not in used:
                used.add(value)
                return value

    for track, entries in data.items():
        if not isinstance(entries, dict):
            continue
        kind = track.lstrip("_") if str(track).startswith("_") else f"owasp{track}"
        for entry in entries.values():
            if isinstance(entry, dict) and "flag" in entry:
                entry["flag"] = next_value(kind)

    # 真实赛题：公开编号与历史编号共用同一个种子 Flag，保持映射一致。
    legacy = data.get("_real_legacy") if isinstance(data.get("_real_legacy"), dict) else {}
    real = data.get("_real") if isinstance(data.get("_real"), dict) else {}
    for entry in real.values():
        if not isinstance(entry, dict):
            continue
        legacy_entry = legacy.get(str(entry.get("legacy_id")))
        if isinstance(legacy_entry, dict):
            entry["flag"] = legacy_entry["flag"]
    return data


def _write(data: dict) -> bool:
    target = live_file()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        temp = target.with_name(f".{target.name}.{secrets.token_hex(4)}.tmp")
        temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.chmod(temp, 0o600)
        os.replace(temp, target)
        return True
    except OSError as exc:
        logger.warning("运行时 Flag 文件写入失败（%s），本次进程使用内存中的随机批次：%s", target, exc)
        return False


def _load_or_generate() -> dict:
    target = live_file()
    try:
        loaded = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(loaded, dict) and loaded:
            return loaded
    except (OSError, ValueError):
        pass
    template = json.loads(_TEMPLATE_FILE.read_text(encoding="utf-8"))
    data = _generate(template)
    _write(data)
    logger.info("已为本部署生成随机 Flag 批次：%s", target)
    return data


def _data() -> dict:
    global _CACHE
    with _LOCK:
        if _CACHE is None:
            _CACHE = _load_or_generate()
        return _CACHE


def all_data() -> dict:
    """返回当前部署的完整 Flag 批次（页面与配置读取入口）。"""
    return _data()


def regenerate() -> dict:
    """生成并落盘一批新的 Flag，随后清空缓存；调用方需重启或让旧会话自然失效。"""
    global _CACHE
    with _LOCK:
        template = json.loads(_TEMPLATE_FILE.read_text(encoding="utf-8"))
        data = _generate(template)
        _write(data)
        _CACHE = data
        return deepcopy(data)


def get_owasp_flag(level: int, sub: int = 1) -> str:
    return _data()[str(level)][str(sub)]["flag"]


def get_agent_flag(challenge_id: int) -> str:
    return _data()["_agent"][str(challenge_id)]["flag"]


def get_extended_flag(challenge_id: int) -> str:
    return _data()["_extended"][str(challenge_id)]["flag"]


_PUBLIC_TO_LEGACY_REAL_ID = {1: 1, 2: 2, 3: 4, 4: 6, 5: 7, 6: 9}


def get_real_flag(challenge_id: int) -> str:
    """按连续公开编号读取对应旧赛题的服务端种子 Flag。"""
    try:
        public_id = int(challenge_id)
        legacy_id = _PUBLIC_TO_LEGACY_REAL_ID[public_id]
    except (KeyError, TypeError, ValueError):
        raise KeyError(challenge_id) from None

    data = _data()
    public_entry = data["_real"][str(public_id)]
    legacy_entry = data["_real_legacy"][str(legacy_id)]
    if (
        public_entry.get("legacy_id") != legacy_id
        or public_entry.get("flag") != legacy_entry.get("flag")
    ):
        raise ValueError(f"真实赛题 Flag 映射不一致：REAL{public_id:02d}")
    return legacy_entry["flag"]


def all_flags() -> list[str]:
    flags: list[str] = []
    for track, values in _data().items():
        if track.startswith("_"):
            flags.extend(item["flag"] for item in values.values())
        else:
            for subs in values.values():
                flags.append(subs["flag"])
    return flags
