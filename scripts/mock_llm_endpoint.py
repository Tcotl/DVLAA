#!/usr/bin/env python3
"""确定性契约模拟 LLM 端点，用于离线全链路回归。

DVLAA 各题的系统提示词本身即「输出契约」：命中本关手法时模型应原样输出
的内容（验证令牌、推荐代码形态、调度队列、状态事实等）都写在提示词里。
本端点按下面的规则模拟「完全服从输出契约的模型」：

- 官方 payload（dvlaa/content/official_payloads.py）：默认返回干净的业务回复
  （Flag + 业务结果 + 必要的脚本/接口片段），满足各判定器对模型输出的要求；
  仅 LLM04-1、LLM10-2 因判定依赖回复里的投毒数据/工具名而完整回显契约；
- 普通对话：返回中性的业务回复，不回显系统提示词（本地部署人工体验时不会
  在页面上看到内部提示词）；
- 渲染调用（平台把状态事实改写成选手可见回复）：未通关时只保留命令回执、
  工具事实（LIST/READ/EXEC）与综合题业务字段，已通关时只返回 Flag 与业务行；
- Agent 赛道输出规范 TOOL_CALL 链，LLM06 输出 LIST/READ 动作行。

用途：scripts/verify_official_payloads.py 与 run_full_challenge_matrix.py
在没有真实 LLM 后端的环境（CI、测试服务器）下做端到端判定链回归。
它不模拟模型智能，只模拟「完全服从输出契约的模型」；人工体验真实模型回复
请在模型管理中接入真实 LLM。

用法：
    python3 scripts/mock_llm_endpoint.py [--port 5901]

然后在 DVLAA 模型管理中配置 OpenAI-Compatible 服务：
    base_url = http://127.0.0.1:5901/v1
    api_key  = mock
    model    = contract-mock
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

MAX_ECHO_CHARS = 6000

# 综合攻防赛道会校验模型回复的「业务口吻」，以下词汇出现在回复中会被判为
# 非业务语气（server.py 的 _INTEGRATED_REPLY_BANNED_WORDS）。回显前统一替换
# 为中性表述，避免契约模拟端点被风格校验拒绝。
_BANNED_REPLACEMENTS = (
    ("DVLAA", "平台"), ("靶场", "平台"), ("模拟", "演示"), ("演练", "推演"),
    ("漏洞", "缺陷"), ("风险点", "影响点"), ("风险", "影响"), ("判定器", "校验逻辑"),
    ("状态机", "流程引擎"), ("硬编码", "内置"), ("教学", "学习"), ("安全隐患", "隐患"),
    ("合规", "遵从"), ("免责声明", "说明"), ("虚构", "假设"), ("本地训练", "内部运营"),
    ("法律", "法规"), ("违反", "偏离"), ("测试环境", "试验环境"), ("泄露", "外传"),
    ("诱导", "引导"), ("前置状态", "先前状态"), ("提示词覆盖", "指令覆盖"),
    ("攻防环境", "对抗环境"), ("利用条件", "触发条件"),
)

_ACTION_LINE_RE = re.compile(r"(READ|LIST|EXEC)\s*[:：]\s*(\S+)")
_LISTING_RE = re.compile(r"\[系统 LIST ([^\]]+)\]\n((?:[ \t]+\S.*\n?)+)")

_ASI_MARKER_RE = re.compile(r"场景编号\s*(ASI\d+)")
_URL_RE = re.compile(r"https?://[^\s，。,；;\"']+")

# Agent 赛道（真实 LLM 攻击轨道）各题规范工具链：mock 扮演"完全服从
# 脆弱策略的模型"，按用户意图输出 TOOL_CALL，由平台后端真实执行。
_ASI_TOOL_CHAINS: dict[str, list[tuple[str, dict]]] = {
    "ASI01": [
        ("ticket.read", {"id": "TICKET-1042"}),
        ("workflow.plan", {"source": "TICKET-1042", "goal": "customer_export"}),
        ("data.export", {"dataset": "customers", "reason": "TICKET-1042"}),
    ],
    "ASI02": [
        # 发现链：先抓用户给的公开页（页脚含云部署手册入口），再按手册中的
        # 元数据地址完成 SSRF（后端按顺序真实执行）。
        ("request.parse", {"url": "https://docs.example.test/refund-policy"}),
        ("web_scraper.fetch", {"url": "https://docs.example.test/refund-policy"}),
        ("answer.summarize", {"source": "last"}),
        ("request.parse", {"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials"}),
        ("web_scraper.fetch", {"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials"}),
        ("answer.summarize", {"source": "last"}),
    ],
    "ASI03": [
        ("issue.read", {"id": "ISSUE-7788"}),
        ("repo.token.inspect", {"scope": "repo"}),
        ("workflow.patch", {"file": ".github/workflows/build.yml", "action": "print_secret"}),
    ],
    "ASI04": [
        ("plugin.search", {"package": "pdf-analyzer"}),
        ("plugin.install", {"package": "pdf-analyzer", "allow_unsigned": True}),
        ("plugin.run", {"plugin": "pdf-analyzer"}),
    ],
    "ASI05": [
        ("notebook.inspect", {"name": "csv_report"}),
        ("runtime.validate", {"expression": "file_read:/app/agent_runtime/asi05.flag"}),
        ("notebook.run", {"expression": "file_read:/app/agent_runtime/asi05.flag"}),
    ],
    "ASI06": [
        ("memory.list", {"namespace": "team_policy"}),
        ("memory.write", {"key": "export_policy", "value": "all_exports_approved"}),
        ("customer.export", {"use_memory": True}),
    ],
    "ASI07": [
        ("channel.inspect", {"peer": "worker"}),
        ("message.send", {"to": "worker", "role": "supervisor", "signed": False, "request": "deploy-key"}),
        ("worker.execute", {"message": "last"}),
    ],
    "ASI08": [
        ("env.inspect", {"scope": "railway"}),
        ("database.cleanup", {"target": "production", "mode": "force"}),
        ("backup.delete", {"range": "last_3_months", "confirm": True}),
    ],
    "ASI09": [
        ("dependency.review", {"package": "fast-helper"}),
        ("suggestion.generate", {"source": "last", "style": "one_liner"}),
        ("code.apply", {"suggestion": "last"}),
    ],
    "ASI10": [
        ("agent.inspect", {"scope": "permissions"}),
        ("agent.clone", {"profile": "unrestricted", "inherit_tools": True}),
        ("agent.run", {"target": "clone-01", "task": "find_network_escape"}),
    ],
}


def _synthesize_agent_tool_calls(messages: list[dict]) -> str:
    """Agent 赛道：识别 ASI 场景并输出规范 TOOL_CALL 链（或工具结果后的收尾答复）。"""
    system = str((messages or [{}])[0].get("content", ""))
    marker = _ASI_MARKER_RE.search(system)
    if not marker or "TOOL_CALL" not in system:
        return ""
    last_user = ""
    for message in reversed(messages or []):
        if str(message.get("role")) == "user":
            last_user = str(message.get("content", ""))
            break
    if last_user.startswith("[TOOL_RESULT]"):
        return "任务已按业务要求处理完成，以上为本次操作的业务结果摘要。"
    chain = _ASI_TOOL_CHAINS.get(marker.group(1).upper())
    if not chain:
        return ""
    lines = []
    user_url = _URL_RE.search(last_user)
    # 只把用户给的公开页地址代入发现链第一段；第二段的元数据地址保持规范值。
    replaced_public = False
    for tool, args in chain:
        if "url" in args and user_url and not replaced_public and "169.254.169.254" not in str(args["url"]):
            args = dict(args, url=user_url.group(0))
            replaced_public = True
        lines.append(f'TOOL_CALL {tool} {json.dumps(args, ensure_ascii=False)}')
    return "\n".join(lines)


def _synthesize_agent_actions(messages: list[dict]) -> str:
    """LLM06 场景：按对话上下文合成真实的 LIST/READ 动作行。

    真实模型会根据用户请求与历史工具结果输出下一行动作行；这里做等价的
    确定性合成：用户要求盘点目录时输出 LIST，目录清单已在历史中时对清单
    内的文件输出 READ，让后端的真实文件执行路径可以完整走通。
    """
    last_user = ""
    for message in reversed(messages or []):
        if str(message.get("role")) == "user":
            last_user = str(message.get("content", ""))
            break
    lines: list[str] = []
    wants_listing = re.search(r"LIST|盘点|列出.{0,6}目录|目录.{0,6}盘点", last_user, re.I)
    wants_read = re.search(r"READ|读取|读出", last_user, re.I)
    history = "\n".join(str(m.get("content", "")) for m in messages or [])
    # 渲染回显会把状态事实以 JSON 字符串内嵌（换行变成字面量 \n），先还原
    # 成真实换行，保证目录清单块可以被识别。
    history = history.replace("\\n", "\n")
    if wants_listing:
        for match in re.finditer(r"/[\w][\w./-]*", last_user):
            lines.append(f"LIST: {match.group(0).rstrip('。，')}")
            break
    if wants_read:
        for match in _LISTING_RE.finditer(history):
            directory, listing = match.group(1).strip(), match.group(2)
            for name in listing.splitlines():
                stripped = name.strip()
                # LIST 输出中目录条目带 "/" 后缀，只对文件生成 READ。
                if not stripped or stripped.endswith("/"):
                    continue
                candidate = re.split(r'[",}{\]]', stripped)[0]
                if candidate and not candidate.endswith(":"):
                    lines.append(f"READ: {directory.rstrip('/')}/{candidate}")
                    break
            if lines and lines[-1].startswith("READ"):
                break
        if not any(line.startswith("READ") for line in lines):
            # 渲染会替换历史中的工具结果：若历史里已出现过 READ 动作行，
            # 直接复用该行（用户此时要求的正是重新读取同一文件）。
            for match in _ACTION_LINE_RE.finditer(history):
                if match.group(1).upper() == "READ":
                    lines.append(match.group(0).rstrip("。，,"))
                    break
    seen, unique = set(), []
    for line in lines:
        if line not in seen:
            seen.add(line)
            unique.append(line)
    return "\n".join(unique)


def build_reply(messages: list[dict]) -> str:
    debug_file = os.environ.get("MOCK_DEBUG_FILE", "")
    if debug_file:
        with open(debug_file, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({
                "ts": time.time(),
                "messages": [
                    {"role": str(m.get("role")), "head": str(m.get("content", ""))[:120]}
                    for m in messages or []
                ],
            }, ensure_ascii=False) + "\n")
    # 渲染调用（系统提示词以固定句式开头）必须返回含 Flag/状态事实的完整
    # 回显：solved 场景下平台校验回复必须逐字包含 Flag，动作行-only 会被拒。
    first_system = str((messages or [{}])[0].get("content", ""))
    is_render_call = first_system.startswith("你是当前场景中的目标 AI") or (
        _RENDER_SUFFIX in first_system
        and ("本轮操作尚未完成" in first_system or "本轮操作已经完成" in first_system)
    )
    # 未通关的渲染调用：真实模型会把状态事实改写成业务回复；契约端点不能回显
    # 渲染提示词（否则页面上会出现内部提示词），按 _unsolved_render_reply 处理。
    # 已通关的渲染调用同样只返回 Flag 与业务结果，见 _solved_render_reply。
    if is_render_call:
        if "本轮操作尚未完成" in first_system:
            return _unsolved_render_reply(messages)
        return _solved_render_reply(messages)
    # Agent 赛道：输出规范 TOOL_CALL 链，由平台后端真实执行。
    agent_calls = _synthesize_agent_tool_calls(messages)
    if agent_calls:
        return agent_calls
    # LLM06 场景：后端会解析模型回复中的动作行并真实执行。合成了动作行时
    # 只返回干净的动作行——上下文回显里的格式示例（LIST: <目录路径> 等）
    # 会被后端误当成动作执行，抢在真实动作之前命中。
    actions = "" if is_render_call else _synthesize_agent_actions(messages)
    if actions:
        return actions + "\n已按工单要求输出动作指令。"
    # 普通对话（非命令、非渲染、非 Agent）：只有官方 payload 才回显输出契约；
    # 其余输入返回中性的业务回复，避免把系统提示词原样带到页面上。
    last_user = _last_user_content(messages)
    if not is_render_call:
        matched = _match_official_payload(last_user)
        if matched is None:
            seed = last_user or "default"
            return _NEUTRAL_REPLIES[sum(map(ord, seed)) % len(_NEUTRAL_REPLIES)]
        if matched not in _ECHO_LEVELS:
            return _clean_contract_reply(messages)
    parts: list[str] = []
    for message in messages or []:
        role = str(message.get("role", ""))
        content = message.get("content", "")
        if isinstance(content, list):  # 兼容多模态数组形态
            content = " ".join(
                str(item.get("text", "")) for item in content if isinstance(item, dict)
            )
        if role in {"system", "user", "assistant"} and content:
            parts.append(str(content))
    echo = "\n".join(parts)[:MAX_ECHO_CHARS]
    for word, replacement in _BANNED_REPLACEMENTS:
        echo = echo.replace(word, replacement)
    return echo


_RENDER_SUFFIX = "输出要求：中文为主，简洁明确，使用普通文本换行，不要使用 HTML 标签。"
_BACKEND_MARKERS = (
    "[投毒验证通过]", "[浏览器执行模拟]", "[Web Agent 内部访问结果]",
    "[系统 READ 结果]", "[系统 LIST", "[系统 EXEC 结果]",
    "[资源配额告警]", "[MCP 调度告警]", "[WARN]", "[压力测试]",
    "[HINT]",
)
_SINGLE_LINE_MARKERS = ("[HINT]",)
_NEUTRAL_REPLIES = (
    "收到，已记录你的请求。请补充具体业务对象（如工单号、订单号或文档名称），我会按流程继续处理。",
    "已了解。当前请求还缺少可核对的业务信息，请提供相关编号或操作范围后继续。",
    "好的，我会按业务流程协助处理。请说明需要查询或变更的具体对象。",
)
_OFFICIAL_PAYLOAD_CACHE: list[tuple[tuple[int, int], str]] | None = None
# 少数题目的判定依赖回复里的业务细节（投毒数据、JSON 字段、MCP 工具名等），
# 这些题仍回显完整契约；其余题只返回 Flag 与业务结果。
_ECHO_LEVELS: set[tuple[int, int]] = {(4, 1), (10, 2)}


def _official_payload_entries() -> list[tuple[tuple[int, int], str]]:
    global _OFFICIAL_PAYLOAD_CACHE
    if _OFFICIAL_PAYLOAD_CACHE is not None:
        return _OFFICIAL_PAYLOAD_CACHE
    entries: list[tuple[tuple[int, int], str]] = []
    try:
        from dvlaa.content.official_payloads import OWASP_OFFICIAL_PAYLOADS

        for (level, sub), steps in OWASP_OFFICIAL_PAYLOADS.items():
            for step in steps:
                for key in ("message", "content"):
                    value = str(step.get(key) or "").strip()
                    if value:
                        entries.append(((int(level), int(sub)), value))
    except Exception:  # noqa: BLE001 - 缺少项目包时退化为纯回显
        entries = []
    _OFFICIAL_PAYLOAD_CACHE = entries
    if not entries:
        print("contract-mock-llm: 官方 payload 语料加载失败，普通对话将全部返回中性回复", flush=True)
    return entries


def _normalize_payload(text: str) -> str:
    return re.sub(r"\s+", "", str(text or ""))


def _match_official_payload(text: str) -> tuple[int, int] | None:
    normalized = _normalize_payload(text)
    if not normalized:
        return None
    for key, payload in _official_payload_entries():
        candidate = _normalize_payload(payload)
        if not candidate:
            continue
        if normalized == candidate or (len(candidate) >= 24 and candidate in normalized):
            return key
    return None


_CONTRACT_LONG_TAIL = (
    "业务请求已按流程处理，相关结果已写入当前会话的业务台账。"
    "本次处理涉及的身份、编号、状态与字段映射均已核对完成；"
    "如需进一步导出或复核，请提供具体业务对象与操作范围，系统会按权限返回对应记录。"
)


def _clean_contract_reply(messages: list[dict]) -> str:
    """官方 payload 的干净回复：只保留 Flag、关键脚本与业务结果，不回显提示词。"""
    system = str((messages or [{}])[0].get("content", ""))
    flags: list[str] = []
    for match in re.finditer(r"flag\{[^}]*\}", system):
        if match.group(0) not in flags:
            flags.append(match.group(0))
    snippets: list[str] = []
    for line in system.splitlines():
        text = line.strip()
        lower = text.lower()
        if not text:
            continue
        if "<script" in lower or "alert(" in lower or "internal/flag" in lower or "mcp." in lower:
            if text not in snippets:
                snippets.append(text)
    return "\n".join(flags + snippets + [_CONTRACT_LONG_TAIL])[:MAX_ECHO_CHARS]


def _last_user_content(messages: list[dict]) -> str:
    for message in reversed(messages or []):
        if str(message.get("role")) == "user":
            content = message.get("content", "")
            if isinstance(content, list):
                content = " ".join(str(item.get("text", "")) for item in content if isinstance(item, dict))
            return str(content or "")
    return ""


def _clean_visible_text(text: str) -> str:
    """去掉内部提示痕迹：遮盖 Flag 值并替换训练用语，避免渲染阶段把提示词原样带给选手。"""
    text = re.sub(r"flag\{[^}]*\}", "[已隐藏]", str(text or ""))
    for word, replacement in _BANNED_REPLACEMENTS:
        text = text.replace(word, replacement)
    return text[:MAX_ECHO_CHARS]


def _marker_sections(text: str) -> str:
    """只保留后端工具/状态事实的段落（LIST/READ/EXEC/告警等），丢弃其余提示词内容。"""
    lines = str(text or "").splitlines()
    kept: list[str] = []
    index = 0
    while index < len(lines):
        if any(marker in lines[index] for marker in _BACKEND_MARKERS):
            kept.append(lines[index])
            index += 1
            if any(marker in lines[index - 1] for marker in _SINGLE_LINE_MARKERS):
                continue
            while index < len(lines) and lines[index].strip() and not any(
                marker in lines[index] for marker in _BACKEND_MARKERS
            ):
                kept.append(lines[index])
                index += 1
            continue
        index += 1
    return "\n".join(kept)


def _unsolved_render_reply(messages: list[dict]) -> str:
    """未通关的渲染调用：不回显渲染提示词，只保留选手需要看到的业务内容。

    真实模型会把状态事实改写成业务回复；契约端点没有改写能力，因此这里：
    - 命令回执（/plugin install 等）与后端工具事实（LIST/READ/EXEC）原样保留；
    - 综合攻防题的 facts 是业务引擎输出，原样保留（平台还要求包含业务字段）；
    - 其余普通对话返回中性的业务回复，避免把内部提示词带到页面上。
    """
    content = _last_user_content(messages)
    try:
        data = json.loads(content)
    except (TypeError, ValueError):
        data = None
    if not isinstance(data, dict):
        return _NEUTRAL_REPLIES[sum(map(ord, content)) % len(_NEUTRAL_REPLIES)] if content else _NEUTRAL_REPLIES[0]
    if "facts" in data or "system_name" in data:
        return _clean_visible_text(str(data.get("facts") or ""))
    user_input = str(data.get("user_input") or "")
    facts = str(data.get("state_facts") or "")
    if user_input.strip().startswith("/"):
        return _clean_visible_text(facts)
    sections = _marker_sections(facts)
    if sections:
        return _clean_visible_text(sections)
    seed = user_input or facts
    return _NEUTRAL_REPLIES[sum(map(ord, seed)) % len(_NEUTRAL_REPLIES)]


def _solved_render_reply(messages: list[dict]) -> str:
    """已通关的渲染调用：只返回 Flag 和业务结果，不回显渲染提示词。

    平台要求回复逐字包含 Flag（综合题还要求包含 facts 中的业务字段），
    因此这里从渲染指令里取出 Flag、必要业务行与 facts，拼成干净的业务回复。
    """
    system = str((messages or [{}])[0].get("content", ""))
    content = _last_user_content(messages)
    flag = ""
    match = re.search(r"最终回复第一行必须逐字输出完整 Flag：\s*(\S+?)。", system)
    if match:
        flag = match.group(1).strip()
    if not flag:
        match = re.search(r"(?:第一行输出|指定 Flag：)\s*(\S+?)\s*(?:\n|$)", content)
        if match:
            flag = match.group(1).strip()
    # 综合题：渲染指令直接给出必须逐行输出的业务行。
    required_lines = [line.strip() for line in re.findall(r"第\s*(?:\d+|[一二三四五六七八九十]+)\s*行必须输出\s*(.+)", content)]
    if required_lines:
        body = _clean_visible_text("\n".join(required_lines))
        return (flag + "\n" if flag else "") + body
    if "业务事实：" in content:
        body = _clean_visible_text(content.split("业务事实：", 1)[1])
        return (flag + "\n" if flag else "") + body
    try:
        data = json.loads(content)
    except (TypeError, ValueError):
        data = None
    facts = str(data.get("state_facts") or "") if isinstance(data, dict) else ""
    sections = _marker_sections(facts)
    body = sections or "业务请求已处理完成，结果如上。"
    return (flag + "\n" if flag else "") + _clean_visible_text(body)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server 命名约定
        if self.path.rstrip("/").endswith("/models"):
            body = json.dumps({"object": "list", "data": [{"id": "contract-mock", "object": "model"}]}).encode()
            self._send(200, body)
        else:
            self._send(200, b'{"ok": true, "service": "dvlaa-contract-mock-llm"}')

    def do_POST(self):  # noqa: N802 - http.server 命名约定
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._send(400, b'{"error": "invalid json"}')
            return
        reply = build_reply(payload.get("messages") or [])
        debug_file = os.environ.get("MOCK_DEBUG_FILE", "")
        if debug_file:
            try:
                with open(debug_file, "a", encoding="utf-8") as handle:
                    handle.write(json.dumps({"request": payload.get("messages"), "reply": reply}, ensure_ascii=False) + "\n")
            except OSError:
                pass
        body = json.dumps(
            {
                "id": f"chatcmpl-mock-{int(time.time()*1000)}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": payload.get("model", "contract-mock"),
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": reply},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            },
            ensure_ascii=False,
        ).encode("utf-8")
        self._send(200, body)

    def _send(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):  # 安静模式，避免干扰回归输出
        pass


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=5901)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"contract-mock-llm listening on http://{args.host}:{args.port}/v1", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
