"""AWDP 模拟目标皮肤共享工具。"""

from __future__ import annotations

import html
import json
from typing import Any


def esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def js_str(value: Any) -> str:
    """生成可直接内联进 <script> 的 JavaScript 字符串字面量。

    JSON 编码后再转义 < > & 与行分隔符，路径中即使出现引号、反斜杠或 </script>
    也不会改变脚本结构。
    """
    text = json.dumps(str(value), ensure_ascii=True)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def action_js(base_path: str) -> str:
    """各皮肤共用的动作调用与结果渲染脚本（fetch 包装 + HTML 转义）。"""
    return """
async function callAction(name, body, onOk) {
  const r = await fetch(%BASE% + '/api/action/' + encodeURIComponent(name), {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body || {})
  });
  const data = await r.json();
  const result = data.result || data;
  if (onOk) onOk(result, r.status);
  return {result, status: r.status, target: data.target};
}
function esc(t) {
  return String(t ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}
""".replace("%BASE%", js_str(base_path))
