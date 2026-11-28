"""DVLAA application package.

导入本包不会加载 Flask 应用：需要应用实例时显式使用 ``from dvlaa.server import app``。
"""

from typing import Any

__all__ = ["app"]


def __getattr__(name: str) -> Any:
    if name == "app":
        from .server import app

        return app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
