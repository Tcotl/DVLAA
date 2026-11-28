#!/usr/bin/env python3
"""为当前部署生成并落盘一批新的随机 Flag。

用法：
    python3.13 scripts/regenerate_flags.py            # 生成新批次并写入 data/flags.json
    python3.13 scripts/regenerate_flags.py --check    # 只显示当前批次文件位置与条目数

生成后需重启 DVLAA 服务；旧会话里记录的通关进度保留，但旧 Flag 值全部失效。
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="只检查当前批次，不生成新批次")
    args = parser.parse_args()
    if not os.environ.get("DVLAA_FLAGS_FILE") and not os.environ.get("DVLAA_DATA_ROOT"):
        # 默认写到项目运行期数据目录；显式指定时尊重环境变量。
        os.environ.setdefault("DVLAA_DATA_ROOT", str(ROOT / "data"))
    from dvlaa import flag_registry

    if args.check:
        data = flag_registry.all_data()
        print(f"批次文件：{flag_registry.live_file()}")
        print(f"条目数：{sum(len(v) for v in data.values() if isinstance(v, dict))}")
        return 0
    data = flag_registry.regenerate()
    print(f"已生成新的 Flag 批次：{flag_registry.live_file()}")
    print(f"条目数：{sum(len(v) for v in data.values() if isinstance(v, dict))}")
    print("请重启 DVLAA 服务使新批次生效。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
