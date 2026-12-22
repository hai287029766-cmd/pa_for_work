#!/usr/bin/env python3
"""安装期知识库读权限探针：验证当前进程身份能否读取知识库目录（检测 macOS ~/Documents TCC 授权）。"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dudu_core.config import knowledge_dir, load_config


def probe_directory(target_path):
    target = Path(target_path).expanduser().absolute()
    check_dir = target
    while not check_dir.exists() and check_dir.parent != check_dir:
        check_dir = check_dir.parent

    if not check_dir.exists():
        return False, f"目标路径及上级目录不存在：{target}"
    if not check_dir.is_dir():
        return False, f"目标路径不是目录：{check_dir}"

    try:
        entries = os.listdir(check_dir)
    except PermissionError as exc:
        return (
            False,
            f"无权限读取目录 {check_dir}（{exc}）。请确认启动器（node）已获授 macOS「文件与文件夹 -> 文稿（Documents）」访问权限。",
        )
    except OSError as exc:
        return False, f"读取目录 {check_dir} 失败：{exc}"

    # 若知识库目录自身已存在，顺带尝试读取其下首个可读普通文件前 64 字节以确认文件级读权限
    if target.is_dir():
        for name in entries[:10]:
            candidate = target / name
            if candidate.is_file() and not candidate.is_symlink():
                try:
                    with candidate.open("rb") as handle:
                        handle.read(64)
                except PermissionError as exc:
                    return False, f"无权限读取知识库文件 {candidate}（{exc}）"
                except OSError:
                    pass
                break

    return True, f"知识库读权限检查通过：{check_dir}（共 {len(entries)} 项）"


def main(argv=None):
    parser = argparse.ArgumentParser(description="检查当前进程能否读取配置的知识库目录", allow_abbrev=False)
    parser.add_argument("--config", default=None, help="指定配置文件路径（默认读取 DUDU_CONFIG 或 ~/.config/dudu-core/config.json）")
    parser.add_argument("--path", default=None, help="直接指定要探测的目录路径（覆盖配置文件中的 paths.knowledge）")
    parser.add_argument("--result-file", default=None, help="可选：将探针结果 JSON 原子写入指定文件（供一次性 launchd 作业回执）")
    args = parser.parse_args(argv)

    if args.path:
        target = Path(args.path).expanduser().absolute()
    else:
        cfg = load_config(args.config)
        target = knowledge_dir(cfg)

    ok, message = probe_directory(target)
    if args.result_file:
        rf = Path(args.result_file).expanduser().absolute()
        rf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = rf.with_name(f".{rf.name}.{os.getpid()}.tmp")
        payload = {
            "ok": ok,
            "message": message,
            "target": str(target),
            "pid": os.getpid(),
            "finished_at": time.time(),
        }
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        tmp.replace(rf)
    stream = sys.stdout if ok else sys.stderr
    print(message, file=stream)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
