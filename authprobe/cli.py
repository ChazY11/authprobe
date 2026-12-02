# -*- coding: utf-8 -*-
"""authprobe.cli —— 命令行入口

三个子命令
----------
map         执行一条流程，打印每一步的状态码与捕获到的变量
token-check 检测状态令牌是否真的被校验（核心检测）
lockout     测量锁定策略的实际阈值（需要专用测试账号）

示例
----
# 1. 先跑通流程，确认配置正确
authprobe map flow.json --var user=demo --var password=demo123

# 2. 检测令牌是否只是装饰
authprobe token-check flow.json --var user=demo --var password=demo123

# 3. 测量锁定阈值（会锁定测试账号，测完记得解锁）
authprobe lockout flow.json --var user=locktest --max-attempts 20

退出码
------
0  检测通过 / 流程正常
1  发现问题（令牌未校验 / 锁定策略弱于宣称）
2  运行错误
"""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .flow import load_flow, run_flow
from .lockout import build_verdict, probe_entry
from .token import check_token

_COLORS = {
    "critical": "\033[97;41m",
    "high": "\033[91m",
    "ok": "\033[92m",
    "warn": "\033[93m",
    "info": "\033[90m",
    "bold": "\033[1m",
    "reset": "\033[0m",
}


def _c(text: str, key: str, enabled: bool) -> str:
    if not enabled:
        return text
    return "%s%s%s" % (_COLORS.get(key, ""), text, _COLORS["reset"])


def _parse_vars(pairs) -> dict:
    out = {}
    for item in pairs or []:
        if "=" in item:
            k, v = item.split("=", 1)
            out[k.strip()] = v
    return out


# ---------------------------------------------------------------- map

def cmd_map(args) -> int:
    color = sys.stdout.isatty() and not args.no_color
    flow = load_flow(args.flow)
    variables = _parse_vars(args.var)

    print(_c("流程：%s" % flow.name, "bold", color))
    print("基础地址：%s" % flow.base_url)
    print("步骤数：%d" % len(flow.steps))
    print()

    result = run_flow(flow, variables)

    for i, step in enumerate(result.steps, 1):
        mark = _c("✓", "ok", color) if step.ok else _c("✗", "high", color)
        print("  %s [%d] %-18s HTTP %s" % (mark, i, step.name, step.status))
        for k, v in step.captured.items():
            preview = v if len(v) <= 60 else v[:57] + "..."
            print("        %s = %s" % (k, preview))
        if step.error:
            print("        " + _c(step.error, "high", color))

    print()
    if result.ok:
        print(_c("流程跑通。", "ok", color))
        if result.final_code is not None:
            print("最后一步状态码字段：%s" % result.final_code)
    else:
        print(_c("流程失败于 %s：%s" % (result.failed_step, result.error), "high", color))
        return 1

    return 0


# ---------------------------------------------------------------- token-check

def cmd_token_check(args) -> int:
    color = sys.stdout.isatty() and not args.no_color
    flow = load_flow(args.flow)
    variables = _parse_vars(args.var)

    print(_c("检测状态令牌是否被真正校验", "bold", color))
    print("流程：%s" % flow.name)
    print("说明：本检测不会尝试任何口令，凭据始终用你提供的那一组。")
    print()

    verdict = check_token(flow, variables)

    if args.format == "json":
        print(json.dumps({
            "verdict": verdict.verdict,
            "is_defect": verdict.is_defect,
            "baseline": verdict.baseline_code,
            "random_token": verdict.random_code,
            "foreign_token": verdict.foreign_code,
            "note": verdict.note,
        }, ensure_ascii=False, indent=2))
    else:
        print("  基线（全程同一令牌） : %s" % verdict.baseline_code)
        print("  随机令牌            : %s" % verdict.random_code)
        print("  异源令牌            : %s" % verdict.foreign_code)
        print()
        if verdict.verdict == "DEFECT":
            print(_c("  [存在问题] " + verdict.describe(), "critical", color))
            print()
            print("  含义：服务端接收了令牌，但没有校验它的来源。")
            print("  攻击者自行生成一个令牌即可走完整个流程，")
            print("  这类设计的防护效果为零。")
            print()
            print("  修复方向：把防自动化放到服务端——")
            print("    · 速率限制（按账号 + 按 IP 双层）")
            print("    · 服务端签发并绑定会话的令牌，而非客户端生成")
            print("    · 设备指纹与行为分析")
        elif verdict.verdict == "ENFORCED":
            print(_c("  [通过] " + verdict.describe(), "ok", color))
        else:
            print(_c("  [无法判定] " + verdict.describe(), "warn", color))

    return 1 if verdict.is_defect else (0 if verdict.verdict == "ENFORCED" else 2)


# ---------------------------------------------------------------- lockout

def cmd_lockout(args) -> int:
    color = sys.stdout.isatty() and not args.no_color
    flow = load_flow(args.flow)
    variables = _parse_vars(args.var)

    print(_c("锁定策略测量", "bold", color))
    print("流程：%s" % flow.name)
    print()
    print(_c("  注意：这会真的锁定测试账号。", "warn", color))
    print(_c("  请确认 --var user 指向的是专用测试账号，不是任何真实用户。", "warn", color))
    print(_c("  测量完成后请立即在管理后台解锁。", "warn", color))
    print()

    if not args.yes:
        print("确认后加 --yes 再运行。")
        return 2

    def attempt() -> tuple[bool, str]:
        """执行一次故意失败的登录，返回 (是否仍被接受, 响应指纹)。"""
        v = dict(variables)
        v["password"] = args.bad_password
        result = run_flow(flow, v)
        code = result.final_code or ("HTTP_%s" % (result.steps[-1].status
                                                  if result.steps else "?"))
        # 判定"是否仍被接受"：捕获到的状态码是否与预期成功码相同
        accepted = (code == args.success_code) if args.success_code else result.ok
        return accepted, code

    probe = probe_entry(args.entry or flow.base_url, attempt,
                        max_attempts=args.max_attempts,
                        interval=args.interval)

    verdict = build_verdict([probe])

    print("  " + probe.describe())
    print()
    print(verdict.describe())

    if probe.locked_at is None:
        print()
        print(_c("  [存在问题] %d 次错误口令仍未触发锁定。" % probe.attempts,
                 "critical", color))
        print("  这意味着该入口的暴力破解成本极低。")

    return 1 if probe.locked_at is None else 0


# ---------------------------------------------------------------- 入口

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="authprobe",
        description="审计登录流程的反自动化设计：状态令牌是否被校验、锁定策略的实际强度",
        epilog="本工具只做检测，不做暴力破解。所有尝试都使用调用者提供的单组凭据。",
    )
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    sub = p.add_subparsers(dest="command", required=True)

    for name, helptext, func in (
        ("map", "执行流程，打印每步状态与捕获变量", cmd_map),
        ("token-check", "检测状态令牌是否真的被校验", cmd_token_check),
        ("lockout", "测量锁定阈值（需专用测试账号）", cmd_lockout),
    ):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("flow", help="流程定义文件（JSON 或 YAML）")
        s.add_argument("--var", action="append", metavar="K=V",
                       help="流程变量，可重复。例如 --var user=demo")
        s.add_argument("--format", choices=["text", "json"], default="text")
        s.add_argument("--no-color", action="store_true")
        s.set_defaults(func=func)

        if name == "lockout":
            s.add_argument("--entry", default="", help="入口标识（仅用于显示）")
            s.add_argument("--bad-password", default="__authprobe_wrong__",
                           help="故意使用的错误口令")
            s.add_argument("--success-code", default="",
                           help="成功时的状态码值（用于判定是否已锁定）")
            s.add_argument("--max-attempts", type=int, default=20)
            s.add_argument("--interval", type=float, default=1.0)
            s.add_argument("--yes", action="store_true",
                           help="确认使用专用测试账号")

    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
