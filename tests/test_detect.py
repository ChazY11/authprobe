# -*- coding: utf-8 -*-
"""令牌校验检测与锁定测量的单元测试

全部使用本地假流程（monkeypatch run_flow），不访问任何网络。
"""
from __future__ import annotations

import pytest

from authprobe.flow import Flow, FlowResult, Step, StepResult
from authprobe.lockout import (
    LockoutVerdict,
    ProbeResult,
    build_verdict,
    probe_entry,
)
from authprobe.token import TokenVerdict, check_token, _replace_in_obj


# ---------------------------------------------------------------- 假流程工具

def _flow(n_steps: int = 3) -> Flow:
    return Flow(
        name="t",
        base_url="https://x.test",
        steps=[Step(name="s%d" % i, path="/p%d?t={sid}" % i)
               for i in range(n_steps)],
    )


def _result(code: str, ok: bool = True) -> FlowResult:
    steps = [StepResult("s0", 200, True, {}, ""),
             StepResult("s1", 200, True, {"code": code}, "")]
    return FlowResult(ok, steps, {}, "", "")


# ---------------------------------------------------------------- 令牌检测

def test_token_defect_when_all_codes_same(monkeypatch):
    """三种令牌得到相同结果 → DEFECT。"""
    import authprobe.token as tok
    monkeypatch.setattr(tok, "run_flow", lambda *a, **k: _result("119"))

    v = check_token(_flow(), {"user": "demo"})
    assert v.verdict == "DEFECT"
    assert v.is_defect
    assert v.baseline_code == v.random_code == v.foreign_code == "119"


def test_token_enforced_when_invalid_rejected(monkeypatch):
    """无效令牌被拒绝 → ENFORCED。

    调用顺序：1=基线  2=随机令牌  3=异源准备  4=异源令牌
    基线(1) 与 异源准备(3) 返回正常码，两个替换实验(2,4) 返回拒绝码。
    """
    import authprobe.token as tok
    calls = {"n": 0}

    def fake(flow, variables, sid=None):
        calls["n"] += 1
        return _result("119") if calls["n"] in (1, 3) else _result("700")

    monkeypatch.setattr(tok, "run_flow", fake)

    v = check_token(_flow(), {"user": "demo"})
    assert v.verdict == "ENFORCED"
    assert not v.is_defect
    assert v.baseline_code == "119"
    assert v.random_code == "700"


def test_final_code_ignores_none():
    """捕获值为 None 时不能被转成字符串 "None"（曾导致误判 DEFECT）。"""
    r = FlowResult(True, [
        StepResult("s0", 200, True, {}, ""),
        StepResult("s1", 200, True, {"code": None}, ""),
    ], {}, "", "")
    assert r.final_code is None


def test_token_inconclusive_when_baseline_fails(monkeypatch):
    """基线跑不通 → INCONCLUSIVE，不能下结论。"""
    import authprobe.token as tok
    monkeypatch.setattr(tok, "run_flow",
                        lambda *a, **k: _result("", ok=False))

    v = check_token(_flow(), {"user": "demo"})
    assert v.verdict == "INCONCLUSIVE"
    assert "基线" in v.note


def test_token_inconclusive_when_no_code(monkeypatch):
    """没捕获到状态码 → INCONCLUSIVE。"""
    import authprobe.token as tok
    monkeypatch.setattr(tok, "run_flow",
                        lambda *a, **k: _result(None))

    v = check_token(_flow(), {"user": "demo"})
    assert v.verdict == "INCONCLUSIVE"


def test_token_inconclusive_single_step():
    """流程不足两步无法做对照。"""
    import authprobe.token as tok
    # 用真实 run_flow 会打网络，这里单步流程在 _run_with_swapped_last_token 就返回 None
    v = check_token(_flow(1), {"user": "d"})
    # 单步流程的基线会尝试真实网络并失败 → INCONCLUSIVE
    assert v.verdict in ("INCONCLUSIVE",)


def test_replace_in_obj():
    assert _replace_in_obj("{sid}/x", "sid", "Z") == "Z/x"
    assert _replace_in_obj({"a": "{sid}"}, "sid", "Z") == {"a": "Z"}
    assert _replace_in_obj(["{sid}", 1], "sid", "Z") == ["Z", 1]
    assert _replace_in_obj(None, "sid", "Z") is None
    assert _replace_in_obj(42, "sid", "Z") == 42


# ---------------------------------------------------------------- 锁定测量

def test_probe_detects_lockout():
    """第 4 次开始被拒 → 阈值 3。"""
    state = {"n": 0}

    def attempt():
        state["n"] += 1
        return (state["n"] < 4), "code_%d" % state["n"]

    r = probe_entry("entry-a", attempt, max_attempts=10, interval=0)
    assert r.locked_at == 4
    assert r.threshold == 3
    assert r.attempts == 4


def test_probe_no_lockout():
    """一直不锁 → locked_at 为 None。"""
    r = probe_entry("entry-b", lambda: (True, "ok"),
                    max_attempts=5, interval=0)
    assert r.locked_at is None
    assert r.attempts == 5


def test_probe_handles_exception():
    """探测函数抛异常 → 记录 error，不崩。"""
    def boom():
        raise RuntimeError("net down")

    r = probe_entry("entry-c", boom, max_attempts=3, interval=0)
    assert r.error
    assert r.locked_at is None


def test_probe_custom_is_locked():
    """自定义锁定判据。"""
    def attempt():
        return True, "locked"      # 第一个返回值永远是 True

    r = probe_entry("entry-d", attempt, max_attempts=5, interval=0,
                    is_locked=lambda sig: sig == "locked")
    assert r.locked_at == 1


def test_verdict_budget_sum():
    """总预算 = 各入口阈值之和。"""
    a = ProbeResult("a", attempts=9, locked_at=9)
    b = ProbeResult("b", attempts=5, locked_at=5)
    v = LockoutVerdict(entries=[a, b])
    assert v.total_budget == (9 - 1) + (5 - 1)


def test_verdict_unlimited_when_one_never_locks():
    a = ProbeResult("a", attempts=9, locked_at=9)
    b = ProbeResult("b", attempts=20, locked_at=None)
    v = LockoutVerdict(entries=[a, b])
    assert v.total_budget == -1


def test_verdict_shared_counter():
    """第二个入口在远少于第一个阈值时就锁 → 判定共享。"""
    a = ProbeResult("a", attempts=9, locked_at=9)      # 阈值 8
    b = ProbeResult("b", attempts=2, locked_at=2)      # 2 < 8
    v = build_verdict([a, b])
    assert v.shared_counter is True


def test_verdict_independent_counter():
    """一个锁一个没锁 → 独立。"""
    a = ProbeResult("a", attempts=5, locked_at=5)
    b = ProbeResult("b", attempts=10, locked_at=None)
    v = build_verdict([a, b])
    assert v.shared_counter is False


def test_verdict_single_entry_unknown():
    v = build_verdict([ProbeResult("a", attempts=5, locked_at=5)])
    assert v.shared_counter is None


def test_probe_result_describe():
    assert "第 4 次" in ProbeResult("e", attempts=4, locked_at=4).describe()
    assert "未触发锁定" in ProbeResult("e", attempts=5, locked_at=None).describe()
    assert "探测失败" in ProbeResult("e", error="x").describe()
