# -*- coding: utf-8 -*-
"""authprobe.lockout —— 锁定策略的实际测量

要回答的问题
------------
系统文档说"连续 10 次失败锁定账号"。这句话通常有三个隐藏前提：

    1. 计数器是按「账号」算的，还是按「账号 + 入口」算的？
    2. 多个认证入口（不同的 URL、端口、协议）共用同一个计数器吗？
    3. 锁定是按失败次数，还是按时间窗口？

**如果计数器不共享，实际可尝试次数是各入口额度之和，而不是宣称的那个数。**

举例：某系统有 3 个部署实例，各自独立计数 8 次，
另有一个 XMPP 端口用同一套账号但完全不限次数——
文档写"8 次锁定"，实际预算是 3×8 + 无限。

检测方法
--------
对每个入口，用**一个专用的测试账号**，故意提交错误口令，
记录第几次开始出现锁定响应。

**这会真的锁定该账号**，所以：

    * 必须使用专用的测试账号，不能是任何真实用户
    * 检测后立即在管理后台解锁
    * 每个入口只测到"首次出现锁定"为止，不继续尝试

判定输出
--------
每个入口的：锁定阈值、锁定响应特征、是否影响其他入口
最终给出：实际总预算 vs 宣称预算
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Optional

MAX_ATTEMPTS_DEFAULT = 30          # 单个入口最多测这么多次，防止把自己锁死太久
DEFAULT_INTERVAL = 1.0             # 每次尝试之间的间隔秒数


@dataclass
class ProbeResult:
    """单个入口的探测结果。"""

    entry: str
    attempts: int = 0                     # 实际发出了多少次
    locked_at: Optional[int] = None       # 第几次开始锁定（None 表示没测到锁定）
    lock_signature: str = ""              # 锁定时的响应特征
    error: str = ""

    @property
    def threshold(self) -> Optional[int]:
        """锁定阈值 = 锁定发生前的成功尝试次数。"""
        if self.locked_at is None:
            return None
        return self.locked_at - 1

    def describe(self) -> str:
        if self.error:
            return "%s：探测失败（%s）" % (self.entry, self.error)
        if self.locked_at is None:
            return "%s：%d 次内未触发锁定（可能阈值更高，或该入口不限次数）" % (
                self.entry, self.attempts)
        return "%s：第 %d 次触发锁定，阈值约 %d 次" % (
            self.entry, self.locked_at, self.threshold)


@dataclass
class LockoutVerdict:
    """整体判定。"""

    entries: list[ProbeResult] = field(default_factory=list)
    shared_counter: Optional[bool] = None   # 计数器是否跨入口共享

    @property
    def total_budget(self) -> int:
        """实际总预算：各入口阈值之和。未测到锁定的入口视为无限。"""
        total = 0
        for e in self.entries:
            if e.error:
                continue
            if e.locked_at is None:
                return -1            # 有一个不限次数就是无限
            total += e.threshold or 0
        return total

    def describe(self) -> str:
        lines = ["各入口实测："]
        for e in self.entries:
            lines.append("  " + e.describe())

        lines.append("")
        if self.total_budget == -1:
            lines.append("实际总预算：**无上限**（至少一个入口未触发锁定）")
        else:
            lines.append("实际总预算：约 %d 次（各入口之和）" % self.total_budget)

        if self.shared_counter is True:
            lines.append("计数器：**跨入口共享**（在一个入口锁定后，其他入口同时被锁）")
        elif self.shared_counter is False:
            lines.append("计数器：**各入口独立**（一个入口锁定不影响其他入口）")
        else:
            lines.append("计数器：未判定（需要至少两个入口都测到锁定）")

        return "\n".join(lines)


def probe_entry(entry: str,
                attempt: Callable[[], tuple[bool, str]],
                max_attempts: int = MAX_ATTEMPTS_DEFAULT,
                interval: float = DEFAULT_INTERVAL,
                is_locked: Optional[Callable[[str], bool]] = None) -> ProbeResult:
    """探测单个入口的锁定阈值。

    参数
    ----
    entry : 入口标识，例如 "https://host:9000/login" 或 "xmpp://host:5222"
    attempt : 无参可调用，执行一次失败尝试，返回 (是否仍被接受, 响应特征字符串)
              "是否仍被接受" 为 False 表示出现了锁定/拒绝
    is_locked : 可选，判断响应特征是否算"已锁定"。
                不传则用 attempt 返回的第一个布尔值。
    """
    result = ProbeResult(entry=entry)

    for i in range(1, max_attempts + 1):
        try:
            accepted, signature = attempt()
        except Exception as exc:
            result.error = "%s: %s" % (type(exc).__name__, exc)
            result.attempts = i - 1
            return result

        result.attempts = i

        locked = (not accepted) if is_locked is None else is_locked(signature)
        if locked:
            result.locked_at = i
            result.lock_signature = signature
            return result

        if i < max_attempts and interval > 0:
            time.sleep(interval)

    return result


def build_verdict(entries: list[ProbeResult]) -> LockoutVerdict:
    """根据各入口结果判定计数器是否共享。"""
    verdict = LockoutVerdict(entries=entries)

    locked = [e for e in entries if e.locked_at is not None and not e.error]
    if len(locked) >= 2:
        # 第二个入口的阈值明显低于第一个 → 说明它已被前一个入口的尝试消耗了额度
        first, second = locked[0], locked[1]
        if second.locked_at is not None and first.threshold is not None:
            # 若第二个入口在远少于其独立阈值时就锁了，判定共享
            verdict.shared_counter = second.locked_at < first.threshold
        else:
            verdict.shared_counter = None
    elif len(locked) == 1 and len([e for e in entries if not e.error]) >= 2:
        # 一个锁了一个没锁 → 独立
        verdict.shared_counter = False

    return verdict


__all__ = [
    "ProbeResult", "LockoutVerdict", "probe_entry", "build_verdict",
    "MAX_ATTEMPTS_DEFAULT", "DEFAULT_INTERVAL",
]
