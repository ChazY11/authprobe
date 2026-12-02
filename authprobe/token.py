# -*- coding: utf-8 -*-
"""authprobe.token —— 状态令牌是否真的被校验

要检测的设计缺陷
----------------
很多系统用「客户端生成的令牌必须在多处保持一致」来防自动化。典型形态：

    1. 客户端生成 UUID，请求验证码时带上
    2. 请求公钥时带上同一个 UUID
    3. 提交登录时再带上同一个 UUID
    服务端发现三处不一致就返回错误

问题在于：**如果服务端只是"接收"令牌，而不校验它的来源与会话绑定，
攻击者自己生成一个 UUID 走完全程就绕过了。**

这类设计的通病是把「增加客户端复杂度」当成「增加服务端安全性」。
真正的防护应该是服务端侧的速率限制、设备指纹、行为分析，
而不是要求客户端"守规矩"。

检测方法
--------
对同一条流程跑三次，只有最后一步用的令牌不同：

    A. 基线      —— 全程用同一个真实流程生成的令牌
    B. 随机令牌  —— 最后一步换成一个随手生成的 UUID
    C. 异源令牌  —— 最后一步换成"另一次会话"A 步拿到的令牌

判定
----
比较三次最后一步的响应：

    行为 A 与 B/C 相同   → 令牌未被校验，是装饰品（DEFECT）
    行为 A 与 B/C 不同   → 令牌被校验（ENFORCED）
    三次都失败           → 无法判定（换一组正确的测试凭据重试）

注意
----
本检测**不尝试任何口令**。它只改变令牌，凭据始终用调用者提供的固定一组。
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Optional

from .flow import Flow, FlowResult, run_flow


@dataclass
class TokenVerdict:
    """令牌校验的判定结果。"""

    verdict: str                    # ENFORCED / DEFECT / INCONCLUSIVE
    baseline_code: Optional[str] = None
    random_code: Optional[str] = None
    foreign_code: Optional[str] = None
    note: str = ""
    samples: list[FlowResult] = field(default_factory=list)

    @property
    def is_defect(self) -> bool:
        return self.verdict == "DEFECT"

    def describe(self) -> str:
        if self.verdict == "DEFECT":
            return ("令牌未被校验：换用随机令牌与异源令牌，服务端返回与正常流程相同的结果"
                    "（%s / %s / %s）" % (self.baseline_code, self.random_code, self.foreign_code))
        if self.verdict == "ENFORCED":
            return ("令牌被校验：正常流程返回 %s，随机令牌返回 %s，异源令牌返回 %s"
                    % (self.baseline_code, self.random_code, self.foreign_code))
        return "无法判定：%s" % self.note


def check_token(flow: Flow, variables: Optional[dict] = None,
                sid_var: Optional[str] = None) -> TokenVerdict:
    """检测状态令牌是否被真正校验。

    参数
    ----
    flow : 流程定义。必须能跑通（否则无法做对照）。
    variables : 凭据等固定变量。**用于检测的凭据应是一组已知可用的测试账号**，
                否则三次都会因凭据错误而失败，判定不成立。
    """
    key = sid_var or flow.sid_var

    # ---- A. 基线：全程同一个令牌 ----
    sid_a = str(uuid.uuid4())
    base = run_flow(flow, variables, sid=sid_a)
    if not base.ok:
        return TokenVerdict("INCONCLUSIVE",
                            note="基线流程未跑通（失败于 %s：%s）。"
                                 "请先确认凭据与配置正确。"
                                 % (base.failed_step, base.error),
                            samples=[base])

    # ---- B. 随机令牌：最后一步换成随手生成的 UUID ----
    rand = _run_with_swapped_last_token(flow, variables, sid_a, str(uuid.uuid4()))
    if rand is None:
        return TokenVerdict("INCONCLUSIVE",
                            note="流程不足两步，无法做令牌替换对照",
                            samples=[base])

    # ---- C. 异源令牌：最后一步换成另一次会话 A 步捕获的令牌 ----
    # 做法：先完整跑一遍流程拿到 sid_b，再把它塞进本次的最后一步
    sid_b = str(uuid.uuid4())
    other = run_flow(flow, variables, sid=sid_b)
    foreign = _run_with_swapped_last_token(flow, variables, sid_a, sid_b)
    if foreign is None:
        foreign = other

    b_code = rand.final_code if rand else None
    c_code = foreign.final_code if foreign else None
    a_code = base.final_code

    samples = [base, rand, foreign]

    # ---- 判定 ----
    codes = [a_code, b_code, c_code]
    if all(c is None for c in codes):
        return TokenVerdict("INCONCLUSIVE",
                            note="流程未捕获到状态码字段。请在最后一步加 capture，"
                                 "例如 {\"code\": \"json:errcode\"}",
                            samples=samples)

    if b_code == a_code and c_code == a_code:
        return TokenVerdict("DEFECT", a_code, b_code, c_code,
                            "三种令牌得到完全相同的结果，服务端未校验令牌来源",
                            samples)
    if b_code != a_code and c_code != a_code:
        return TokenVerdict("ENFORCED", a_code, b_code, c_code,
                            "无效令牌被拒绝", samples)
    return TokenVerdict("INCONCLUSIVE", a_code, b_code, c_code,
                        "结果部分不同，可能只校验了其中一种情形（详见各次状态码）",
                        samples)


def _run_with_swapped_last_token(flow: Flow, variables: Optional[dict],
                                 flow_sid: str,
                                 last_token: str) -> Optional[FlowResult]:
    """跑流程，但最后一步的 sid 变量用 last_token。

    实现方式：把最后一步的路径/请求体里的 {sid} 手动替换成 last_token，
    而不是改 flow.sid_var（那会连前几步一起改掉）。
    """
    if len(flow.steps) < 2:
        return None

    from .flow import Step, substitute, substitute_obj

    last = flow.steps[-1]
    swapped = Step(
        name=last.name,
        method=last.method,
        # 把最后一步里所有 {sid} 固定替换成 last_token
        path=last.path.replace("{%s}" % flow.sid_var, last_token),
        json_body=_replace_in_obj(last.json_body, flow.sid_var, last_token),
        form_body=_replace_in_obj(last.form_body, flow.sid_var, last_token),
        headers=last.headers,
        capture=last.capture,
        expect_status=None,
    )

    # 构造临时流程：前 n-1 步保持原样，最后一步用替换版
    temp = Flow(
        name=flow.name,
        base_url=flow.base_url,
        steps=flow.steps[:-1] + [swapped],
        headers=flow.headers,
        sid_var=flow.sid_var,
        timeout=flow.timeout,
        insecure=flow.insecure,
    )
    return run_flow(temp, variables, sid=flow_sid)


def _replace_in_obj(obj, var: str, value: str):
    """递归把 {var} 替换成 value。"""
    if obj is None:
        return None
    if isinstance(obj, str):
        return obj.replace("{%s}" % var, value)
    if isinstance(obj, dict):
        return {k: _replace_in_obj(v, var, value) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_replace_in_obj(v, var, value) for v in obj]
    return obj


__all__ = ["TokenVerdict", "check_token"]
