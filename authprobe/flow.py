# -*- coding: utf-8 -*-
"""authprobe.flow —— 多步认证流程的定义与执行

设计意图
--------
把"取验证码 → 取密钥 → 提交登录"这类多步握手抽象成可配置的流程，
从而不必为任何一个具体产品写死代码。

流程用一个 dict 描述，或用 YAML/JSON 文件加载。

示例
----
{
  "name": "示例登录流程",
  "base_url": "https://app.example.com",
  "steps": [
    {
      "name": "captcha",
      "method": "GET",
      "path": "/api/captcha?token={sid}",
      "capture": {"sid": "text"}
    },
    {
      "name": "key",
      "method": "GET",
      "path": "/api/key?token={sid}",
      "capture": {"pubkey": "json:publicKey"}
    },
    {
      "name": "login",
      "method": "POST",
      "path": "/api/login",
      "json": {"user": "{user}", "pass": "{password}", "token": "{sid}"},
      "capture": {"code": "json:errcode"}
    }
  ]
}

变量
----
流程中 `{name}` 会被替换为：
  * 内置变量：{sid}（本次流程的会话标识，见下）
  * 前序步骤 capture 的变量
  * 命令行传入的变量（user / password 等）
"""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

from .http import Response, get, post

_VAR_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")


# ---------------------------------------------------------------- 数据结构

@dataclass
class Step:
    """流程中的一步。"""

    name: str
    method: str = "GET"
    path: str = ""
    json_body: Optional[dict] = None
    form_body: Optional[dict] = None
    headers: dict = field(default_factory=dict)
    capture: dict = field(default_factory=dict)
    # 判定这一步是否"成功"：不填则只看 HTTP 2xx
    expect_status: Optional[int] = None


@dataclass
class Flow:
    """一个完整的多步认证流程。"""

    name: str
    base_url: str
    steps: list[Step]
    headers: dict = field(default_factory=dict)
    # 会话标识变量名。默认 "sid"，取值为本次运行生成的 UUID。
    # 之所以做成变量而不是内置常量，是为了让 token-check 能换掉它做对照实验。
    sid_var: str = "sid"
    timeout: float = 15.0
    insecure: bool = False


@dataclass
class StepResult:
    """一步的执行结果。"""

    name: str
    status: Optional[int]
    ok: bool
    captured: dict
    body_preview: str
    error: str = ""


@dataclass
class FlowResult:
    """整条流程的执行结果。"""

    ok: bool
    steps: list[StepResult]
    variables: dict
    failed_step: str = ""
    error: str = ""

    @property
    def final_code(self) -> Optional[str]:
        """最后一步捕获到的状态码字段（若流程定义了 capture）。

        注意：捕获值可能是 None（字段存在但提取失败）。
        必须跳过 None，否则 str(None) 会得到字符串 "None"，
        在对照实验里三个 "None" 相等，会被误判成"令牌未校验"。
        """
        if not self.steps:
            return None
        last = self.steps[-1]
        for key in ("code", "errcode", "status", "ret"):
            value = last.captured.get(key)
            if value is not None:
                return str(value)
        return None


# ---------------------------------------------------------------- 解析

def parse_flow(data: dict) -> Flow:
    """从 dict 构造 Flow。"""
    steps = []
    for raw in data.get("steps", []):
        steps.append(Step(
            name=raw.get("name", "step%d" % len(steps)),
            method=raw.get("method", "GET").upper(),
            path=raw.get("path", ""),
            json_body=raw.get("json"),
            form_body=raw.get("form"),
            headers=raw.get("headers") or {},
            capture=raw.get("capture") or {},
            expect_status=raw.get("expect_status"),
        ))
    return Flow(
        name=data.get("name", "unnamed"),
        base_url=data.get("base_url", "").rstrip("/"),
        steps=steps,
        headers=data.get("headers") or {},
        sid_var=data.get("sid_var", "sid"),
        timeout=data.get("timeout", 15.0),
        insecure=data.get("insecure", False),
    )


def load_flow(path: str) -> Flow:
    """从 JSON 或 YAML 文件加载流程定义。"""
    with open(path, encoding="utf-8-sig") as f:
        text = f.read()
    if path.lower().endswith((".yaml", ".yml")):
        try:
            import yaml  # type: ignore
        except ImportError:
            raise SystemExit("读取 YAML 需要安装 PyYAML：pip install pyyaml")
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    return parse_flow(data)


# ---------------------------------------------------------------- 变量替换

def substitute(template: str, variables: dict) -> str:
    """把 {name} 替换成变量值。未定义的变量原样保留，方便定位配置错误。"""
    def repl(match: re.Match) -> str:
        key = match.group(1)
        value = variables.get(key)
        return str(value) if value is not None else match.group(0)

    return _VAR_RE.sub(repl, template)


def substitute_obj(obj: Any, variables: dict) -> Any:
    """递归替换 dict / list / str 里的变量。"""
    if isinstance(obj, str):
        return substitute(obj, variables)
    if isinstance(obj, dict):
        return {k: substitute_obj(v, variables) for k, v in obj.items()}
    if isinstance(obj, list):
        return [substitute_obj(v, variables) for v in obj]
    return obj


# ---------------------------------------------------------------- 提取

def extract(body: str, spec: str) -> Optional[str]:
    """按 spec 从响应体里提取一个值。

    spec 语法
    ---------
    "text"              整段响应体
    "json"              整个 JSON 序列化成字符串
    "json:path.to.field"  取 JSON 点分路径（支持 a.b[0].c）
    "header:Name"       取响应头
    "regex:pattern"     正则第一个分组或整体
    """
    if not spec:
        return None

    kind, _, arg = spec.partition(":")
    kind = kind.strip().lower()

    if kind == "text":
        return body

    if kind == "json":
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            return None
        if not arg:
            return json.dumps(data, ensure_ascii=False)
        return _json_path(data, arg)

    if kind == "regex":
        try:
            m = re.search(arg, body)
        except re.error:
            return None
        if not m:
            return None
        return m.group(1) if m.groups() else m.group(0)

    return None


def _json_path(data: Any, path: str) -> Optional[str]:
    """按 a.b[0].c 的形式取值。"""
    cur = data
    for part in re.split(r"\.|\[(\d+)\]", path):
        if part is None or part == "":
            continue
        if part.isdigit():
            if not isinstance(cur, (list, tuple)):
                return None
            idx = int(part)
            if idx >= len(cur):
                return None
            cur = cur[idx]
        else:
            if not isinstance(cur, dict):
                return None
            cur = cur.get(part)
        if cur is None:
            return None
    if cur is None:
        return None
    return cur if isinstance(cur, str) else json.dumps(cur, ensure_ascii=False)


# ---------------------------------------------------------------- 执行

def run_flow(flow: Flow, variables: Optional[dict] = None,
             sid: Optional[str] = None) -> FlowResult:
    """执行一条流程。

    参数
    ----
    flow : 流程定义
    variables : 初始变量（user / password 等）
    sid : 会话标识。不传则本次运行生成一个新 UUID。
          传入固定值可用于对照实验（见 token.py）。
    """
    vars: dict = dict(variables or {})
    vars.setdefault(flow.sid_var, sid or str(uuid.uuid4()))

    results: list[StepResult] = []

    for step in flow.steps:
        url = flow.base_url + substitute(step.path, vars)
        headers = dict(flow.headers)
        headers.update(substitute_obj(step.headers, vars))

        json_body = substitute_obj(step.json_body, vars) if step.json_body else None
        form_body = substitute_obj(step.form_body, vars) if step.form_body else None

        if step.method == "GET":
            resp = get(url, headers=headers, timeout=flow.timeout,
                       insecure=flow.insecure)
        elif step.method == "POST":
            resp = post(url, json_body=json_body, form_body=form_body,
                        headers=headers, timeout=flow.timeout,
                        insecure=flow.insecure)
        else:
            return FlowResult(False, results, vars, step.name,
                              "不支持的 method: %s" % step.method)

        if not resp.ok:
            results.append(StepResult(step.name, resp.status, False, {},
                                      resp.body[:200], resp.error))
            return FlowResult(False, results, vars, step.name,
                              "步骤 %s 失败: %s" % (step.name, resp.error))

        captured = {}
        for var_name, spec in step.capture.items():
            value = extract(resp.body, spec)
            if value is not None:
                captured[var_name] = value
        vars.update(captured)

        step_ok = True
        if step.expect_status is not None and resp.status != step.expect_status:
            step_ok = False

        results.append(StepResult(step.name, resp.status, step_ok, captured,
                                  resp.body[:200]))

        if not step_ok:
            return FlowResult(False, results, vars, step.name,
                              "步骤 %s 状态码 %s 不符合预期" % (step.name, resp.status))

    return FlowResult(True, results, vars)


__all__ = [
    "Flow", "Step", "FlowResult", "StepResult",
    "parse_flow", "load_flow", "run_flow",
    "substitute", "substitute_obj", "extract",
]
