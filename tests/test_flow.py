# -*- coding: utf-8 -*-
"""流程解析、变量替换、响应提取的单元测试

全部使用本地构造的数据，不访问任何网络。
"""
from __future__ import annotations

import json

import pytest

from authprobe.flow import (
    Flow,
    Step,
    extract,
    parse_flow,
    substitute,
    substitute_obj,
    _json_path,
)


# ---------------------------------------------------------------- 变量替换

def test_substitute_simple():
    assert substitute("/api/x?t={sid}", {"sid": "abc"}) == "/api/x?t=abc"


def test_substitute_multiple():
    out = substitute("{a}/{b}/{a}", {"a": "1", "b": "2"})
    assert out == "1/2/1"


def test_substitute_undefined_kept():
    """未定义变量原样保留，便于发现配置错误。"""
    assert substitute("{missing}/x", {}) == "{missing}/x"


def test_substitute_obj_nested():
    obj = {"a": "{sid}", "b": ["{sid}", 1], "c": {"d": "{sid}"}}
    out = substitute_obj(obj, {"sid": "Z"})
    assert out == {"a": "Z", "b": ["Z", 1], "c": {"d": "Z"}}


def test_substitute_obj_preserves_types():
    obj = {"n": 42, "b": True, "x": None}
    assert substitute_obj(obj, {}) == obj


# ---------------------------------------------------------------- JSON 路径

def test_json_path_simple():
    assert _json_path({"a": {"b": "v"}}, "a.b") == "v"


def test_json_path_array():
    assert _json_path({"a": [{"b": "x"}]}, "a[0].b") == "x"


def test_json_path_missing_returns_none():
    assert _json_path({"a": 1}, "a.b.c") is None
    assert _json_path({"a": []}, "a[5]") is None
    assert _json_path({}, "x") is None


def test_json_path_number_coerced_to_string():
    """数字会被转成字符串，因为流程变量最终要拼进请求。"""
    assert _json_path({"n": 42}, "n") == "42"


# ---------------------------------------------------------------- 提取

def test_extract_text():
    assert extract("hello", "text") == "hello"


def test_extract_json_field():
    body = json.dumps({"data": {"key": "K"}})
    assert extract(body, "json:data.key") == "K"


def test_extract_json_whole():
    body = json.dumps({"a": 1})
    out = extract(body, "json")
    assert json.loads(out) == {"a": 1}


def test_extract_json_bad_body():
    assert extract("not json", "json:a") is None


def test_extract_regex_group():
    assert extract("code=1234", r"regex:code=(\d+)") == "1234"


def test_extract_regex_no_group():
    assert extract("abc", r"regex:b") == "b"


def test_extract_regex_no_match():
    assert extract("abc", r"regex:zzz") is None


def test_extract_regex_invalid():
    assert extract("abc", r"regex:[") is None


def test_extract_empty_spec():
    assert extract("abc", "") is None


# ---------------------------------------------------------------- 流程解析

def test_parse_flow_basic():
    data = {
        "name": "t",
        "base_url": "https://x.test/",
        "steps": [
            {"name": "a", "method": "get", "path": "/a"},
            {"name": "b", "method": "POST", "path": "/b",
             "json": {"k": "{sid}"}, "capture": {"v": "json:v"}},
        ],
    }
    flow = parse_flow(data)
    assert flow.name == "t"
    assert flow.base_url == "https://x.test"        # 尾部斜杠被去掉
    assert len(flow.steps) == 2
    assert flow.steps[0].method == "GET"            # 方法被大写
    assert flow.steps[1].json_body == {"k": "{sid}"}
    assert flow.steps[1].capture == {"v": "json:v"}


def test_parse_flow_defaults():
    flow = parse_flow({"steps": [{"path": "/a"}]})
    assert flow.name == "unnamed"
    assert flow.steps[0].name == "step0"
    assert flow.steps[0].method == "GET"


def test_parse_flow_sid_var():
    flow = parse_flow({"sid_var": "requestId", "steps": []})
    assert flow.sid_var == "requestId"


def test_flow_dataclass_no_leftover_fields():
    """确认 Flow 没有多余字段（曾经有过一个重复的 var_name）。"""
    f = Flow(name="x", base_url="", steps=[])
    assert not hasattr(f, "var_name")


# ---------------------------------------------------------------- Step

def test_step_defaults():
    s = Step(name="s")
    assert s.method == "GET"
    assert s.capture == {}
    assert s.headers == {}


def test_step_expect_status():
    s = Step(name="s", expect_status=200)
    assert s.expect_status == 200
