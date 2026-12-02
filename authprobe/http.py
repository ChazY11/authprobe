# -*- coding: utf-8 -*-
"""authprobe.http —— 极简 HTTP 客户端（标准库，无第三方依赖）

约束
----
* 不做重试、不做并发
* 响应体大小有上限
* 不跟随跨源重定向
* 不记录、不落盘任何响应原文
"""
from __future__ import annotations

import gzip
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from typing import Optional

DEFAULT_UA = "authprobe/0.1 (+https://github.com/ChazY11/authprobe)"
MAX_BODY = 4 * 1024 * 1024


@dataclass
class Response:
    ok: bool
    status: Optional[int] = None
    body: str = ""
    headers: Optional[dict] = None
    error: str = ""


def _ctx(insecure: bool) -> Optional[ssl.SSLContext]:
    if not insecure:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _decode(raw: bytes, headers: dict) -> str:
    enc = (headers.get("Content-Encoding") or headers.get("content-encoding") or "").lower()
    if enc == "gzip":
        try:
            raw = gzip.decompress(raw)
        except OSError:
            pass
    elif enc == "deflate":
        try:
            raw = zlib.decompress(raw)
        except zlib.error:
            pass
    return raw.decode("utf-8", "replace")


def _request(method: str, url: str, *, headers: Optional[dict] = None,
             data: Optional[bytes] = None, timeout: float = 15.0,
             insecure: bool = False) -> Response:
    hdrs = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)

    req = urllib.request.Request(url, headers=hdrs, data=data, method=method)

    try:
        with urllib.request.urlopen(req, timeout=timeout,
                                    context=_ctx(insecure)) as resp:
            raw = resp.read(MAX_BODY + 1)
            if len(raw) > MAX_BODY:
                return Response(False, resp.status, "",
                                error="响应超过 %d 字节上限" % MAX_BODY)
            h = dict(resp.headers.items())
            return Response(True, resp.status, _decode(raw, h), h, "")
    except urllib.error.HTTPError as exc:
        h = dict(exc.headers.items()) if exc.headers else {}
        body = ""
        try:
            body = _decode(exc.read(MAX_BODY), h)
        except Exception:
            pass
        # HTTPError 也带有可用的响应体，流程里可能需要读它
        return Response(False, exc.code, body, h, "HTTP %s" % exc.code)
    except urllib.error.URLError as exc:
        return Response(False, None, "", error="连接失败: %s" % exc.reason)
    except Exception as exc:                                   # pragma: no cover
        return Response(False, None, "", error="%s: %s" % (type(exc).__name__, exc))


def get(url: str, **kw) -> Response:
    return _request("GET", url, **kw)


def post(url: str, *, json_body: Optional[dict] = None,
         form_body: Optional[dict] = None, **kw) -> Response:
    """POST。json_body 与 form_body 二选一。"""
    headers = kw.pop("headers", None) or {}
    if json_body is not None:
        headers.setdefault("Content-Type", "application/json")
        data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
    elif form_body is not None:
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        data = urllib.parse.urlencode(form_body).encode("utf-8")
    else:
        data = b""
    return _request("POST", url, headers=headers, data=data, **kw)


__all__ = ["Response", "get", "post", "DEFAULT_UA"]
