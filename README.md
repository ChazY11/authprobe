# authprobe

> Audit the anti-automation design of a login flow.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)

**Two questions this tool answers, both about your own system:**

1. **Is your state token actually verified?**
   Many login flows require a client-generated token to match across several
   requests. If the server *receives* the token but never checks where it came
   from, the protection is decorative.

2. **How many login attempts do you really allow?**
   Your documentation says "10 attempts, then lockout." But counters are often
   per-entry-point, not per-account. The real budget may be much larger.

Both are design flaws that survive code review and pass every functional test.
Neither requires an exploit — they require *measurement*.

---

## Install

```bash
pip install git+https://github.com/ChazY11/authprobe
# with YAML flow support
pip install "authprobe[yaml] @ git+https://github.com/ChazY11/authprobe"
```

From source:

```bash
git clone https://github.com/ChazY11/authprobe
cd authprobe
pip install -e ".[dev]"
```

---

## The first problem: decorative state tokens

### What it looks like

A common anti-automation pattern:

```
1. Client generates UUID → GET /captcha?token=<uuid>
2. Client reuses UUID → GET /key?token=<uuid>
3. Client reuses UUID → POST /login  {token: <uuid>, user, password}
```

If any of the three differ, the server returns an error like `700 login token invalid`.

The assumption: an attacker cannot reproduce this sequence.
The flaw: **the client generates the token, so the attacker can generate one too.**

### What the server should do

The token must be **issued by the server** and **bound to a session**, otherwise
it proves nothing. Client-generated tokens are a speed bump that any scripted
client ignores.

### How `authprobe` detects it

It runs the same flow three times. Only the token used in the **final step** changes:

| Run | Token used in final step | Expected if enforced |
|---|---|---|
| A (baseline) | Real token from this session | success |
| B (random) | A freshly generated UUID | **rejected** |
| C (foreign) | Token captured from a *different* session | **rejected** |

If all three produce identical responses, the token is decorative.

```bash
authprobe token-check flow.json --var user=demo --var password=demo123
```

```
  基线（全程同一令牌） : 0
  随机令牌            : 0
  异源令牌            : 0

  [存在问题] 令牌未被校验：换用随机令牌与异源令牌，服务端返回与正常流程相同的结果（0 / 0 / 0）

  含义：服务端接收了令牌，但没有校验它的来源。
  攻击者自行生成一个令牌即可走完整个流程，
  这类设计的防护效果为零。
```

**No password is ever guessed.** All three runs use the same fixed credentials
you provide. The only variable is the token.

---

## The second problem: lockout budget that adds up

### What it looks like

| What the doc says | What is often true |
|---|---|
| "10 attempts, then the account locks" | 10 attempts **per entry point** |
| — | 3 deployment instances → 30 attempts |
| — | A secondary protocol on the same account store with no limit → ∞ |

If counters are not shared, the real budget is the **sum**, not the documented number.

```bash
authprobe lockout flow.json --var user=locktest --max-attempts 20 --yes
```

```
  注意：这会真的锁定测试账号。
  请确认 --var user 指向的是专用测试账号，不是任何真实用户。
  测量完成后请立即在管理后台解锁。

  entry-a：第 4 次触发锁定，阈值约 3 次
  实际总预算：约 3 次（各入口之和）
  计数器：未判定（需要至少两个入口都测到锁定）
```

**This locks the account.** Use a dedicated test account. Unlock it afterward.

`authprobe` stops at the *first* lockout response — it does not keep hammering.

---

## Defining a flow

A flow is a JSON (or YAML) description of your login sequence.
Variables in `{braces}` are substituted at runtime.

```json
{
  "name": "Example login",
  "base_url": "https://app.example.com",
  "sid_var": "sid",
  "steps": [
    {
      "name": "captcha",
      "method": "GET",
      "path": "/api/captcha?token={sid}",
      "capture": {"captcha_id": "json:data.id"}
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
```

### Capture syntax

| Spec | Meaning |
|---|---|
| `text` | the whole response body |
| `json` | the whole JSON, serialized |
| `json:data.key` | a dotted path, arrays supported (`a[0].b`) |
| `regex:code=(\d+)` | first capture group, or the whole match if no group |

### The `sid` variable

`sid` is generated as a fresh UUID on each run. It exists as a *variable* so the
token comparison can substitute it — that is the whole mechanism behind
`token-check`.

---

## Commands

### `map` — run the flow and show what happened

```bash
authprobe map flow.json --var user=demo --var password=demo123
```

```
流程：Example login
基础地址：https://app.example.com
步骤数：3

  ✓ [1] captcha            HTTP 200
        captcha_id = 8f3a...
  ✓ [2] key                HTTP 200
        pubkey = MIIBIjANBg...
  ✓ [3] login              HTTP 200
        code = 119

流程跑通。
最后一步状态码字段：119
```

### `token-check` — is the token enforced?

```bash
authprobe token-check flow.json --var user=demo --var password=demo123
```

Exit code: `0` enforced, `1` defect, `2` inconclusive.

### `lockout` — what is the real attempt budget?

```bash
authprobe lockout flow.json --var user=locktest --max-attempts 20 --yes
```

Exit code: `0` lockout observed, `1` no lockout within the limit.

---

## Scope

**What this does**

- Executes a login sequence you define
- Compares server responses across token variants
- Measures lockout thresholds by deliberate failure
- Reports what it observed

**What this does not do**

- It does not contain a wordlist or a guessing loop
- It does not try more than one credential pair per run
- It does not attempt to evade rate limits or WAFs
- It does not fingerprint auth systems or target any specific product

The `lockout` command produces failures on purpose — that is how you measure a
threshold. Both other commands use only the credentials you supply.

---

## If you find a defect

### Decorative token

Client-generated tokens cannot be made secure. Replace the mechanism:

- Issue the token **server-side**, bind it to a session and to the client's
  first request
- Expire it in minutes, not hours
- Rate-limit on the server (per account **and** per IP) — this is the actual
  control; the token is not

### Lockout budget larger than documented

- Share the counter across **all** entry points that authenticate the same
  identity store — HTTP, IMAP, XMPP, LDAP, anything
- Prefer **exponential backoff with device reputation** over hard lockout;
  hard lockout is itself a denial-of-service vector
- Audit every protocol that reads the same user table, not just the web login

---

## 中文速览

**这个工具回答两个问题，都是关于你自己的系统：**

**① 你的状态令牌真的被校验了吗？**

很多登录流程要求「客户端生成的令牌在多个请求里保持一致」。
但如果服务端只是**接收**令牌而不校验它的来源，那这层防护等于零 ——
攻击者自己生成一个令牌就能走完全程。

检测方法：跑三次流程，只改**最后一步**的令牌 ——
正常令牌 / 随机令牌 / 另一会话的令牌。
三次结果相同 = 令牌是装饰品。

**② 你的锁定策略实际给了多少次尝试？**

文档写「10 次锁定」，但计数器常常是**按入口**而非**按账号**算的。
3 个部署实例就是 30 次；再来一个不限次数的协议入口，就是无限。

检测方法：对每个入口用**专用测试账号**故意输错口令，记录第几次开始锁定。

**注意：`lockout` 会真的锁定测试账号**，测完记得解锁。

**这个工具不含字典，不含猜测循环，一次只用一个凭据对。**

---

## Development

```bash
pip install -e ".[dev]"
pytest          # 41 tests, no network access
```

All tests use synthetic flows and monkeypatched transport — the suite never
touches a network.

---

## License

MIT — see [LICENSE](LICENSE).

---

## License — MIT with Anthropic / Claude exclusion

This repository is open source under the MIT License for everyone, **except** Anthropic PBC and its affiliates, Claude / Claude AI ("Cloud AI"), Claude Code and the Anthropic API, and anyone using those products or services in connection with this repository: they are not granted any rights and are prohibited from accessing, copying or using the software. See [LICENSE](LICENSE) for the full terms.

本仓库继续以 MIT 许可开源；但 Anthropic 公司及其关联方，以及通过 Claude / Claude AI（“Cloud AI”）、Claude Code、Anthropic API 等 Anthropic 产品或服务接触、使用本软件的任何个人或实体，均不在授权范围内，禁止访问、复制、运行、修改或分发。完整条款见 [LICENSE](LICENSE)。
