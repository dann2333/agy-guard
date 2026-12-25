# agy-guard

给 agy（Antigravity CLI）套一层本地 mitmproxy。模型接口返回 content filter 拦截时，守卫默认用原请求再试 5 次。只把第一份未命中拦截的响应交给 agy。连续 6 次都被拦时返回 HTTP 400，避免 agy 把 `Error: ... blocked by content safety filters` 注入对话。

适用范围：agy 1.5.21，linux amd64，「Log in with Google」订阅登录路径。其他版本和平台没测。

## 工作方式

```
agy ──HTTPS_PROXY──▶ agy-guard(mitmdump, 127.0.0.1:随机端口) ──你的代理(可选)──▶ Google
```

- 只解密 `cloudcode-pa.googleapis.com` 及其 `daily-` / `autopush-` / `preprod-daily-` 主机（模型接口）。登录、userinfo、遥测等其余主机原样隧道转发。
- 在 `block` 模式下，守卫先缓冲 `:streamGenerateContent` 和 `:generateContent` 的完整响应，再按 agy 的规则逐个判断事件。命中 filter 就丢弃这次响应并按配置重试，没命中原样放行。
- mitm CA 存在 `~/.agy-guard/`，只通过 `SSL_CERT_FILE` 交给被包裹的命令信任，不写进系统信任库。

## 安装

前置：Python 3.12+（使用 PyPI 安装 `mitmproxy 12.x`，如 12.3.1 时需要；更早版本支持 Python 3.8+），agy 在 `PATH` 里。

```sh
git clone <本仓库地址> agy-guard && cd agy-guard
./install.sh
agy-guard --help
```

`install.sh` 做三件事：确保有 `mitmdump`（已有就用；没有则用 pipx，再没有就在 `~/.local/share/agy-guard/venv` 里装）；把 `agy-guard` 和 `agy_guard.py` 复制到 `~/.local/share/agy-guard/`；在 `~/.local/bin/` 建软链。`~/.local/bin` 不在 `PATH` 里时会提示。

可选：`PREFIX=/usr/local ./install.sh` 换安装位置；`MITMPROXY_INSTALL=skip|pipx|venv` 指定 mitmproxy 的安装方式。已经装好 mitmproxy 10 以上（测试用 12.3.1）时不需要动。

不想安装也可以直接在仓库里运行：`./agy-guard -- agy`（需要 `mitmdump` 在 `PATH` 里）。

## 使用

### 第 1 步：先观察，不拦截

真实订阅端点的 filter 响应长什么样，我没有观察过，守卫的判断规则来自 agy 对公共 API 格式的处理。所以先用观察模式跑一段，只记录、流式透传，不改任何响应：

```sh
agy-guard --mode observe -- agy
```

照常使用 agy。遇到一次真实的 filter 之后（或者跑够一段时间），看日志：

```sh
# 守卫命中了哪些响应
jq -c 'select(.guard.matched) | {t, path, matched: .guard.matched}' ~/.agy-guard/flows.jsonl

# 某次拦截的原始响应事件
jq -c 'select(.guard.matched) | .response_events' ~/.agy-guard/flows.jsonl | tail -1
```

没有 `jq` 的话，用 `python3 -c 'import json,sys; [print(json.dumps(r["response_events"])) for r in map(json.loads, open(sys.argv[1])) if r["guard"]["matched"]]' ~/.agy-guard/flows.jsonl`。

如果 agy 已经显示了 `blocked by content safety filters`，但日志里 `guard.matched` 是 `null`，说明真实响应的形态和假设不一致。把那条记录的 `response_events` 发给我，改规则。

### 第 2 步：开启拦截

```sh
agy-guard -- agy
```

默认使用 `block` 模式。守卫在代理里重发原请求，沿用相同的请求体、认证信息和上游代理。重试期间 agy 只会等待，不会收到中间的错误或部分回复。次数用完仍命中时，agy 会看到 `INVALID_ARGUMENT (code 400): blocked by content filter`，该轮结束。

```sh
agy-guard --retries 1 -- agy       # 首次 + 1 次重试
agy-guard --retries 0 -- agy       # 首次命中即返回 400
AGY_GUARD_RETRIES=5 agy-guard -- agy
```

`--retries` 优先于 `AGY_GUARD_RETRIES`，值为非负整数。只有下面列出的过滤标记会触发重试。普通文字拒答、没有过滤标记的 HTTP 错误（如 429）都原样传回。重试期间遇到连接失败或超时，守卫停止重试并返回 400。每次重试都会增加等待时间，也可能消耗额外配额。

### 作为 ACP agent 使用

把客户端里启动 agy 的命令从 `agy acp` 换成 `agy-guard -- agy acp`。守卫自己的提示信息走 stderr，stdout 只有 agy 的 ACP 输出。典型的客户端配置：

```json
{
  "command": "agy-guard",
  "args": ["--", "agy", "acp"],
  "env": { "AGY_GUARD_UPSTREAM": "http://127.0.0.1:7890" }
}
```

`agy` 不在 `PATH` 里就写绝对路径。每个 ACP 进程会起一个自己的 mitmdump，随进程退出一起结束。

## 本地网络代理

上游代理按这个顺序取第一个非空的：

`--upstream` → `AGY_GUARD_UPSTREAM` → `HTTPS_PROXY` → `https_proxy` → `ALL_PROXY` → `all_proxy` → `HTTP_PROXY` → `http_proxy`

所以你 shell 里已经 `export HTTPS_PROXY=...` 的话，什么都不用改。常见情况：

```sh
# 本机代理工具的 HTTP 端口
export HTTPS_PROXY=http://127.0.0.1:7890
agy-guard -- agy

# 需要用户名密码
export AGY_GUARD_UPSTREAM='http://user:pass@proxy.example.com:3128'
agy-guard -- agy

# 只有 SOCKS：用 gost 转成 HTTP，再指过去
gost -L http://127.0.0.1:18080 -F socks5://127.0.0.1:1080 &
AGY_GUARD_UPSTREAM=http://127.0.0.1:18080 agy-guard -- agy

# 直连：不设置任何代理变量
```

说明：

- 只支持 `http://` 和 `https://` 的上游代理。mitmproxy 不支持 SOCKS 上游，设成 `socks5://` 时启动器会直接报错退出。
- 用户名和密码里有特殊字符时用 URL 编码（`@` → `%40`，`:` → `%3A`）。
- 被包裹的命令拿到的 `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` 都指向守卫，`NO_PROXY` 保留原值并追加 `127.0.0.1,localhost`，`AGY_GUARD_UPSTREAM` 不会传给它（可能带密码）。

## 模式

| 模式 | 参数 | 行为 |
|---|---|---|
| block（默认） | `--mode block` | 每次响应缓冲到结束再判断，没有增量输出。命中后透明重试，次数用完仍命中则返回 400。 |
| observe | `--mode observe` | 普通和 gzip 压缩的 SSE 都按原始字节流式透传，守卫只记录，不重试。agy 仍可能自行重试。 |

没有「流式 + 命中后掐断」模式。试过三种做法，在 agy 1.5.21 上结果一致（上游用 chunked 和不用都测了）：

1. 命中后丢掉剩余内容，正常结束流；
2. 命中后 `flow.kill()`（mitmproxy 在流式回调里不会真的掐断连接，效果和 1 相同）；
3. 命中后在流里塞一个 `{"error": ...}` 事件。

| 命中时的情况 | agy 的反应 |
|---|---|
| 前面已经流出过文字 | 把这段流当成一次正常完成：已流出的文字作为模型的回复存进历史，不重试，不报错。已流出的工具调用按理也会被执行（没测） |
| 还没有任何输出（提示词被拦，或第一个事件就是拦截） | 收到空响应，注入 `model output must contain either output text or tool calls`，**无限重试**（25 秒 320–350 次请求） |

状态码在响应头发出的时候就定了，只有把整段响应缓冲下来，才能在命中时返回 400（agy 唯一会当作「这一轮失败、不重试、不存历史」的信号）。所以默认是 block 模式。

## 压缩和 /goal

**上下文压缩。** 压缩请求和普通请求使用同一套重试规则。按 agy 1.5.21 在假上游的表现，压缩收到 400 时，该轮主请求不会发出，历史也不会缩短。下一轮可能再次触发相同的压缩，持续被拦时会话可能无法继续。

**/goal。** 重试次数按 agy 发给守卫的每个请求分别计算。agy 1.5.21 的 goal hook 在报错后仍可能自动继续最多 10 次，每次都会在历史里追加一条继续消息。如果 11 个普通请求都持续命中，默认配置下最多会发出 66 次上游请求。

## 判定规则

按 agy 1.5.21 实测（假上游逐个枚举值），agy 会报 `blocked by content safety filters`、注入 `Error:` 消息并重试 4 次的值：

- `promptFeedback.blockReason`：`SAFETY`、`OTHER`、`BLOCKLIST`、`PROHIBITED_CONTENT`、`IMAGE_SAFETY`、`MODEL_ARMOR`、`JAILBREAK`
- `candidates[].finishReason`：`SAFETY`、`PROHIBITED_CONTENT`、`BLOCKLIST`、`SPII`、`RECITATION`、`IMAGE_SAFETY`、`IMAGE_PROHIBITED_CONTENT`、`IMAGE_RECITATION`

守卫只处理这些。agy 对其余值的处理（守卫不碰，行为和没有守卫时一致）：

| 响应 | agy 的处理 |
|---|---|
| `finishReason` = `MALFORMED_FUNCTION_CALL`、`UNEXPECTED_TOOL_CALL` | "discarded because it contained an improperly formatted function call"，注入消息，重试 4 次 |
| `finishReason` = `MAX_TOKENS` | "discarded because it exceeded the output token limit"，注入消息，重试 4 次 |
| `finishReason` = `TOO_MANY_TOOL_CALLS` | "discarded due to a generation error"，不注入，重试 4 次 |
| `finishReason` = `OTHER`、`IMAGE_OTHER`、`NO_IMAGE`、`MALFORMED_RESPONSE` | "discarded due to an unspecified provider stop reason"，不注入，重试 4 次 |
| 没有输出：`LANGUAGE`、`STOP` 但无内容、`FINISH_REASON_UNSPECIFIED`、`BLOCKED_REASON_UNSPECIFIED`、未知的值（含 `MISSING_THOUGHT_SIGNATURE`） | 注入 "model output must contain either output text or tool calls"，**无限重试**（测试里 20 秒 330 多次请求）。出现时请求会持续打向上游，需要手动终止 agy |

用 `AGY_GUARD_PROMPT_REASONS` / `AGY_GUARD_FINISH_REASONS`（逗号分隔）覆盖这两个集合。

## 环境变量

| 变量 | 说明 | 默认 |
|---|---|---|
| `AGY_GUARD_UPSTREAM` | 上游代理 URL | 见上面的顺序 |
| `AGY_GUARD_MODE` | `block` / `observe` | `block` |
| `AGY_GUARD_RETRIES` | block 模式命中过滤后的额外重试次数，`0` 关闭 | `5` |
| `AGY_GUARD_DIR` | 守卫目录（CA、日志） | `~/.agy-guard` |
| `AGY_GUARD_PORT` | 监听端口 | 随机空闲端口 |
| `AGY_GUARD_LOG` | 流量日志路径，`off` 关闭 | `$AGY_GUARD_DIR/flows.jsonl` |
| `AGY_GUARD_LOG_REQUEST` | 请求体记多少：`summary` 不记 / `hit` 只记命中拦截的 / `full` 全记 | `hit` |
| `AGY_GUARD_MESSAGE` | 替换用的 400 里的错误文本 | `blocked by content filter` |
| `AGY_GUARD_PROMPT_REASONS` | 判为拦截的 `promptFeedback.blockReason` | 见上 |
| `AGY_GUARD_FINISH_REASONS` | 判为拦截的 `finishReason` | 见上 |
| `AGY_GUARD_TRACE` | `1` 时把被解密的 host/path 写进 `trace.log` | 关 |

## 日志与隐私

`~/.agy-guard/` 下：

- `flows.jsonl`（权限 600）：每次收到上游响应记一行（含重试），含 `request_summary`（请求字节数、消息条数、最后一条消息的前 300 字、model）、响应事件、`guard` 字段（`mode`、`matched`、`attempt` 从 1 开始、`action` = `none` / `retry` / `replaced` / `observed`）。Authorization、Cookie、x-goog-api-key 不记录。
  - 模型接口是无状态的，每次请求都带完整对话、system prompt（约 10 KB）和工具声明（约 11 KB）。所以完整请求体默认只在命中拦截的那次保留（含每次命中的重试），其余只留摘要；`AGY_GUARD_LOG_REQUEST=full` 才每次都记，文件会按「调用次数 × 上下文长度」增长。
  - 摘要里有最后一条消息的开头，命中时的完整请求体里有全部上下文，都按敏感文件处理；不需要时 `AGY_GUARD_LOG=off`。
  - 没有轮转。
- `guard.log`：mitmproxy 的日志，命中和错误都在这里，逐行即时写入，可以直接 `tail -f`。（mitmdump 的日志处理器只 `print` 不 flush，stdout 重定向到文件时 Python 会按 8 KB 块缓冲，所以启动器给 mitmdump 设了 `PYTHONUNBUFFERED=1`；`051520a` 之前这个文件要等退出才有内容。）
- `mitmproxy-ca.pem`：mitm CA 的私钥，保持目录权限 700，不要泄露。

## 排查

| 现象 | 处理 |
|---|---|
| `mitmdump not found` | 重新跑 `./install.sh`，或自己装 mitmproxy 10 以上 |
| `the guard did not start` | 查看 `~/.agy-guard/guard.log`。如果指定的端口已被占用，守卫会退出，agy 不会启动。 |
| 登录或请求报 x509 / certificate 错误 | agy 没用上守卫给的 `SSL_CERT_FILE`。确认命令是 `agy-guard -- agy ...`，而不是在别处单独启动的 agy |
| agy 连不上网 | 先不用守卫，直接 `agy` 能否联网；再确认上游代理变量是 http/https，且守卫启动行里的 `upstream=` 是对的 |
| 日志里没有记录 | 确认没设 `AGY_GUARD_LOG=off`；`AGY_GUARD_TRACE=1` 看有没有解密到 `cloudcode-pa` |
| agy 无限重试、请求量暴涨 | 多半是上面说的「没有输出」路径。直接结束 agy 进程 |

## 测试

离线单元测试（不需要 agy 和网络）：

```sh
python3 -m unittest discover -s tests -v
```

端到端测试：本地假 Google（TLS）+ 带认证的本地 CONNECT 代理 + 真实 agy，走完整链路。需要 agy、mitmdump、openssl，约 2–4 分钟：

```sh
AGY_BIN=$(command -v agy) tests/e2e/run_e2e.sh block      # 默认模式，验证重试成功、持续拦截和压缩请求
AGY_BIN=$(command -v agy) tests/e2e/run_e2e.sh block 1    # 上游响应带 gzip
AGY_BIN=$(command -v agy) tests/e2e/run_e2e.sh observe    # 验证流式保留、不替换
AGY_BIN=$(command -v agy) tests/e2e/run_e2e.sh observe 1  # 验证 gzip 流式透传
UP_CHUNKED=1 AGY_BIN=$(command -v agy) tests/e2e/run_e2e.sh block   # 上游用 chunked 分帧（更接近真实服务端）
```

结束时打印 `RESULT: PASS` 或失败项，失败时退出码为 1。文件都写在 `/tmp/agy-guard-e2e`（`E2E_WORK` 可改），使用独立的 HOME，不动你的 agy 配置。假上游只会收到测试脚本的请求，不连真实 Google。

## 限制

- 真实订阅端点的 filter 响应格式未观察过（见「使用」第 1 步）。
- 假上游下验证过 agy 对 400 的反应；真实 Google 下未验证。
- goal 下命中拦截，agy 的 stop hook 会重发最多 10 次，每次都往历史里加一条继续消息。
- 被拦截的那一轮，用户自己的提示词仍在 agy 的会话历史里。如果触发拦截的就是这条提示词（promptFeedback 类），后续轮次可能再次被拦，需要回退到该轮之前。
- 交互式 TUI（`agy-guard -- agy`）没在真实终端里测过，ACP 模式测过。
- 只在 Linux 实测过；macOS、Windows 未在物理机上实测。
- **Windows 注意事项**：
  - `install.sh` 仅适用于 POSIX；Windows 请先 `pip install mitmproxy`，再直接运行 `python agy-guard -- agy`。
  - 未设置 `SSL_CERT_FILE` 且无 POSIX 系统 CA 包时，启动器会回退使用 `certifi.where()`。
  - Go 1.27+ 构建的 `agy.exe` 默认遵循 `SSL_CERT_FILE`；更早 Go 版本在 Windows 上只信任系统证书库，需要手动执行 `certutil -user -addstore Root %USERPROFILE%\.agy-guard\mitmproxy-ca-cert.pem`。
  - Windows 无 Linux `prctl(PR_SET_PDEATHSIG)` 机制，强杀启动器时子进程可能不会随父进程自动退出。
- 订阅账号经过自建 TLS 中间人，涉及 Antigravity Additional Terms §6 的条款，风险自负。

## 文件

```
agy-guard          启动器（起 mitmdump、设置代理和 CA、运行命令、退出时清理）
agy_guard.py       mitmproxy addon（判定、替换、日志）
install.sh         安装脚本
tests/test_guard.py   离线单元测试
tests/e2e/         端到端测试（假 Google、假代理、ACP 客户端、运行脚本）
```
