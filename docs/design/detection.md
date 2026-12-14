# 请求处理、检测与防绕过 / Request Handling, Detection and Evasion Resistance

**状态 / Status**：草稿，待评审 / Draft, awaiting review
**日期 / Date**：2026-10-13

每一节先中文、后英文，内容一致。本文回答三个问题：一个请求从进来到后端经过什么；攻击是怎么被检测出来的；常见的规避检测的办法我们各自怎么防。每一项都标了状态：

- **已实现**：代码里有，有测试。
- **已设计**：写进了已评审的设计，代码还没有。
- **新增要求**：写这份文档时才明确的要求，还没进任何设计或代码。
- **局限**：不打算或做不到，使用者需要知道。

相关文档：[architecture.md](architecture.md)（总体架构）、[engine.md](engine.md)（引擎内部设计）。文中引用的 Envoy 与规则集行为都来自第 8 节列出的官方文档，查阅日期 2026-10-13；当时 Envoy 文档页面的版本是 1.40.0-dev。项目钉定的版本是 Envoy 1.39.6；控制面的配置生成器按 1.39.4 的接口定义核对过它用到的字段，未对 1.39.6 复核。

Each section is written in Chinese first, then English, with the same content. This document answers three questions: what a request goes through between arriving and reaching the backend; how an attack is detected; and how each common way of evading detection is countered. Every item carries a status:

- **Implemented**: in the code, with tests.
- **Designed**: part of the reviewed design, not in the code yet.
- **New requirement**: made explicit while writing this document; not yet in any design or code.
- **Limitation**: not planned or not possible; operators need to know.

Related documents: [architecture.md](architecture.md) (overall architecture) and [engine.md](engine.md) (engine internals). Statements about Envoy and the rule set come from the official documentation listed in section 8, consulted on 2026-10-13; the Envoy pages were for version 1.40.0-dev at the time. The project pins Envoy 1.39.6; the control plane's configuration generator has checked the fields it uses against the interface definitions of 1.39.4, not yet again for 1.39.6.

---

## 1. 一个请求经过什么 / What a request goes through

```
 client
   │  TCP / TLS
   v
 ┌──────────────────────────── Envoy (one process) ─────────────────────────────┐
 │ 1 listener: TLS termination                                                  │
 │ 2 HTTP codec: parse HTTP/1.1 or HTTP/2, enforce framing and header limits    │
 │ 3 normalisation: path, slashes, escaped slashes, host                        │
 │ 4 route match: host / path / headers  ──> which policies apply               │
 │ 5 access control: IP lists, geo, origin authentication, rate limits          │
 │ 6 WAF, request headers  (engine phase 1)                                     │
 │ 7 body: enforce size limit, buffer up to the inspection limit                │
 │ 8 WAF, request body     (engine phase 2)  ──> allow / block                  │
 │ 9 router: forward the request the engine saw                                 │
 │10 WAF, response headers (engine phase 3)                                     │
 │11 access log and security events                                             │
 └───────────────────────────────────────────────────────────────────────────────┘
   │
   v
 backend
```

| 步骤 | 谁负责 | 做什么 | 失败时 | 状态 |
|---|---|---|---|---|
| 1 | Envoy | TLS 握手、证书 | 连接关闭 | 已设计 |
| 2 | Envoy | 解析 HTTP；拒绝同时带 `Transfer-Encoding: chunked` 与 `Content-Length` 的消息；请求头总大小与个数上限 | 400 / 431 | 已设计（Envoy 默认行为） |
| 3 | Envoy，由控制面配置 | 路径规范化、合并斜杠、处理转义的斜杠 | 按配置拒绝或重定向 | 新增要求（见第 4 节 C） |
| 4 | Envoy | 路由匹配，决定适用哪些策略 | 404 | 已设计 |
| 5 | Envoy 内置过滤器 | IP 黑白名单、地域、回源身份、限速 | 403 / 429 | 已设计 |
| 6 | 规则引擎 | 对请求行与请求头执行阶段 1 规则 | 见第 5 节 | 引擎已实现；接入 Envoy 未实现 |
| 7 | WAF 模块 | 路由显式配了最大允许值时拒绝超限请求体（默认不限）；缓冲到检测上限 | 413 | 已设计 |
| 8 | 规则引擎 | 解析请求体，执行阶段 2 规则，给出裁决 | 见第 5 节 | 引擎已实现；接入 Envoy 未实现 |
| 9 | Envoy | 转发 | 502 / 504 | 已设计 |
| 10 | 规则引擎 | 对响应头执行阶段 3 规则 | 见第 5 节 | 引擎已实现；接入 Envoy 未实现 |
| 11 | WAF 模块 | 记录访问与安全事件，输出到日志接口 | 计数并告警 | 已设计 |

WebSocket：握手请求走完上面全部步骤；升级之后的数据帧不经过规则引擎。纯 TCP 路由不经过规则引擎。

| Step | Owner | What happens | On failure | Status |
|---|---|---|---|---|
| 1 | Envoy | TLS handshake, certificates | Connection closed | Designed |
| 2 | Envoy | Parses HTTP; rejects a message with both `Transfer-Encoding: chunked` and `Content-Length`; enforces limits on total header size and header count | 400 / 431 | Designed (Envoy default behaviour) |
| 3 | Envoy, configured by the control plane | Path normalisation, slash merging, handling of escaped slashes | Rejected or redirected as configured | New requirement (see section 4, C) |
| 4 | Envoy | Route match; decides which policies apply | 404 | Designed |
| 5 | Envoy built-in filters | IP allow and deny lists, geo, origin authentication, rate limits | 403 / 429 | Designed |
| 6 | Rule engine | Phase 1 rules on the request line and headers | See section 5 | Engine implemented; Envoy integration not built |
| 7 | WAF module | Rejects a body over a maximum size set on the route (none by default); buffers up to the inspection limit | 413 | Designed |
| 8 | Rule engine | Parses the body, runs phase 2 rules, returns the verdict | See section 5 | Engine implemented; Envoy integration not built |
| 9 | Envoy | Forwards | 502 / 504 | Designed |
| 10 | Rule engine | Phase 3 rules on response headers | See section 5 | Engine implemented; Envoy integration not built |
| 11 | WAF module | Records access and security events, writes to the log interface | Counted and alerted | Designed |

WebSocket: the handshake request goes through every step above; frames after the upgrade bypass the rule engine. Plain TCP routes bypass the rule engine.

---

## 2. 核心原则：检查的就是转发的 / The core principle: what is inspected is what is forwarded

多数规避手法利用的是同一件事：WAF 和后端对同一串字节的理解不同。WAF 认为没问题的请求，后端解析出了攻击。

所以架构上的第一道防线不是规则，而是**只解析一次**：

- HTTP 由 Envoy 解析一次。引擎拿到的是 Envoy 解析后的结果，Envoy 转发给后端的也是这份结果重新序列化出来的请求。引擎与后端之间不存在第二个 HTTP 解析器。
- 规范化在引擎之前完成，转发的是规范化之后的路径。引擎看到 `/a/b`，后端收到的就是 `/a/b`。
- 引擎不自己实现 HTTP 解析（这也是数据面选 Envoy 而不自写的原因）。

这条原则管不到的地方是**请求体的格式**：multipart、JSON、XML 由后端的框架各自解析，引擎无法与每一种框架保持一致。对策是从严：引擎的解析器遇到任何有歧义或不合规范的写法，不猜测，而是置错误标志，交给规则按「解析失败」处理（第 4 节 D–F）。

Most evasion techniques exploit one thing: the WAF and the backend understand the same bytes differently. A request the WAF considers harmless is parsed by the backend into an attack.

The first line of defence is therefore architectural, not a rule: **parse once**.

- HTTP is parsed once, by Envoy. The engine receives Envoy's parsed result, and what Envoy forwards to the backend is that same result serialised again. There is no second HTTP parser between the engine and the backend.
- Normalisation happens before the engine, and the normalised path is what is forwarded. If the engine sees `/a/b`, the backend receives `/a/b`.
- The engine does not implement HTTP parsing (which is also why the data plane is Envoy rather than a home-grown proxy).

What the principle cannot cover is the **format of the body**: multipart, JSON and XML are parsed by each backend framework in its own way, and the engine cannot agree with all of them. The answer is strictness: when the engine's parser meets anything ambiguous or non-conforming it does not guess; it sets an error flag and lets the rules treat the request as a parse failure (section 4, D–F).

---

## 3. 攻击是怎么检测出来的 / How an attack is detected

检测基于规则，规则集是 OWASP 核心规则集。每条规则的结构是：取哪些值 → 做哪些解码 → 用什么测试。

1. **取值**：请求的各个部分以变量的形式提供给规则——每个参数的名字和值、每个请求头、每个 Cookie、路径、请求体等。重复出现的参数每一个都单独检查。
2. **解码**：规则指定一串转换函数（URL 解码、小写、去空白、HTML 实体解码……）。攻击者对载荷做了几层编码，规则就按相应顺序解几层。
3. **测试**：正则、词表、数值比较、字节范围，以及专门的 SQL 注入与跨站脚本检测器。
4. **记分**：命中的规则不直接拦截，而是按严重级别给请求加分。
5. **裁决**：阶段末尾的一条规则比较总分与阈值，超过则拦截。

记分而不是「一条命中就拦」的意义是：单条规则的误报不足以拦截正常请求，而真实攻击通常同时命中多条。阈值与规则的严格程度（核心规则集称为 paranoia level，1 到 4，越高规则越多、误报越多）按策略配置。

每条策略有两种模式：**观测**（规则照常执行、命中照常记录，不拦截）和**拦截**。

这种检测方式的边界见第 6 节。

Detection is rule-based, and the rule set is the OWASP Core Rule Set. Every rule has the same shape: which values to take → how to decode them → what to test.

1. **Values**: the parts of a request are offered to rules as variables — the name and value of every argument, every header, every cookie, the path, the body and so on. Each occurrence of a repeated argument is inspected separately.
2. **Decoding**: a rule names a chain of transformations (URL decoding, lower-casing, white-space removal, HTML-entity decoding…). However many layers of encoding an attacker applies, a rule peels them in the matching order.
3. **Testing**: regular expressions, word lists, numeric comparison, byte ranges, and dedicated detectors for SQL injection and cross-site scripting.
4. **Scoring**: a rule that matches does not block; it adds to the request's score according to its severity.
5. **Verdict**: a rule at the end of the phase compares the total with a threshold and blocks when it is exceeded.

The point of scoring rather than blocking on the first match is that a single false positive does not block a legitimate request, while a real attack usually matches several rules at once. The threshold and the strictness of the rules (the Core Rule Set calls it the paranoia level, 1 to 4; higher means more rules and more false positives) are set per policy.

Every policy has two modes: **observe** (rules run and matches are recorded, nothing is blocked) and **block**.

The limits of this way of detecting are in section 6.

---

## 4. 规避手法与对策 / Evasion techniques and counter-measures

### A. 把载荷放在检测范围之外 / Placing the payload outside what is inspected

| 手法 | 对策 | 状态 |
|---|---|---|
| 请求体超过检测上限，载荷放在后面 | 两个独立上限：最大允许值（默认不限，可按路由配）与检测上限（默认 1 MiB）。超过检测上限时检查开头，其余放行并记 `body-truncated`；`truncated_body block` 可按路由配回拒绝。这是已知绕过，用户知情后决定 | 已设计 |
| 观测模式下超限被静默放过 | 参考实现在只观测模式下会自动改成「只检查前段」。我们在观测模式下同样不拦，但这条专用规则的命中必须出现在记录里 | 已设计 |
| 超多或超大的请求头、Cookie | Envoy 对请求头总大小（默认 60 KiB）和个数（默认 100）有上限，超过即拒绝；通过的请求头引擎全部检查，没有「只看前 N 个」 | 已设计 |
| 超多参数、超长参数 | 核心规则集默认不限制参数个数与长度。需要在默认策略里给出上限 | 新增要求 |
| 文件上传的内容 | 文件内容不经过规则引擎，只检查文件名、类型、大小 | 局限（设计取舍） |

| Technique | Counter-measure | Status |
|---|---|---|
| A body larger than the inspection limit, with the payload at the end | Two independent limits: a maximum size (none by default, set per route) and an inspection limit (1 MiB by default). Past the inspection limit the start is inspected and the rest passes, counted as `body-truncated`; `truncated_body block` refuses per route. This is a known way round, accepted knowingly | Designed |
| An oversized body passing silently in observe mode | Reference implementations switch to "inspect the leading part" automatically in detection-only mode. We do not block in observe mode either, but the dedicated rule's match must appear in the record | Designed |
| Very many or very large headers and cookies | Envoy limits total header size (60 KiB by default) and header count (100 by default) and rejects beyond them; every header that gets through is inspected, with no "first N only" | Designed |
| Very many or very long arguments | The Core Rule Set does not limit argument count or length by default. The default policy has to set limits | New requirement |
| Uploaded file content | File content does not pass through the rule engine; only the name, type and size are checked | Limitation (design trade-off) |

### B. HTTP 帧边界歧义（请求走私）/ Ambiguous HTTP framing (request smuggling)

| 手法 | 对策 | 状态 |
|---|---|---|
| 同时带 `Content-Length` 与 `Transfer-Encoding`，前后端取不同的那个 | Envoy 默认拒绝这种消息。控制面不提供打开 `allow_chunked_length` 的途径 | 已设计 |
| HTTP/2 转 HTTP/1.1 时注入帧边界 | 由 Envoy 的编解码器负责；我们不修改、不绕过它，并跟随其安全更新 | 已设计（依赖 Envoy） |
| 带下划线的请求头名被后端当作连字符 | Envoy 默认允许。默认策略应丢弃或拒绝这类请求头 | 新增要求 |
| HTTP/1.0、绝对形式的请求目标 | HTTP/1.0 在 Envoy 里默认关闭，保持关闭 | 已设计 |

| Technique | Counter-measure | Status |
|---|---|---|
| Both `Content-Length` and `Transfer-Encoding` present, with front and back end honouring different ones | Envoy rejects such messages by default. The control plane offers no way to turn on `allow_chunked_length` | Designed |
| Injecting a frame boundary when HTTP/2 is translated to HTTP/1.1 | Handled by Envoy's codecs; we neither patch nor bypass them, and we follow its security updates | Designed (relies on Envoy) |
| Header names with underscores read as hyphens by the backend | Envoy allows them by default. The default policy should drop or reject such headers | New requirement |
| HTTP/1.0 and absolute-form request targets | HTTP/1.0 is off by default in Envoy and stays off | Designed |

### C. 路径写法差异 / Path spelling differences

Envoy 的路径规范化**默认是关闭的**：`normalize_path` 默认 false，`merge_slashes` 默认 false，转义的斜杠（`%2F`、`%5C`）默认原样保留。不显式打开，按路径绑定的策略和按路径写的规则都可以用另一种写法绕开。

| 手法 | 对策 | 状态 |
|---|---|---|
| `/a/../admin`、`/./admin` | 控制面默认打开 `normalize_path` | 新增要求 |
| `//admin` | 控制面默认打开 `merge_slashes` | 新增要求 |
| `/a%2Fadmin`、`%5C` | 默认拒绝带转义斜杠的路径（`REJECT_REQUEST`）。这个设置在 Envoy 里属于整个监听器，不能按路由；需要保留的网关显式放开 | 新增要求 |
| `/admin` 的规则被 `/administrator` 命中或绕开 | 路由按路径段匹配前缀（`path_separated_prefix`），不按字符串前缀 | 新增要求 |
| `Host` 带端口或尾随点，匹配不上具名虚拟主机而落到通配路由 | 去掉尾随点（`strip_trailing_host_dot`）；Host 原样转发，端口不去掉（监听器自己的也不去），选虚拟主机时忽略端口（`ignore_port_in_host_matching`）；畸形的 authority（端口不是数字、含 `@`、逗号等）由守卫路由回 400。原因：Gateway API 要求 Host 里的端口不参与匹配、后端收到客户端发来的 Host。规则与事件因此看到客户端发来的端口；重定向如何处理它见 `docs/design/gateway-api.md` 第 3 节 | 新增要求 |
| 大小写、尾随点或空格、`;` 路径参数 | 这些是后端特有的解释，网关无法替后端决定。路径条件按字节精确匹配；需要大小写不敏感的策略显式声明 | 局限，需在策略文档里写明 |
| 规则里对路径再做规范化 | 规则可以用路径规范化转换函数 | 已实现 |

Envoy's path normalisation is **off by default**: `normalize_path` defaults to false, `merge_slashes` defaults to false, and escaped slashes (`%2F`, `%5C`) are kept unchanged. Unless they are turned on explicitly, a policy bound to a path and a rule written for a path can both be side-stepped with another spelling.

| Technique | Counter-measure | Status |
|---|---|---|
| `/a/../admin`, `/./admin` | The control plane turns `normalize_path` on by default | New requirement |
| `//admin` | The control plane turns `merge_slashes` on by default | New requirement |
| `/a%2Fadmin`, `%5C` | Paths with escaped slashes are rejected by default (`REJECT_REQUEST`). In Envoy this setting belongs to the whole listener and cannot differ per route; a gateway that needs such paths opts out explicitly | New requirement |
| A rule for `/admin` hit or side-stepped by `/administrator` | Routes match a prefix by path segment (`path_separated_prefix`), not by string prefix | New requirement |
| A `Host` with a port or a trailing dot failing to match its named virtual host and falling through to the wildcard route | A trailing dot is removed (`strip_trailing_host_dot`); Host is forwarded as sent, with no port removed (the listener's own included), and the port is ignored when picking the virtual host (`ignore_port_in_host_matching`); a malformed authority (a non-numeric port, an `@`, a comma and the like) gets 400 from the guard route. Why: Gateway API wants the port in Host left out of matching and the backend to receive the Host the client sent. Rules and events therefore see the port the client sent; how redirects deal with it is in section 3 of `docs/design/gateway-api.md` | New requirement |
| Letter case, trailing dots or spaces, `;` path parameters | These are backend-specific readings that a gateway cannot decide on the backend's behalf. Path conditions match bytes exactly; a policy that needs case-insensitive matching says so | Limitation, to be stated in the policy documentation |
| Normalising the path again inside a rule | Rules can use the path-normalisation transformations | Implemented |

### D. 请求体类型混淆 / Body type confusion

| 手法 | 对策 | 状态 |
|---|---|---|
| 声明一种类型、实际是另一种，让 WAF 选错解析器 | 解析器只按 `Content-Type` 的完整媒体类型选择，不做前缀或包含匹配 | 已实现 |
| `Content-Type` 有两种读法：多个头；值里有逗号（引号内的除外，认转义） | 后端信哪一个无从得知。默认放行、记 `body-malformed` 并扫原始内容；`ambiguous_content_type block` 可按路由配回拒绝。默认规则移除了只看类型的 920420、920470、920480、920530、920620、921421、921422，否则开关不起作用。只有一个声明、只是写得不规范（带空白、整体加引号、缺子类型、为空）的，按未解析处理，由策略决定；按空白截断类型的后端可能把它读成表单。**改成未知类型后，语义层范围外的攻击（PHP、SSRF、LDAP 等只有规则查的）全部失去检测**，这是放行默认值的代价 | 已实现 |
| 用 `charset` 声明一种后端会转码、WAF 不认识的编码 | 默认规则移除了 920480、920530。写了多个，或名单上不兼容 ASCII 的（UTF-16/32、UTF-7、EBCDIC 等）按歧义处理：放行、记 `body-malformed`、扫原始内容，`ambiguous_content_type block` 可配回拒绝。其他按 ASCII 读 | 已实现。局限：这些编码不解码，UTF-7、EBCDIC 里的攻击查不到；名单外的写法没有信号 |
| 不带 `Content-Type` 或类型未知的请求体 | 引擎在裁决里标出「请求体未被解析」，默认放行并记录，同时把原始内容切片交给语义层，高置信命中才拦（`raw_scan`）。攻击规则不扫原始内容，因为实测误报过高。`unparsed_body block` 可按路由配回拒绝。要接受某一种这类请求体又要过攻击规则，按类型加一条 `ctl:requestBodyProcessor=URLENCODED` 的规则（网关自带的 `mxwaf-defaults.conf` 对 `text/plain` 这样做），引擎会把它按表单读给规则，并出 `body-read-as-form` 信号。规则集的开关 `tx.enforce_bodyproc_urlencoded=1` 也能做到，但它不看类型，所有不解析的请求体（包括没写类型的）都按表单读，不建议用。按表单切开不等于按后端的真实格式解析，后端若把它当 JSON 读，检测比按 JSON 解析时弱 | 已实现 |
| 压缩的请求体（`Content-Encoding`） | 不解压（炸弹风险）。默认放行并记 `body-encoded`。有格式标记、又没有 32 字节以上连续明文的算压缩内容，真正压缩过的内容等于没检查，这是已知绕过；其余按明文读，因为编码只是客户端的声明。`encoded_body block` 可按路由配回拒绝。默认规则让 920450 不再看这个头 | 已实现 |

| Technique | Counter-measure | Status |
|---|---|---|
| Declaring one type while sending another, so that the WAF picks the wrong parser | The parser is chosen by the full media type of `Content-Type` only, never by a prefix or substring match | Implemented |
| A `Content-Type` with two readings: several headers; a comma in the value (outside quotes, escapes understood) | There is no telling which one the backend believes. By default it passes, counted as `body-malformed`, with its raw content scanned; `ambiguous_content_type block` refuses per route. The default rules drop 920420, 920470, 920480, 920530, 920620, 921421 and 921422, which look only at the type, as the setting would otherwise decide nothing. **A client that changes the type to an unknown one escapes all detection outside the semantic layer (PHP, SSRF, LDAP and others only rules look for)**, the price of passing by default. A single declaration that is merely badly written (blanks, quoted as a whole, no subtype, empty) counts as unparsed and is left to the policy; under a record-only policy a backend that cuts the type at a blank may read it as a form | Implemented |
| A `charset` naming an encoding the backend will transcode and the WAF does not know | The default rules drop 920480 and 920530. Several of them, or one on the list that is not compatible with ASCII (UTF-16/32, UTF-7, EBCDIC and others), count as ambiguous: passed, counted as `body-malformed`, raw content scanned, and `ambiguous_content_type block` refuses. Others are read as ASCII | Implemented. Limits: these encodings are not decoded, so an attack in UTF-7 or EBCDIC is not found; spellings off the list give no signal |
| A body with no `Content-Type` or an unknown type | The engine flags "body not parsed" in the verdict, and by default passes and records it, while its raw content is cut into pieces for the semantic layer and only a high-confidence finding blocks (`raw_scan`). The attack rules do not scan raw content, as they measured too many false positives. `unparsed_body block` refuses per route. To accept one such type and still put it through the attack rules, add a rule with `ctl:requestBodyProcessor=URLENCODED` for that type (the gateway's own `mxwaf-defaults.conf` does this for `text/plain`): the engine then reads it as a form for the rules and reports `body-read-as-form`. The rule set's switch `tx.enforce_bodyproc_urlencoded=1` does it as well, but it does not look at the type: every body that is not parsed, untyped ones included, is read as a form, so it is not advised. Cutting a body as a form is not parsing it in the format the backend reads; if the backend reads it as JSON, detection is weaker than when it is parsed as JSON | Implemented |
| A compressed body (`Content-Encoding`) | It is not undone, for fear of bombs. By default it passes, counted as `body-encoded`. With a format's mark and no stretch of 32 bytes of plain text it counts as compressed, so truly compressed content goes uninspected, a known way round; anything else is read as text, since only the client says it is encoded. `encoded_body block` refuses per route. The default rules keep 920450 off this header | Implemented |

### E. multipart 解析差异 / Multipart parsing differences

| 手法 | 对策 | 状态 |
|---|---|---|
| 边界的引号、空白、重复；缺少结束边界；边界前后的多余数据 | 严格解析器：只接受一种读法（整份请求体一种换行，文件内容里出现「裸换行加边界」也算混用；`boundary` 参数不带引号时只能是字母、数字和 `'+_-.`，带引号时不能有反斜杠；边界行不带多余内容、必须有结束边界、前后没有多余数据），其余一律报错；报错按 `malformed_body` 处理：默认 `scan` 放行并记 `body-malformed`、扫原始内容，`malformed_body block` 可按路由配回拒绝。不做「尽量解析」 | 已实现 |
| `Content-Disposition` 的多种写法（重复的 `filename`、`filename*`、引号不配对） | 重复的参数、带 `*` 的扩展参数、`=` 两侧有空白、无引号值含特殊字符、引号不配对：一律报错。空文件名的分段内容照常检查，因为有的后端把它当普通字段 | 已实现 |
| 分段自带的头里声明编码 | 分段头作为变量提供给规则 | 已实现 |
| 文件数量超限 | 分段数计入参数个数上限；每个分段的头部行数、行长、参数个数有上限 | 已实现 |

这是公开研究里被绕过最多的一块，也是自研引擎最容易低估的工作量。实现时要配一套专门的差异测试语料。

| Technique | Counter-measure | Status |
|---|---|---|
| Quoting, white space or repetition in the boundary; a missing final boundary; stray data before or after the parts | A strict parser: one reading only (one kind of line break for the whole body, and a bare line feed followed by the boundary inside a file's content counts as mixing them; an unquoted `boundary` parameter may hold only letters, digits and `'+_-.`, a quoted one no backslash; nothing extra on a boundary line, a closing boundary present, no stray data before or after); everything else is an error, and the error goes by `malformed_body`: `scan` by default, passing and recording `body-malformed` with the raw content scanned, while `malformed_body block` refuses per route. No best-effort parsing | Implemented |
| Variant spellings of `Content-Disposition` (repeated `filename`, `filename*`, unbalanced quotes) | A repeated parameter, an extended (`*`) parameter, blanks around `=`, an unquoted value with special characters, unbalanced quotes: all errors. The content of a part with an empty file name is inspected like a field, since some backends read it as one | Implemented |
| A part declaring an encoding in its own headers | Part headers are offered to rules as a variable | Implemented |
| Too many files | Parts count towards the argument limit; the number of header lines per part, their length and the number of parameters are bounded | Implemented |

This is the area that published research has evaded most often, and the part of a purpose-built engine whose effort is most easily underestimated. It needs its own corpus of parsing-difference tests.

### F. JSON 与 XML / JSON and XML

| 手法 | 对策 | 状态 |
|---|---|---|
| 重复的键，前后端取不同的一个 | 重复键的每个值都检查，不合并 | 已实现 |
| 超深嵌套、超多成员 | 深度上限 64 层；值的个数计入参数个数上限；展开后的名字与值的总量有上限。超过即拒绝 | 已实现 |
| 不合规范的 JSON（注释、尾随逗号、非法转义），宽松的后端仍会接受 | 严格解析；不合标准即报「请求体格式错误」（`body-malformed`），按 `malformed_body` 处理：默认 `scan` 放行并扫原始内容，`malformed_body block` 可按路由配回拒绝 | 已实现 |
| 利用数据库的 JSON 语法构造注入检测器不认识的语句 | 取决于注入检测器与规则集的更新 | 局限 |
| XML 外部实体、实体膨胀 | 带内部子集或外部标识符（`SYSTEM`、`PUBLIC`）的文档类型，解析器一概拒绝处理，绝不展开实体、绝不去取外部定义（这是对 XXE 的实际防护）：前者能声明实体与属性默认值，后端读到的文本就不再是文档里的文本；后者指向后端解析器可能去取的外部定义，既是替发送者发出的请求，也带来没经过检查的声明。非 UTF-8 的编码声明、未声明的实体同样拒绝处理。拒绝处理后记 `body-malformed`，请求本身按 `malformed_body` 处理：默认 `scan` 放行并扫原始内容，`malformed_body block` 可按路由配回拒绝 | 已实现 |
| 把载荷放在 XML 的元素名或属性名里（例如某些反序列化攻击把类名写成元素名） | 规则只看到文本与属性值，看不到名字；规则集自己的回归用例也要求名字不触发规则。计划由语义层检查名字 | 局限 |

| Technique | Counter-measure | Status |
|---|---|---|
| Duplicate keys, with front and back end taking different ones | Every value of a repeated key is inspected; nothing is merged | Implemented |
| Extreme nesting depth or member counts | Depth is limited to 64; values count towards the argument limit; the total size of flattened names and values is bounded. Beyond any of these the request is rejected | Implemented |
| Non-conforming JSON (comments, trailing commas, invalid escapes) that a lenient backend still accepts | Strict parsing; anything outside the standard is a malformed body (`body-malformed`) and goes by `malformed_body`: `scan` by default (passed, raw content scanned), `malformed_body block` refuses per route | Implemented |
| Using a database's JSON syntax to build statements the injection detector does not know | Depends on updates to the injection detector and the rule set | Limitation |
| XML external entities, entity expansion | A document type with an internal subset or an external identifier (`SYSTEM`, `PUBLIC`) is refused by the parser, which never expands entities or fetches an external definition (the actual XXE defence). The first can declare entities and default attribute values; the second names an external definition the backend's parser may fetch, which is a request made on the sender's behalf and brings declarations that were never inspected. Either way the text a backend reads is no longer the text in the document. An encoding declaration other than UTF-8 and a reference to an undeclared entity are refused the same way. The body is then recorded as `body-malformed` and goes by `malformed_body`: passed and raw-scanned by default (`scan`), refused per route with `malformed_body block` | Implemented |
| Placing the payload in an XML element or attribute name (some deserialisation attacks write a class name as an element name) | Rules see text and attribute values only, not names; the rule set's own regression cases require that names do not trigger rules. Names are to be checked by the semantic layer | Limitation |

### G. 重复参数 / Repeated parameters

| 手法 | 对策 | 状态 |
|---|---|---|
| 同名参数出现多次，把载荷拆开或放在 WAF 不看的那一个里 | 参数是列表不是映射：每一次出现都单独检查 | 已实现 |
| 后端把同名参数拼接后才构成攻击 | 逐个检查发现不了拼接后的结果。高严格级别的规则会对重复参数本身报警 | 局限 |

| Technique | Counter-measure | Status |
|---|---|---|
| The same parameter name several times, splitting the payload or hiding it in the occurrence the WAF ignores | Arguments are a list, not a map: every occurrence is inspected on its own | Implemented |
| The backend concatenates the occurrences, and only the result is an attack | Inspecting one at a time cannot see the concatenation. Rules at higher strictness levels flag the repetition itself | Limitation |

### H. 编码与混淆 / Encoding and obfuscation

| 手法 | 对策 | 状态 |
|---|---|---|
| 多重 URL 编码 | 引擎只解一次，与后端一致；规则按需再解，并可用 `multiMatch` 同时检查每一层 | 已实现 |
| `%uXXXX`、全角字符 | `urlDecodeUni` | 已实现（行为未对照参考实现） |
| 非法或过长的 UTF-8 | 字节级的编码校验操作符；值全程是字节，不经过有损的字符串转换 | 已实现 |
| 空字节、控制字符 | 字节范围校验；去除或替换空字节的转换函数 | 已实现 |
| HTML 实体、JavaScript / CSS 转义、命令行与 SQL 注释混淆 | 对应的转换函数 | 已实现 |
| 大小写、空白变体 | 小写与空白处理的转换函数 | 已实现 |

| Technique | Counter-measure | Status |
|---|---|---|
| Multiple layers of URL encoding | The engine decodes once, as a backend does; rules decode further as needed and can use `multiMatch` to test every layer | Implemented |
| `%uXXXX`, full-width characters | `urlDecodeUni` | Implemented (behaviour not yet checked against a reference implementation) |
| Invalid or overlong UTF-8 | A byte-level encoding-validation operator; values stay bytes throughout and never pass through a lossy text conversion | Implemented |
| Null bytes, control characters | Byte-range validation; transformations that remove or replace null bytes | Implemented |
| HTML entities, JavaScript and CSS escapes, command-line and SQL comment obfuscation | The corresponding transformations | Implemented |
| Letter case, white-space variants | Lower-casing and white-space transformations | Implemented |

### I. 不经过检查的通道 / Channels that are not inspected

| 通道 | 处理 | 状态 |
|---|---|---|
| WebSocket 升级后的帧 | 不检查；只做连接数与速率限制 | 局限（已定的设计取舍） |
| gRPC 的 protobuf 消息体 | 不解析。默认整个请求按「请求体不解析」处理（放行并记录）；路由配 `grpc_body headers_only` 时只按请求头判定，消息体不检查，出未检查事件（`envoy-module.md`） | 局限 |
| 响应体 | 默认不检查，按路由可开 | 局限（默认） |
| 绕过网关直接访问后端 | 回源身份校验（密钥头或双向 TLS）是一期功能；后端的网络策略应只接受来自网关的流量 | 已设计 |
| HTTP/3 | 不支持，因此不存在这一路径 | 非目标 |

| Channel | Handling | Status |
|---|---|---|
| WebSocket frames after the upgrade | Not inspected; only connection and rate limits apply | Limitation (a decided trade-off) |
| gRPC protobuf message bodies | Not parsed. By default the whole request is treated as a body that is not parsed (passed and recorded); with `grpc_body headers_only` on the route it is decided on its headers, the message body is not inspected, and an uninspected event is reported (`envoy-module.md`) | Limitation |
| Response bodies | Not inspected by default; can be enabled per route | Limitation (by default) |
| Reaching the backend directly, around the gateway | Origin authentication (a shared-secret header or mutual TLS) is a phase-one feature; the backend's network policy should accept traffic from the gateway only | Designed |
| HTTP/3 | Not supported, so the path does not exist | Non-goal |

### J. 配置造成的缺口 / Gaps created by configuration

| 缺口 | 对策 | 状态 |
|---|---|---|
| 新服务没有绑定防护 | 策略挂在 Gateway 上自动覆盖其下所有路由 | 已设计 |
| 长期停留在观测模式，以为有防护 | 观测超期告警 | 已设计 |
| 例外写得过宽 | 例外必须在更具体的一层显式写出，并进审计记录 | 已设计 |
| 用客户端可以伪造的 `X-Forwarded-For` 做白名单或限速 | 客户端地址只取自连接，或按显式配置的可信跳数从右侧取 | 已设计 |
| 规则写错了却照常加载 | 规则文件有任何诊断则整体拒绝加载，沿用上一版 | 已实现 |
| 规则用到引擎不支持的功能，被悄悄跳过 | 整条不执行，并逐条列在加载报告里 | 已实现 |

| Gap | Counter-measure | Status |
|---|---|---|
| A new service with no protection attached | A policy attached to a Gateway covers every route under it automatically | Designed |
| Staying in observe mode indefinitely while believing the service is protected | An alert when observe mode is overdue | Designed |
| Exemptions that are too broad | An exemption must be written explicitly at a more specific level and appears in the audit trail | Designed |
| Allow-listing or rate limiting on an `X-Forwarded-For` the client can forge | The client address comes from the connection only, or from the right of the header by an explicitly configured number of trusted hops | Designed |
| A mistyped rule that loads anyway | A rule file with any diagnostic is refused as a whole and the previous version stays in use | Implemented |
| A rule using something the engine does not support, skipped quietly | The rule does not run at all and is listed in the load report | Implemented |

---

## 5. 出错时怎么办 / What happens on failure

让 WAF 出错或超时，然后利用它「出错就放行」的默认行为，本身就是一种规避手法。

| 情况 | 行为 | 状态 |
|---|---|---|
| 引擎处理单个请求时出错或超时 | **默认放行**，按路由可改为拒绝。每次放行都计数并可告警 | 已设计 |
| 请求体解析失败 | 不算引擎出错：置错误标志，由规则决定，默认策略拒绝 | 已设计 |
| 规则加载失败 | 拒绝新规则，沿用上一版 | 已实现（引擎侧） |
| 模块 panic | 在边界拦截，只影响当前请求 | 已设计 |

默认放行是为可用性做的取舍，它的代价要靠三件事压住：

1. **让出错变得罕见**。处理不可信输入的路径上不 panic；正则用线性时间的引擎，不存在靠构造输入拖垮匹配的问题；所有随输入增长的工作都有上限（大小、数量、深度、耗时）。参数个数、JSON 与 XML 的深度、展开后的体积、multipart 头部都有上限；单请求耗时上限**尚未实现**。
2. **让出错可见**。放行次数是指标，有告警。
3. **敏感路由改为拒绝**。

Making a WAF fail or time out, and then relying on its "allow on error" default, is an evasion technique in its own right.

| Situation | Behaviour | Status |
|---|---|---|
| The engine fails or times out on one request | **Allowed by default**; a route can switch to reject. Every such pass is counted and can raise an alert | Designed |
| The body fails to parse | Not an engine failure: an error flag is set and the rules decide; the default policy rejects | Designed |
| A rule set fails to load | The new rules are refused and the previous version stays in use | Implemented (engine side) |
| The module panics | Caught at the boundary; only the current request is affected | Designed |

Allowing by default is a trade-off made for availability, and three things keep its cost down:

1. **Failures must be rare.** No panics on paths that handle untrusted input; regular expressions run on a linear-time engine, so matching cannot be stalled by crafted input; every piece of work that grows with the input is bounded (size, count, depth, time). The number of arguments, the depth of JSON and XML, the flattened size and multipart headers are bounded; a bound on per-request time is **not built yet**.
2. **Failures must be visible.** The number of passes is a metric with an alert.
3. **Sensitive routes switch to reject.**

---

## 6. 这种检测做不到什么 / What this kind of detection cannot do

- **没有特征的攻击**：规则检测的是已知攻击的形态。全新的手法、针对某个应用的专门载荷，可能不命中任何规则。
- **业务逻辑问题**：越权、支付金额篡改、接口滥用，从单个请求的形态上看不出来。
- **认证与会话问题**：撞库、弱口令、会话固定。限速能缓解一部分，不是检测。
- **不经过检查的通道**：见第 4 节 I。
- **后端特有的解析行为**：见第 4 节 C、G。
- **误报**：规则越严格误报越多。上线靠观测期调优，不是装上就准。

第一期明确不做的：人机验证、页面动态加密、机器人识别、自研语义分析。

- **Attacks without a signature**: rules detect the shape of known attacks. A new technique, or a payload written for one application, may match no rule.
- **Business-logic flaws**: privilege escalation, tampering with a payment amount or abuse of an endpoint cannot be told from the shape of a single request.
- **Authentication and session problems**: credential stuffing, weak passwords, session fixation. Rate limiting mitigates some of it; that is not detection.
- **Channels that are not inspected**: see section 4, I.
- **Backend-specific parsing**: see section 4, C and G.
- **False positives**: stricter rules produce more of them. Going live depends on tuning during an observation period; it is not accurate out of the box.

Explicitly out of scope for phase one: human verification, dynamic page encryption, bot detection, and a custom semantic-analysis engine.

---

## 7. 怎么验证这些对策有效 / How the counter-measures are verified

| 手段 | 验证什么 | 状态 |
|---|---|---|
| 规则集回归用例（5231 个） | 该命中的命中，不该命中的不命中 | 已实现（直接调用引擎；经整个网关的端到端测试未实现） |
| 与成熟参考实现的差分测试 | 同一请求的裁决是否一致 | 未实现 |
| 解析差异语料 | 第 4 节 D–F 的每一种写法是否都被拒绝或置了标志 | 未实现 |
| 模糊测试 | 规则解析器、请求体解析器、转换函数不崩溃、不超时 | 未实现 |
| 端到端规避测试 | 整个网关（Envoy 配置 + 引擎）对第 4 节每一类的表现 | 未实现 |

第 4 节里标为「新增要求」的每一项，在进入控制面设计之前都需要先有对应的端到端测试用例。

| Means | What it verifies | Status |
|---|---|---|
| The rule set's regression cases (5231) | What must match does, and what must not does not | Implemented (calling the engine directly; end to end through the whole gateway not built) |
| Differential testing against a mature reference implementation | Whether the verdict for the same request agrees | Not built |
| A corpus of parsing differences | That every spelling in section 4, D–F is rejected or flagged | Not built |
| Fuzzing | That the rule parser, body parsers and transformations neither crash nor stall | Not built |
| End-to-end evasion tests | How the whole gateway (Envoy configuration plus engine) behaves for each class in section 4 | Not built |

Every item marked "new requirement" in section 4 needs an end-to-end test case before it enters the control-plane design.

---

## 8. 出处 / Sources

查阅日期 2026-10-13。Consulted on 2026-10-13.

- Envoy，HTTP connection manager 配置（`normalize_path`、`merge_slashes`、`path_with_escaped_slashes_action`、`max_request_headers_kb`、`xff_num_trusted_hops`）：<https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/network/http_connection_manager/v3/http_connection_manager.proto>
- Envoy，协议选项（`allow_chunked_length`、`accept_http_10`、`headers_with_underscores_action`、`max_headers_count`）：<https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/core/v3/protocol.proto>
- OWASP 核心规则集，paranoia level：<https://coreruleset.org/docs/2-how-crs-works/2-2-paranoia_levels/>
- OWASP 核心规则集，2022-09-19 安全公告（CVE-2022-39955 至 39958，请求体类型与字符集相关）：<https://coreruleset.org/20220919/crs-version-3-3-3-and-3-2-2-covering-several-cves/>
- ModSecurity v3 参考手册（请求体上限、只观测模式下的超限处理、参数个数上限、JSON 深度上限）：<https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v3.x)>
