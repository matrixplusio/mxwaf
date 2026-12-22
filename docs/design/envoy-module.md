# Envoy 模块 / The Envoy module

每一节先中文、后英文，内容一致。没有实际验证过的内容标为「未验证」。

Each section is written in Chinese first, then English, with the same content. Anything that has not actually been verified is marked "unverified".

代码在 `crates/envoy-module/`。引擎本身见 [engine.md](engine.md)，整体架构见 [architecture.md](architecture.md)。

The code is in `crates/envoy-module/`. The engine itself is described in [engine.md](engine.md), the overall architecture in [architecture.md](architecture.md).

---

## 1. 它是什么 / What it is

一个动态库，由 Envoy 加载进自己的进程，作为名叫 `mxwaf` 的 HTTP 过滤器运行。它把每个请求和响应交给引擎，再把引擎的裁决变成 Envoy 的动作：放行、暂扣、或者直接回复客户端。HTTP 的解析完全由 Envoy 做，模块不解析任何协议。

- Envoy 钉在 1.39.6。模块用 Envoy 官方的 Rust SDK 构建，SDK 取自同一个版本的源码。二者的接口版本不一致时 Envoy 只写一条警告、照样加载，所以「版本一致」靠的是镜像构建把两者钉在一起，不能把这个库放进别的版本的 Envoy。升级 Envoy 必须重新构建并重跑回归。
- 网关镜像 = 上游 Envoy 镜像 + 这一个库 + 钉死版本的核心规则集（`deploy/Dockerfile`）。不修改 Envoy。规则集在 `/etc/mxwaf/crs/`：`crs-setup.conf`、`rules/` 目录与许可证；配置按这个路径引用，并可用 `rules_sha256` 钉住内容。

A shared library that Envoy loads into its own process and runs as an HTTP filter named `mxwaf`. It hands each request and response to the engine and turns the engine's decision into something Envoy does: let through, hold back, or answer the client directly. Parsing HTTP is entirely Envoy's job; the module parses no protocol.

- Envoy is pinned to 1.39.6. The module is built with Envoy's official Rust SDK, taken from the source of that same release. When the interface versions differ Envoy only logs a warning and loads the module anyway, so the match rests on the image build pinning both together; the library must not be put into another Envoy release. Upgrading Envoy means rebuilding and rerunning the regression.
- The gateway image is the upstream Envoy image plus this one library and the Core Rule Set at a pinned version (`deploy/Dockerfile`). Envoy is not modified. The rule set is under `/etc/mxwaf/crs/`: `crs-setup.conf`, the `rules/` directory and the licence; a configuration names them there and can pin their contents with `rules_sha256`.

---

## 2. 一个请求经过的步骤 / What happens to one request

| 步骤 | 模块做什么 |
|---|---|
| 请求头到达 | 读出方法、路径、协议、请求头、来源地址。没有请求体的请求当场裁决；有请求体的先扣住，一个字节也不转发 |
| 请求体到达 | 逐段收集，到上限为止。收完或超过上限时裁决。放行则把扣住的请求头和请求体一起放出去；拦截则直接回复客户端，后端什么都收不到 |
| 响应头到达 | 需要检查响应体的先扣住；不需要的当场裁决 |
| 响应体到达 | 逐段收集，到上限为止，然后裁决。拦截时客户端收到的是模块的回复，不是后端的响应 |

请求阶段与响应阶段共用同一次检查：规则在请求里记下的变量，到检查响应时还在。

被拦截的客户端只收到状态码和一句「Request blocked.」，不透露命中了什么；浏览器打开页面（导航）时改为一张拦截页，见第 6b 节。

**来源地址**取 Envoy 认定的下游地址。连接管理器没有设 `use_remote_address: true` 时，Envoy 会从 `X-Forwarded-For` 里取这个地址，也就是客户端说了算，按地址放行的规则随之失效。网关必须设 `use_remote_address: true`，前面还有可信代理时再配可信跳数。地址解析不出来（如 Unix 套接字）时规则拿不到地址，目前没有计数。

| Step | What the module does |
|---|---|
| Request headers arrive | Reads the method, path, protocol, headers and source address. A request without a body is decided at once; one with a body is held, and not a byte is forwarded |
| Request body arrives | Collected piece by piece, up to the limit. Decided at the end of the body or when the limit is passed. If allowed, the held headers and body go out together; if blocked, the client is answered directly and the backend receives nothing |
| Response headers arrive | Held if the response body is to be inspected; decided at once otherwise |
| Response body arrives | Collected piece by piece, up to the limit, then decided. When blocked, the client receives the module's answer, not the backend's response |

The request and the response belong to one inspection: variables that rules set while looking at the request are still there when they look at the response.

A blocked client receives the status code and the words "Request blocked.", with nothing about what matched; a browser navigating to a page is shown a block page instead, see section 6b.

The **source address** is the downstream address as Envoy determines it. Unless the connection manager sets `use_remote_address: true`, Envoy takes it from `X-Forwarded-For`, which is to say from the client, and rules that allow by address stop meaning anything. The gateway must set `use_remote_address: true`, plus the number of trusted hops when trusted proxies stand in front of it. When the address cannot be read (a Unix socket, say) rules have no address to test; this is not counted yet.

---

## 3. 不交给引擎就放过去的东西 / What passes without the engine reading it

表里有原因标签的计入 `mxwaf_uninspected`；截断由引擎出信号，进裁决日志。

| 情况 | 行为 | 原因标签 |
|---|---|---|
| 请求体超过上限 | 引擎只看到开头，并被告知「被截断」；按策略拦截或只检查开头 | 由引擎出信号 `body-truncated` |
| 响应体超过上限 | 按开头裁决，其余放行，引擎出信号 `response-body-truncated` | 同左 |
| 响应体检查没开（默认） | 只检查响应头 | `response-body-off` |
| 响应的内容类型不在检查名单里 | 只检查响应头 | `response-body-type` |
| 响应体被压缩（`Content-Encoding`） | 只检查响应头。规则要看的是应用写出的内容，压缩后的字节匹配不出任何东西 | `response-body-encoded` |
| 协议升级成功之后（WebSocket、`CONNECT`） | 之后的字节不是 HTTP，不检查 | `tunnel` |
| 请求尾部字段（trailers） | 不检查，原样到后端。引擎目前没有这个概念 | 无计数，属已知局限 |
| 请求还没裁决，就有别的东西先回复了 | 回复照发；扣住的请求不再放出，后续请求数据丢弃 | `answered-before-decision` |
| 来源要出示通行令牌，没有有效的 | 不进引擎，回 302 或 429（`behavior.md` 第 7 节） | `behavior-challenge-missing`、`behavior-challenge-invalid`、`behavior-challenge-expired` |
| 路由要拒绝、又没有密钥校验令牌 | 不进引擎，回 403 | `behavior-challenge-unavailable` |
| 来源超过 `limit` 频率规则的阈值 | 不进引擎，回 429（`Retry-After`、`grpc-status: 8`）；只在开始被限时与此后每分钟写一个事件（`behavior.md` 第 13 节） | `behavior-rate-limited` |
| 代理拒绝删除请求里的通行令牌 | 回 500，不转发（没遇到过，防备 SDK 返回失败） | `pass-not-removed` |

响应体检查可以被请求方影响：客户端要求压缩、后端照做，响应体就不检查了。要检查响应体的路由应让后端不压缩，或在本过滤器之后再压缩。

Those with a reason label are counted in `mxwaf_uninspected`; truncation is reported by the engine as a signal and appears in the decision log.

| Situation | Behaviour | Reason label |
|---|---|---|
| Request body over the limit | The engine sees the beginning and is told it was cut off; the policy decides between blocking and inspecting the beginning only | The engine reports `body-truncated` |
| Response body over the limit | Decided on the beginning, the rest passes, the engine reports `response-body-truncated` | Same |
| Response-body inspection off (the default) | Only response headers are inspected | `response-body-off` |
| Response content type not on the inspected list | Only response headers are inspected | `response-body-type` |
| Response body is encoded (`Content-Encoding`) | Only response headers are inspected. Rules look for what the application wrote; nothing matches against compressed bytes | `response-body-encoded` |
| After a successful protocol switch (WebSocket, `CONNECT`) | What follows is not HTTP and is not inspected | `tunnel` |
| Request trailers | Not inspected; they reach the backend as they are. The engine has no notion of them yet | Not counted; a known limitation |
| Something answers before the request is decided | The answer goes out; the held request is not released, and request data that follows is dropped | `answered-before-decision` |
| The source has to show a pass and has no valid one | Does not reach the engine; answered 302 or 429 (section 7 of `behavior.md`) | `behavior-challenge-missing`, `behavior-challenge-invalid`, `behavior-challenge-expired` |
| The route refuses and there are no keys to check a pass with | Does not reach the engine; answered 403 | `behavior-challenge-unavailable` |
| The source is over a `limit` rate rule's threshold | Does not reach the engine; answered 429 (`Retry-After`, `grpc-status: 8`); an event only when it starts being limited and once a minute after (section 13 of `behavior.md`) | `behavior-rate-limited` |
| The proxy refuses to remove a pass from the request | Answered 500, nothing forwarded (not seen; guards against the SDK reporting failure) | `pass-not-removed` |

The requesting side can influence response-body inspection: a client asks for compression, the backend complies, and the body is not inspected. A route whose response bodies matter should have the backend not compress, or compress after this filter.

---

## 4. 协议升级 / Protocol upgrades

升级请求（`Upgrade` 加 `Connection: upgrade`，或 `CONNECT`）没有「结束」，握手又必须先到后端，所以只能凭请求头裁决后放行。这带来一个绕过方法：给一个普通的带请求体的请求加上升级请求头，让网关按「没有请求体」判断，而一个不理会升级的后端照常把后面的字节当请求体读。

模块的处理：

- 只有**没有声明请求体**（没有 `Content-Length` 大于 0，没有 `Transfer-Encoding`）的升级请求才按升级处理；声明了请求体的就是普通请求，照常扣住检查。
- 升级请求放行后，在后端确认切换（升级回 101，`CONNECT` 回 2xx）之前，客户端发来的任何数据都被拒绝（403），计入 `data-before-switch`。后端回了别的状态码，也就是不理会升级时，同样拒绝。
- 后端确认之后，双向数据不再检查。

「先发数据、不等确认」的客户端会因此被拒。这是有意的：两种读法里只接受一种。这一条在观测模式下同样拒绝，因为它不是规则的裁决，而是过滤器无法检查这些数据。

An upgrade request (`Upgrade` with `Connection: upgrade`, or `CONNECT`) has no end, and its handshake has to reach the backend first, so it can only be decided on its headers and let through. That opens a way around inspection: add upgrade headers to an ordinary request with a body, have the gateway judge it as having no body, and let a backend that ignores the upgrade read the following bytes as the body.

What the module does:

- Only an upgrade request that **declares no body** (no `Content-Length` above 0, no `Transfer-Encoding`) is treated as an upgrade; one that declares a body is an ordinary request, held and inspected as usual.
- After an upgrade request is let through, any data from the client is refused (403) until the backend confirms the switch (101 for an upgrade, 2xx for `CONNECT`), counted as `data-before-switch`. The same holds when the backend answers with another status, that is, ignores the upgrade.
- After the backend confirms, data in both directions is no longer inspected.

A client that sends data without waiting for the confirmation is refused as a result. This is deliberate: of two possible readings only one is accepted. It is refused in observe mode too, because it is not a rule's verdict: the filter cannot inspect that data.

---

## 5. 配置 / Configuration

两种文本，用同一个解析器读，都是每行一项 `名字 值`，第一行必须是 `version 1`：

- **过滤器配置**（`DynamicModuleFilter` 的 `filter_config`）：规则从哪来、各路由共用什么。
- **路由配置**（路由上 `typed_per_filter_config["mxwaf"]` 里的 `DynamicModuleFilterPerRoute`，`per_route_config_name` 与 `filter_name` 都是 `mxwaf`）：这条路由怎么检查。

不认识的名字、放错了文本的项、重复的单值项、解析不了的值、超过 64 KiB、含可打印 ASCII 与换行以外的字节（只有 `block_page_title`、`block_page_message`、`block_page_brand` 的值可以是任意 UTF-8 文字），都会让整份文本被拒绝，Envoy 不会带着它启动或切换。规则文件读不到、规则集编译失败、一条规则文件也没有，同样拒绝。

拒绝的范围比这一份文本大。实测（2026-10-31，本机一次，Envoy 1.39.4，从文件读 xDS）：
- 一条路由的路由配置被拒（例如漏写 `mode`；配了 `openapi_unavailable reject` 时接口定义编译失败、摘要对不上走的是同一条路），整个 RouteConfiguration 的这次 RDS 更新都被拒收（`rds.<名字>.update_rejected` 加 1），同一份里其它路由的改动也不生效，Envoy 继续用旧的。
- 过滤器配置被拒（例如规则文件的摘要对不上），整个监听器的这次 LDS 更新被拒收（`listener_manager.lds.update_rejected` 加 1），监听器里内联路由的改动同样不生效。
- 改回能用的文本后，下一次更新照常生效。
所以一份坏的规则或接口定义能挡住同一个网关所有路由的更新：控制面下发前要先预检（`mxwaf-rules`），只把能加载的下发。一次 LDS 更新里有多个监听器时，是只拒那一个还是整次都拒，**未验证**。

Envoy 为每条过滤器链各建一份过滤器配置（每个服务器名一份，可信代理模式下每个两份），规则相同。编译好的规则集在进程里共用：每次加载都重新读规则文件、算出每个 `rules` 项的 SHA-256，路径与摘要（按顺序）都相同就用已编译的那份，日志写「already compiled for another configuration」。磁盘上的文件变了，摘要就不同，会重新编译。没有任何配置再用的规则集随即释放。共用的只有规则集，事件输出等其余设置仍按各自的文本。实测（2026-10-19，本机一次，Envoy 1.39.4、规则集 v4.30.0、16 个监听器各挂一份相同的配置）：进程常驻内存从约 462 MB 降到约 100 MB，16 次加载里 15 次复用，各监听器照常拦截。

**过滤器配置**

| 名字 | 默认值 | 含义 |
|---|---|---|
| `rules` | 必填，可重复 | 规则文件，或目录（取其中的 `.conf` 与 `.data`，按文件名排序）；按出现顺序加载 |
| `rules_sha256` | 无 | 紧跟在它所属的 `rules` 后面，64 位小写十六进制。文件：文件内容的 SHA-256。目录：只看直接位于目录下、名字不以 `.` 开头、扩展名是小写 `conf` 或 `data` 的条目（跟随符号链接，必须是普通文件；名字必须是 UTF-8），按文件名排序，每个被取用的文件写一行「文件名、一个 NUL、该文件 SHA-256 的小写十六进制、一个换行」，对拼起来的整段算 SHA-256。要么每个 `rules` 都带，要么都不带；对不上就整份拒绝 |
| `response_body_type` | `text/plain`、`text/html`、`text/xml` | 检查哪些内容类型的响应体；可重复 |
| `behavior_window` | 60 | 行为层计数的窗口，秒，1 到 3600。整个过滤器一个值：同一来源的计数在所有路由间共用 |
| `behavior_max_sources` | 100000 | 行为层最多记多少个来源（1 到 10 000 000）；满了时请求淘汰最久没出现的；后端回答只能顶替两个窗口内没再出现的来源，否则这次不计；两种都出 `behavior-table-full` |
| `behavior_max_bans` | 100000 | 最多同时封禁多少个来源，另外也是最多同时要求验证多少个来源；满了新的封禁不生效，出 `behavior-ban-list-full`，并降为挑战。按 64 片平均分（每片是它除以 64 向上取整），每片里一条路由的作用域（`behavior_scope route`）最多占四分之一、所有路由作用域合起来最多四分之三，向下取整，所以不超过 192 时路由作用域放不下任何一条；路由作用域满了出 `behavior-route-ban-list-full`、`behavior-route-challenge-list-full` |
| `behavior_rate_max_entries` | 200000 | 频率规则的计数表最多记多少条（来源 × 规则，1 到 10 000 000），分 64 片，执行与观测路由各一张；片满时淘汰计数已衰减到阈值四分之一以下（或两个窗口没再出现）的记录，超过或接近阈值的不淘汰；没有可淘汰的，这次不计，计 `mxwaf_behavior{signal="behavior-rate-table-full"}`，信号每分钟最多出一次。改这一项换一张新的计数表，封禁与验证要求不受影响 |
| `behavior_release` | 无，可重复 | `<网段> <unix 秒>`：加载配置时，解除所有落在该网段内、并且开始（或最后一次续期）早于这个时间的封禁与验证要求，并清掉这些来源的计数（见 `behavior.md` 第 12 节）。网段写 `地址/长度` 或单个地址，IPv4 要写成 IPv4，长度以下不能有置位，最宽 IPv4 /16、IPv6 /32；时间是非负整数。最多 1024 条。时间比代理的时钟晚 60 秒以上的一条跳过（不拒收整份配置），进加载诊断、打限速的 warn 日志（每分钟最多一条），计 `mxwaf_behavior{signal="behavior-release-future"}`；其它写错的值整份拒绝。不进计数表的身份，表与其它来源的计数照常保留；同一条再下发不再生效。作用于进程里所有的表：一个 Envoy 进程服务一个 Gateway（控制面的部署如此）；手写配置让一个进程服务几个 Gateway 时，解封对它们全都生效 |
| `challenge_key_file` | 无 | 校验通行令牌的密钥文件，绝对路径，普通文件（跟随符号链接），每行 `kid base64url(32 字节)`，一到两行，只认 `\n`。读不了或格式错时整份配置被拒；运行中自动重载，失败保留旧密钥。见 `behavior.md` 第 7 节 |
| `challenge_max_lifetime` | 3600 | 令牌 `exp − iat` 的上限，秒，1 到 86400；要有 `challenge_key_file` |
| `signal_log` | `ids` | `ids`：每个裁决一行，只有编号。`full`：另外每个信号一行，带消息与匹配内容，字段写法与 ModSecurity 的日志相同。`full` 的行引用请求原文，可能含凭据，只用于测试与排障 |
| `block_page_title` | `请求已被拦截 · Request blocked` | 拦截页的标题，纯文本，最多 80 个字符 |
| `block_page_message` | `出于安全原因，这次请求没有送达网站。`（换行）`This request was stopped for security reasons and did not reach the site.` | 拦截页的说明，纯文本，最多 400 个字符（按转义还原后计）；`\n` 是换行，`\\` 是反斜杠，其余反斜杠写法报错 |
| `block_page_brand` | 无 | 拦截页顶部的站点名，纯文本，最多 80 个字符；不写就没有这一行 |
| `block_page_brand_line` | `on` | `on` 时页脚写「安全检测能力由 MXWAF 驱动 · Security by MXWAF」，`off` 不写 |
| `block_page_color` | `#165DFF` | 拦截页的主色，`#` 加 6 位十六进制 |
| `traffic_stats` | `off` | `on`：流量统计（[traffic-stats.md](traffic-stats.md)）。每个请求结束时按路由计数，汇报线程每分钟写 `summary`、每 5 秒写 `rate` 到 `event_log` 的同一目的地（另开一个发送端）；没有 `event_log` 时全部计 `unavailable`，启动时警告。`off` 时热路径不做任何事。下面三项只能与 `on` 一起写，否则整份拒绝。一个进程里按最后加载的配置汇报 |
| `traffic_routes_max` | 256 | 每个工作线程每分钟最多分开计的路由数（1 到 4096），多出的并进网关名下（路由为空），计 `mxwaf_traffic_folded` |
| `traffic_part_bytes` | 60000 | 一条消息的上限（1024 到 65507 字节）；装不下的单元丢弃，计 `mxwaf_events_dropped{type="summary",reason="oversize"}` |
| `traffic_hash_key` | 无 | HyperLogLog 的 SipHash-2-4 密钥，32 位小写十六进制（16 字节）。所有代理必须相同，草图才能合并；不写时进程自己随机生成并警告。值是秘密，报错时不复述 |

过滤器配置里也可以写下表的路由项，作为「路由上没有自己的配置时」用的策略，给不走控制面的部署用；这时 `mode` 必须写，只写 `config_version` 不算。用上这份默认策略的请求计 `default-route-policy`。不写的话，路由上缺配置的请求不检查放行（计 `no-route-policy`，第一次时写一条 warn 日志；没有开关配回拒绝，也不走 `max_body_bytes`、封禁与响应检查）。

Envoy 找路由配置时依次看路由、虚拟主机、路由表，用最近的一份；这个回退由 Envoy 做，模块分不出是哪一级。

请求根本不会被转发到后端时（模块看不到目标集群：没匹配到路由，或是 Envoy 自己回的重定向、直接响应），模块放行给 Envoy 自己回，计 `no-route`，之后的请求体不再放出。**这一判断的前提是模块紧挨在 router 之前**：中间若有能重新选路由的过滤器，或用了按需加载集群（on-demand CDS），被判为「不转发」的请求可能被改到一个有后端的路由上。控制面生成的过滤器链是 `[mxwaf, router]`。

**路由配置**

| 名字 | 默认值 | 含义 |
|---|---|---|
| `config_version` | 空 | 写配置的一方给的版本号，最多 64 个可打印字符；写进每个请求的动态元数据与每条裁决日志 |
| `route_namespace`、`route_name` | 空 | 路由所在命名空间与名字，写进事件；小写字母、数字、`-`、`.`，最多 253；只能写在路由自己的配置里 |
| `off_reason` | `off` | `mode off` 的路由为什么不检查：`off` 计 `route-off`，`no_policy` 计 `no-route-policy` |
| `mode` | 必填 | `observe` 只记录，`block` 拦截，`off` 不检查（只执行 `max_body_bytes`，计 `route-off`；MXWAF 控制面不在没有别的事可做的 `mode off` 路由上打开模块，这类请求就不计，见 controlplane.md 第 6 节）。不写就整份拒绝：漏写不能悄悄变成只记录 |
| `truncated_body` | `inspect_prefix` | 请求体超过检查上限时：`inspect_prefix`（检查开头，其余放行并记 `body-truncated`）或 `block` |
| `unparsed_body` | `record` | 请求体格式不被解析时：`record`（放行并记 `body-not-parsed`）或 `block` |
| `malformed_body` | `scan` | 请求体写坏（JSON、XML、multipart 读不下去）时：`scan`（能解析的查，其余看 `raw_scan`，记 `body-malformed`）或 `block` |
| `ambiguous_content_type` | `scan` | `Content-Type` 重复或含义不明时：`scan` 或 `block`。引擎与后端可能按不同格式读，配回 `block` 才能完全排除这种差异 |
| `too_many_arguments` | `scan` | 参数太多或嵌套太深时：`scan`（查上限以内的，记 `too-many-arguments`）或 `block` |
| `encoded_body` | `scan` | 请求带 `Content-Encoding` 时（不解压）：`scan`（记 `body-encoded`；以 gzip 开头且不带这个头的同样算。既有格式标记（gzip、zlib、zstd，brotli 看声明）、又没有 32 字节以上连续明文的，算压缩内容：不解析，放行。其余按明文读。二进制内容的原始扫描只读控制字符之间连续至少 16 字节的合法 UTF-8 并记 `raw-scan-partial`，语义 Block 路由也不因此拦。已知缺口：短于 16 字节的攻击藏在二进制里查不到；伪造标记、明文段都短于 32 字节且可打印字符不到六成时，规则看不到参数；不兼容 ASCII 的字符集（UTF-7、EBCDIC）不解码，名单外的写法按 ASCII 读）或 `block` |
| `raw_scan` | `semantic` | 读不懂的内容怎么扫：`semantic`（按 5 种切法交给语义层，合计最多 1.5 MiB、平均每种约 300 KiB，开头 128 KiB 都读到（例外：特制的宽文本加转义组合约读到 110 KiB，记 `raw-scan-truncated`），更后面的内容靠填充可以藏住；高置信命中拦，看不完记 `raw-scan-truncated`，`semantic` 为 `block` 或 `combine` 时拦，判为压缩内容的除外）或 `off`。独立于 `semantic`：`semantic off` 不关它。排除用 `exclude_semantic`：表单片段按 `ARGS:名字`，其余只能整体 `RAW_BODY:all`；`RAW_BODY:all` 关掉的扫描可以被客户端改类型主动触发，配了就等于该路由读不懂的内容不查 |
| `context_skipped` | 无 | 由控制面写：这条路由要上下文层但没有，原因是 `unavailable`（拿不到定义，记 `context-unavailable`）、`refused`（定义没过校验，记 `context-refused`）或 `not_checked`（校验没法运行，记 `context-not-checked`）。都放行 |
| `variable` | 无，可重复 | `名字 值`，规则运行前就存在的 `TX` 变量，例如检测等级 |
| `exclude_rules` | 无，可重复 | 不运行的规则号，`号` 或 `起-止` |
| `exclude_target` | 无，可重复 | `规则号 集合:名字`（规则号可写 `起-止`）：这些规则在这条路由上不看这一个值，等同于每个请求开头执行 `ctl:ruleRemoveTargetById`。集合只能是 `ARGS`、`ARGS_NAMES`、`REQUEST_COOKIES`、`REQUEST_COOKIES_NAMES`、`REQUEST_HEADERS`（大写）；名字必须写，按名字比较、**不区分 ASCII 大小写**（与规则里 `ARGS:q` 的比较相同）；名字只能由字母、数字和 `_.-[]$@~:` 组成，不能以 `/` 开头（`/正则/` 在规则文件里是模式，这里不接受），`集合:名字` 整体不超过 256 字节；每条路由最多 1024 条。JSON 请求体的参数名是展平的（`json.a.b`，数组元素沿用父级名字），所以 `ARGS:json.a.b` 同时覆盖嵌套的 `{"a":{"b":…}}`、键名本身带点的 `{"a.b":…}` 以及这个名字下的所有数组元素；`ARGS:json` / `ARGS_NAMES:json` 在顶层是数组或标量时等于整份请求体，拒绝。`ARGS:q` 不包括 `ARGS_GET:q`、`ARGS_POST:q`：规则写的是哪个集合，就只在那个集合上排除。**不**影响语义层（见 `semantic.md` 第 4 节） |
| `exclude_semantic` | 无，可重复 | `类别 集合:名字`：这个值上这一类语义发现不拦，仍出信号（`semantic-held-back`）。类别是 `sqli`、`xss`、`path-traversal`、`file-inclusion`、`command-injection`、`template-injection`；集合只能是语义层读的 `ARGS`、`ARGS_NAMES`、`REQUEST_COOKIES`，或 `RAW_BODY:all`（原始扫描）；名字的规则与 `exclude_target` 相同（不区分 ASCII 大小写、字符白名单、不超过 256 字节、`ARGS:json` 拒绝），每条路由最多 1024 条。`ARGS:q` 同时覆盖查询串与表单请求体里的 `q`；JSON 请求体里的字段名是展平的（`json.q`、`json.a.b`），要写成那个名字，碰撞范围与 `exclude_target` 相同 |
| `source` | 每类 `rules`，可重复 | `类别 rules\|semantic`：这一类攻击由谁判断。`rules`（默认）照旧由规则集判断；`semantic` 时这一类在核心规则集里的规则不运行（编号区间细到单条规则，被切开的文件里区间外的规则照常加载，对照见 [crs-coverage.md](crs-coverage.md)），语义层这一类的高置信发现在 `block` 模式下单独拦，不论 `semantic` 设成什么；中置信只记录；语义层没看完（预算用尽）时按 `truncated_body`。类别是 `sqli`、`xss`、`command-injection`、`path-traversal`、`template-injection`、`php-java`、`nosql`、`ssrf`、`xxe`、`prototype-pollution`、`header-injection`、`protocol`、`scanner`、`session-fixation`；还没有判断者的类别（`php-java` 起的后九个）配成 `semantic` 会被拒绝，同一类写两次也拒绝。这不是排除：`exclude_rules` 去掉一条规则，会让这条规则编号所属类别的语义发现不拦（按编号，不按标签，见 [crs-coverage.md](crs-coverage.md)；排除别的类别的规则不影响这一类），`source semantic` 去掉的规则不会。`protocol`、`scanner`、`session-fixation` 由将来的内置检查判断，现在还没有，同样不能切。`exclude_semantic` 与「规则放行这个请求」照样生效。控制面目前不写这一行；只在引擎测试与评测工具里验证过，未在网关上实测 |
| `inspect_body_bytes` | 1048576 | 请求体交给引擎的字节数；不能大于 `max_body_bytes`。缓冲留到响应结束，本机一次实测 300 条发完 1.5 MiB 后挂起的连接约占 700 MiB（每条约 2.4 MiB），要靠连接数上限兜住 |
| `max_body_bytes` | 不限 | 请求体硬上限：`Content-Length` 超过时当场回 413，没有声明长度时按累计字节数到上限回 413，计 `body-too-large`。引擎出错放行后照样生效；协议升级成功之后的字节不算请求体 |
| `inspect_response_bytes` | 0 | 响应体交给引擎的字节数；0 表示不检查响应体 |
| `max_arguments` | 1000 | 单个请求的参数个数上限 |
| `on_engine_error` | `allow` | 引擎在这个请求上出错（panic）时：`allow` 不经检查放行，`deny` 回 500；两种都计 `engine-error` 并打 error 日志 |
| `grpc_body` | `inspect` | `headers_only`：经 HTTP/2 的 POST、只有一个 Content-Type、值恰为 `application/grpc` 或 `application/grpc+proto`（可带 `;` 参数，不得有逗号，区分大小写）的请求只按请求头判定，其后的消息直接放过、不交给引擎，出未检查事件 `grpc-headers-only`。流式调用的请求体可能一直不结束，按请求体判定会扣住整条流，双向调用会互相等到超时。其他请求（包括 `grpc-web`、`application/grpc+json`、HTTP/1.1）照常检查。**只能用在只通向 gRPC 服务的路由上**：Content-Type 由客户端决定，同一路由后面若还有按 JSON 或表单读请求体的接口，自称 gRPC 的请求就能不经检查到达它。「经 HTTP/2」只说明客户端那一段，说明不了后端是 gRPC。MXWAF 前面有把别的格式转成 gRPC 的过滤器（如 `grpc_json_transcoder`）时不要开：转码后的请求满足条件，JSON 里的内容就不检查了。把 `application/grpc` 加进 `response_body_type` 又开着响应体检查时，服务端流会被扣住。`max_body_bytes` 照样按整条流累计；`inspect_body_bytes`、`truncated_body`、`unparsed_body` 对这些 gRPC 请求不起作用。**这些请求的消息体完全不检查**。实测（2026-10-30，本机一次，Envoy 1.39.4，h2c 后端）：后端在客户端开始发送后 0.02 秒收到调用，`inspect` 下要等请求体结束（5 秒） |
| `behavior` | `off` | `on`：行为层按来源（IPv4 /24、IPv6 /48，地址取 Envoy 给的下游地址）计这条路由的请求，见 `behavior.md`。`on` 时至少要写 `behavior_score`、`behavior_scan`、`behavior_enumeration`、`behavior_login`、`behavior_rate` 之一 |
| `behavior_score` | 无 | `阈值 record` 或 `阈值 ban 秒数`（秒数 1 到 86400）：窗口内攻击分达到阈值时只记录，或封禁这个来源。封禁从达到阈值的这个请求起生效（这个请求一并拒绝，原因 `behavior-score`），之后它的请求在检查之前就回 403（计 `behavior-banned`）。`mode observe` 时只出信号，不封禁 |
| `behavior_scan` | 无 | 同上，计的是窗口内命中的不同攻击规则数，阈值最多 32。这几项都可以写 `阈值 challenge`：要求这个来源出示通行令牌，见 `behavior.md` 第 5、7 节 |
| `behavior_enumeration` | 无 | 同上，计的是窗口内后端回 404 或 403 的请求数。只计后端自己的回答，本过滤器拒掉的不计。在响应上达到阈值时，封禁从下一个请求起生效 |
| `behavior_login` | 无 | `方法 路径 状态码[,状态码…] 阈值 动作`，如 `POST /login 401,403 10 ban 600`：方法（大写，逐字节比较）与路径（不含查询串，按下面的方式宽松比较）都对上、且后端回的是列出的状态码时，计一次登录失败。只看状态码，不读响应体；站点登录失败也回 200 时用不了。路径按常见框架的路由方式宽松比较：去掉每段的 `;参数`、百分号解码一次、合并重复的 `/`、去掉末尾的 `/`、不分 ASCII 大小写（`/LOGIN/`、`/login;jsessionid=x`、`/%6Cogin` 都算登录）。后缀（`/login.json`）与框架自定义的别名不认：每条路由只能写一条 `behavior_login`，后端若把这些也当登录，要在后端关掉。点段（`/./`、`/../`）靠 Envoy 的 `normalize_path` 先处理，关掉它时可以绕过。失败状态码只收 300 到 599（失败后跳回登录页的 3xx 也算），路径不能带 `#` |
| `behavior_exempt` | 无，可重复 | `地址/长度`：这些来源不计数、不受行为层动作约束，请求照常检查。低于长度的位必须为 0；不接受 `::ffff:` 或 NAT64 `64:ff9b::/96` 形式的范围（这类地址还原成 IPv4 再比较，写 IPv4 范围）；同理，更宽的 IPv6 范围（如 `::/0`）不覆盖这类地址 |
| `behavior_rate` | 无，可重复，每条路由最多 16 条 | 路由自己的配置要同时有 `route_namespace` 与 `route_name`（计数按路由名区分），否则整份拒绝；过滤器配置里的默认路由按它的规则内容区分，内容相同的默认路由共用计数。`名字 address\|network prefix\|exact 路径 方法\|* 阈值 窗口秒 record\|limit\|challenge\|ban [封禁秒]`，如 `api-burst address prefix /api/ * 300 10 limit`。名字 `[a-z0-9-]{1,63}`，同一路由内不重复；`address` 按单个地址（IPv4 /32、IPv6 /64），`network` 按网络（IPv4 /24、IPv6 /48）；路径以 `/` 开头，不含空白、`?`、`#`，最多 1024 字节，规范化会改写的（`%`、`;`、`\`、点段、重复的 `/`）拒绝，所以写不了百分号编码与非 ASCII 字符（如 `/商品/`），这类路径用更宽的 ASCII 前缀；方法是逗号分隔的大写方法名（每个最多 16 个字母），`*` 表示全部，比较不分大小写；阈值 1 到 1 000 000，窗口 1 到 3600 秒，封禁秒数 1 到 86400 且只跟 `ban`。计数在请求头到达、进引擎之前，所有请求都计（干净的也计，被限的也计）；计数大于阈值时：`record` 只出信号，`limit` 回 429 不检查，`challenge`、`ban` 与阈值相同，进同一张验证表与封禁表、进本路由的作用域（`behavior_scope`），`address` 规则的只记给那一个地址（IPv4 /32、IPv6 /64），`network` 规则的记给网络。路径只为匹配做一次规范化（解码一次、`\` 当 `/`、合并 `/`、去 `;参数`、解析点段、不分 ASCII 大小写），另比一个不解码的保守形式，两者有一个命中就计数；转发的路径不变。登录一类的规则用 `prefix`：`exact` 挡不住后端当作同一资源的其它写法。见 `behavior.md` 第 13 节 |
| `behavior_scope` | `gateway` | 本路由开始的封禁与验证要求在哪里生效：`gateway` 对网关上所有开了行为层的路由生效（没写这一项时如此，与以前相同）；`route` 只对本路由生效，阈值也单独计数。`route` 要路由自己的配置同时有 `route_namespace` 与 `route_name`（作用域按它们认），否则整份拒绝，不会退回 `gateway`；过滤器配置里的默认路由没有名字，写 `route` 同样拒绝。要 `behavior on`。请求查网关的与本路由的作用域，两边都有时封禁先于验证要求。路由作用域的条数有上限（见 `behavior_max_bans`），满了出 `behavior-route-ban-list-full` 或 `behavior-route-challenge-list-full`。早于这一版的模块不认这一项，会拒收整份路由配置。见 `behavior.md` 第 5 节 |
| `context` | `off` | 上下文层：`record` 只出信号，`block` 不符合接口定义的请求单独就能拦（见 `context.md`）。要写 `openapi` |
| `openapi` | 无 | 接口定义文件的绝对路径，OpenAPI 3.0 / 3.1 的 JSON，不超过 4 MiB。加载时编译，定义里不检查的写法逐条写进 warn 日志（`mxwaf: not checked: …`；过滤器配置里的默认路由也一样）；同一个文件、同样内容、同样前缀的定义在进程内共用一份；只收普通文件 |
| `openapi_sha256` | 无 | 定义文件的 SHA-256，64 位小写十六进制；对不上按 `openapi_unavailable` 处理。文件只在配置加载时读一次：不写它时，文件改了而配置文本没变，会一直用旧的定义，所以建议总是写。打开前先确认是普通文件；确认与打开之间换成 FIFO 仍会阻塞，路径应只由运维控制 |
| `openapi_base` | 空 | 定义里的路径前面的前缀，如 `/api`：以 `/` 开头、不以 `/` 结尾 |
| `openapi_unavailable` | `skip` | 定义读不到、校验和不符或编译失败时：`skip` 只跳过这条路由的上下文层，每个请求记 `context-unavailable`；`reject` 拒收配置 |
| `openapi_unknown_parameters` | `record` | 定义里没有的查询参数：`allow` 不报，`record` 只出信号，`block` 在 `context block` 时也拦 |
| `semantic` | `record` | 语义层：`off` 不运行，`record` 只出信号，`block` 高置信的发现单独就能拦，`combine` 与同类规则一致时才拦（见 `semantic.md` 第 4 节） |

`mode off` 的路由只能写 `config_version`、`mode`、`max_body_bytes`，写别的会被拒绝。

策略本身有问题的在加载时拒绝：变量名写错或重复、检测等级不在 1 到 4 之间、阈值为 0 或不是数字、排除区间写反、`exclude_target` / `exclude_semantic` 的集合不在允许的范围内、没有名字或名字不是一个确切的名字、条数超过 1024。过滤器配置里给的默认策略，若其变量被规则文件里无条件的 `SecAction` 每次覆盖，也在加载时拒绝；路由配置单独加载、拿不到规则集，这一项由引擎在每个请求上出 `policy-variable-overridden` 信号。

加载时**不拒绝**、只在每个请求上出信号的：规则文件自己把引擎设成只检测或关闭；`exclude_rules` 排除了执行拦截的规则（`blocking-rule-excluded`）或计分之类的控制规则（`control-rule-excluded`）；`exclude_target` 从执行拦截的规则或带 `ctl` 的规则上拿走了值（`steering-rule-target-excluded`）；只读 `TX` 的控制规则不受这五类排除影响，不报。

Two kinds of text, read by one parser, both one setting per line, `name value`, both starting with `version 1`:

- **The filter's configuration** (`filter_config` of `DynamicModuleFilter`): where the rules come from and what all routes share.
- **A route's configuration** (`DynamicModuleFilterPerRoute` in the route's `typed_per_filter_config["mxwaf"]`, with `per_route_config_name` and `filter_name` both `mxwaf`): how that route is inspected.

An unknown name, a setting in the wrong kind of text, a repeated single-valued setting, a value that does not parse, more than 64 KiB, or any byte other than printable ASCII and line breaks (only the values of `block_page_title`, `block_page_message` and `block_page_brand` may be any UTF-8 text) rejects the whole text, and Envoy neither starts with it nor switches to it. The same holds when a rule file cannot be read, the rule set does not compile, or there is no rule file at all.

What is refused is more than this one text. Measured (2026-10-31, once on one machine, Envoy 1.39.4, xDS from files):
- One route's route configuration refused (such as without `mode`; with `openapi_unavailable reject`, an interface definition that does not compile or whose digest does not match takes the same path) makes Envoy refuse that whole RDS update of the RouteConfiguration (`rds.<name>.update_rejected` goes up by one); changes to the other routes in it do not take effect either, and Envoy keeps the previous one.
- A filter configuration refused (such as a rule file whose digest does not match) makes Envoy refuse that LDS update of the whole listener (`listener_manager.lds.update_rejected` goes up by one); changes to routes inlined in the listener do not take effect either.
- Once the text is fixed, the next update takes effect as usual.
So one bad rule set or interface definition can hold back updates to every route of a gateway: the control plane is to check first (`mxwaf-rules`) and send only what loads. Whether an LDS update holding several listeners is refused for the one listener only or whole is **unverified**.

Envoy builds a filter configuration for every filter chain (one per server name, two each in trusted-proxy mode), with the same rules. A compiled rule set is shared within the process: every load reads the rule files again and computes each `rules` entry's SHA-256, and when the paths and digests (in order) are the same, the compiled one is used and the log says "already compiled for another configuration". Rule files changed on disk give other digests and are compiled anew. A rule set no configuration uses any more is freed. Only the rule set is shared; event output and every other setting follow each text. Measured (2026-10-19, once on one machine, Envoy 1.39.4, rule set v4.30.0, 16 listeners each with the same configuration): the process's resident memory went from about 462 MB to about 100 MB, 15 of the 16 loads reused, and every listener still blocked.

**The filter's configuration**

| Name | Default | Meaning |
|---|---|---|
| `rules` | required, repeatable | A rule file, or a directory (its `.conf` and `.data` files, in name order); loaded in the order given |
| `rules_sha256` | none | Right after the `rules` line it belongs to, 64 lower-case hex digits. A file: the SHA-256 of its contents. A directory: only entries directly in it whose name does not start with `.` and whose extension is a lower-case `conf` or `data` (symbolic links followed; each must be a regular file with a UTF-8 name) count; in name order, one line per file it takes, made of the file name, a NUL, that file's SHA-256 in lower-case hex and a line feed; the SHA-256 of all the lines together. Either every `rules` has one or none does; a mismatch rejects the whole text |
| `response_body_type` | `text/plain`, `text/html`, `text/xml` | Content types whose response bodies are inspected; repeatable |
| `behavior_window` | 60 | The behaviour layer's window, in seconds, 1 to 3600. One for the whole filter: a source's counts are shared by all routes |
| `behavior_max_sources` | 100000 | The most sources the behaviour layer keeps (1 to 10 000 000); when full, a request evicts the one not seen longest, while a backend's answer may only take the place of a source not seen for two windows and is otherwise not counted; both give `behavior-table-full` |
| `behavior_max_bans` | 100000 | The most sources banned at once, and separately the most asked for a pass; when full, a new ban does not take effect, with `behavior-ban-list-full`, and falls back to a challenge. Shared evenly by 64 shards (each holding it divided by 64, rounded up); in each, one route's scope (`behavior_scope route`) holds at most a quarter and all route scopes together at most three quarters, rounded down, so at 192 or less route scopes hold none; a full route scope gives `behavior-route-ban-list-full` or `behavior-route-challenge-list-full` |
| `behavior_rate_max_entries` | 200000 | The most entries (source × rule, 1 to 10 000 000) the rate rules' table keeps, in 64 shards, one table for enforcing and one for observing routes; when a shard is full, an entry whose count has decayed to a quarter of its threshold (or not seen for two windows) is evicted, never one over or near it; with none to evict the request is not counted this time, counted under `mxwaf_behavior{signal="behavior-rate-table-full"}`, the signal given at most once a minute. Changing it starts a new table; bans and challenge demands are kept |
| `behavior_release` | none, repeatable | `<network> <unix seconds>`: when the configuration loads, lifts every ban and challenge demand of a source in the network that began (or was last renewed) before that time, and drops those sources' counts (section 12 of `behavior.md`). The network is `address/length` or one address, IPv4 written as IPv4, with no bits set below the length, at widest IPv4 /16 and IPv6 /32; the time is a non-negative integer. At most 1024. An entry more than 60 seconds ahead of the proxy's clock is skipped (the configuration is not refused), listed in the load's diagnostics, logged as a warning at most once a minute, and counted under `mxwaf_behavior{signal="behavior-release-future"}`; any other value written wrong refuses the whole text. It is no part of the tables' identity, so the tables and other sources' counts are kept; the same entry sent again has no further effect. It acts on every table in the process: one Envoy process serves one Gateway (as the control plane deploys it); where a hand-written configuration has one process serve several Gateways, a release applies to all of them |
| `challenge_key_file` | none | The key file passes are checked with: an absolute path to a regular file (links are followed), one `kid base64url(32 bytes)` per line, one or two lines, ending in `\n` only. The whole configuration is refused when it cannot be read or is malformed; it is reloaded at run time, and a failed reload keeps the old keys. See section 7 of `behavior.md` |
| `challenge_max_lifetime` | 3600 | The most a pass's `exp − iat` may be, in seconds, 1 to 86400; needs `challenge_key_file` |
| `signal_log` | `ids` | `ids`: one line per decision, ids only. `full`: also one line per signal with its message and what it matched, in the field syntax of ModSecurity's log. `full` lines quote the request and may hold credentials; for test rigs and debugging only |
| `block_page_title` | `请求已被拦截 · Request blocked` | The block page's title: plain text, at most 80 characters |
| `block_page_message` | `出于安全原因，这次请求没有送达网站。` (line break) `This request was stopped for security reasons and did not reach the site.` | The block page's explanation: plain text, at most 400 characters (counted once the escapes are undone); `\n` is a line break and `\\` a backslash, any other backslash is an error |
| `block_page_brand` | none | The site's name at the top of the block page: plain text, at most 80 characters; without it there is no such line |
| `block_page_brand_line` | `on` | `on` puts "安全检测能力由 MXWAF 驱动 · Security by MXWAF" in the footer; `off` leaves it out |
| `block_page_color` | `#165DFF` | The block page's main colour: `#` and six hex digits |
| `traffic_stats` | `off` | `on`: traffic statistics ([traffic-stats.md](traffic-stats.md)). Every request is counted under its route when it ends; a reporter thread writes `summary` messages every minute and `rate` messages every 5 seconds to the destination of `event_log` (through a sender of its own); without `event_log` all of them count as `unavailable`, with a warning at load. With `off` the hot path does nothing. The three settings below may only be given with `on`; otherwise the whole text is rejected. In one process, reports follow the configuration loaded last |
| `traffic_routes_max` | 256 | Routes counted apart per worker and minute (1 to 4096); the rest are folded under the gateway itself (an empty route) and counted in `mxwaf_traffic_folded` |
| `traffic_part_bytes` | 60000 | The most one message may hold (1024 to 65507 bytes); a unit that does not fit is dropped, counted as `mxwaf_events_dropped{type="summary",reason="oversize"}` |
| `traffic_hash_key` | none | The SipHash-2-4 key of the HyperLogLogs, 32 lower-case hex digits (16 bytes). Every proxy must have the same one for sketches to merge; without it the process draws its own and warns. The value is a secret and is never repeated in an error |

The filter's configuration may also hold the route settings below, as the policy for routes that carry none of their own, for deployments without a control plane; `mode` must then be given, and `config_version` alone does not count. A request handled under that default is counted as `default-route-policy`. Without them, a request on a route with no configuration of its own passes uninspected (counted as `no-route-policy`, with one warning in the log the first time; no setting refuses it, and `max_body_bytes`, bans and response checks do not apply).

Envoy looks for a route's configuration on the route, then its virtual host, then the route table, and uses the nearest; that fallback is Envoy's, and the module cannot tell which level it came from.

A request that will not be forwarded to any backend at all (the module sees no target cluster: it matched no route, or one Envoy answers itself with a redirect or a fixed response) is left to Envoy's own answer, counted as `no-route`, and any body that follows is not passed on. **This rests on the module sitting directly before the router**: a filter in between that can choose the route again, or on-demand loading of clusters (on-demand CDS), could move such a request to a route with a backend. The filter chain the control plane writes is `[mxwaf, router]`.

**A route's configuration**

| Name | Default | Meaning |
|---|---|---|
| `config_version` | empty | The version the writer of the configuration gives it, at most 64 printable characters; written to the dynamic metadata of every request and to every decision log line |
| `route_namespace`, `route_name` | empty | Where the route lives and its name, for events; lower-case letters, digits, `-` and `.`, at most 253; only in a route's own configuration |
| `off_reason` | `off` | Why a route with `mode off` inspects nothing: `off` counts as `route-off`, `no_policy` as `no-route-policy` |
| `mode` | required | `observe` records only, `block` blocks, `off` inspects nothing (only `max_body_bytes` holds; counted as `route-off`; the MXWAF control plane does not turn the module on for a `mode off` route with nothing else to do, whose requests are then not counted, see section 6 of controlplane.md). Leaving it out rejects the text: an omission must not quietly become record-only |
| `truncated_body` | `inspect_prefix` | When the request body is over the inspection limit: `block` or `inspect_prefix` |
| `unparsed_body` | `record` | When the request body is in a format that is not parsed: `block` or `record` |
| `malformed_body` | `scan` | When a JSON, XML or multipart body cannot be read to its end: `scan` (what parses is checked, the rest follows `raw_scan`, counted as `body-malformed`) or `block` |
| `ambiguous_content_type` | `scan` | When `Content-Type` is repeated or unclear: `scan` or `block`. The engine and the backend may read different formats; only `block` rules that difference out |
| `too_many_arguments` | `scan` | Too many arguments or nesting too deep: `scan` (those within the limit are checked, counted as `too-many-arguments`) or `block` |
| `encoded_body` | `scan` | A body with a `Content-Encoding`, which is not undone: `scan` (counted as `body-encoded`, as is a body that starts as gzip without the header. With a format's mark (gzip, zlib, zstd; brotli by the header) and no stretch of 32 bytes of plain text it counts as compressed: not parsed, and passed. Anything else is read as text. The scan of binary content reads only runs of at least 16 bytes of valid UTF-8 between controls, counted as `raw-scan-partial`, and a semantic `block` route does not refuse for that. Known gaps: an attack under 16 bytes inside binary is not found; a forged mark, with runs under 32 bytes and under 60% printable, hides the fields from the rules; charsets not compatible with ASCII (UTF-7, EBCDIC) are not decoded, and spellings off the list are read as ASCII) or `block` |
| `raw_scan` | `semantic` | How unreadable content is scanned: `semantic` (cut in five ways for the semantic layer, 1.5 MiB in all and about 300 KiB each on average, so the first 128 KiB are read (except that a crafted mix of wide text and escapes reaches about 110 KiB, counted as `raw-scan-truncated`) and padding can hide what is further on; a high-confidence finding blocks, and what is not reached is counted as `raw-scan-truncated` and blocks when `semantic` is `block` or `combine`, except for what counts as compressed) or `off`. Independent of `semantic`: `semantic off` does not turn it off. To exclude, `exclude_semantic` with `ARGS:name` for pieces of a form, else `RAW_BODY:all` as a whole, which a client can invoke by changing the type: with it, what the route cannot read goes unchecked |
| `context_skipped` | none | Written by the control plane: the route asks for the context layer and goes without it, because of `unavailable` (no definition to be had, counted as `context-unavailable`), `refused` (the definition failed a check, `context-refused`) or `not_checked` (the check could not run, `context-not-checked`). All pass |
| `variable` | none, repeatable | `name value`, a `TX` variable that exists before any rule runs, such as the paranoia level |
| `exclude_rules` | none, repeatable | Rule ids that do not run, `id` or `first-last` |
| `exclude_target` | none, repeatable | `ids COLLECTION:name` (ids as `first-last` too): these rules do not look at this one value on the route, as if every request began with `ctl:ruleRemoveTargetById`. The collection is one of `ARGS`, `ARGS_NAMES`, `REQUEST_COOKIES`, `REQUEST_COOKIES_NAMES`, `REQUEST_HEADERS` (upper case); the name is required and compared by name **ignoring ASCII case** (as `ARGS:q` in a rule is); a name is made of letters, digits and `_.-[]$@~:` only and does not start with `/` (`/…/` is a pattern in rule files and is not accepted here), and `COLLECTION:name` is at most 256 bytes; at most 1024 per route. Argument names from a JSON body are flattened (`json.a.b`, array elements take their parent's name), so `ARGS:json.a.b` covers the nested `{"a":{"b":…}}`, a key that itself holds a dot, `{"a.b":…}`, and every array element under that name; `ARGS:json` / `ARGS_NAMES:json` would be the whole body when its top level is an array or a plain value, and are refused. `ARGS:q` does not cover `ARGS_GET:q` or `ARGS_POST:q`: the exclusion holds for the collection a rule reads. It does **not** reach the semantic layer (see `semantic.md` section 4) |
| `exclude_semantic` | none, repeatable | `kind COLLECTION:name`: semantic findings of this kind on this value do not block, and are still reported (`semantic-held-back`). The kind is `sqli`, `xss`, `path-traversal`, `file-inclusion`, `command-injection` or `template-injection`; the collection is one the semantic layer reads, `ARGS`, `ARGS_NAMES` or `REQUEST_COOKIES`; names follow the rules of `exclude_target` (ASCII case ignored, the same characters, at most 256 bytes, `ARGS:json` refused), at most 1024 per route. `ARGS:q` covers `q` in the query string and in a form body alike; fields of a JSON body have flattened names (`json.q`, `json.a.b`) and are named so, with the same overlaps as for `exclude_target` |
| `source` | `rules` for each, repeatable | `category rules\|semantic`: who decides this category of attack. `rules` (the default) leaves it to the rule set, as before; with `semantic` the category's Core Rule Set rules do not run (ranges go down to single rules, and what they leave out of a split file stays loaded; the map is in [crs-coverage.md](crs-coverage.md)), and the semantic layer's high-confidence findings of it block on their own in `block` mode whatever `semantic` is set to; medium ones are recorded; what the layer did not finish (its budget spent) goes by `truncated_body`. The categories are `sqli`, `xss`, `command-injection`, `path-traversal`, `template-injection`, `php-java`, `nosql`, `ssrf`, `xxe`, `prototype-pollution`, `header-injection`, `protocol`, `scanner` and `session-fixation`; `semantic` for one with nothing to decide it yet (the nine from `php-java` on) is refused, and so is naming a category twice. Not an exclusion: a rule left out by `exclude_rules` keeps the semantic findings of the category its id belongs to from blocking (by id, not by tag, see [crs-coverage.md](crs-coverage.md); excluding a rule of another category does not touch this one), rules left out by `source semantic` do not. `protocol`, `scanner` and `session-fixation` are to be decided by built-in checks that do not exist yet, so they cannot be switched either. `exclude_semantic`, and a rule allowing the request, still hold. The control plane does not write this line yet; verified only in the engine's tests and the evaluation tools, not on a gateway |
| `inspect_body_bytes` | 1048576 | Bytes of a request body handed to the engine; not more than `max_body_bytes`. Held until the response ends: in one measurement here, 300 connections that sent 1.5 MiB and stalled took about 700 MiB (about 2.4 MiB each), so limit connections |
| `max_body_bytes` | unlimited | Hard limit on the request body: 413 at once when `Content-Length` is over it, and 413 when the bytes received pass it otherwise; counted as `body-too-large`. It still holds after the engine failed and the request was let through; bytes after a successful protocol switch are not a request body |
| `inspect_response_bytes` | 0 | Bytes of a response body handed to the engine; 0 inspects no response bodies |
| `max_arguments` | 1000 | Most arguments in one request |
| `on_engine_error` | `allow` | When the engine fails (panics) on this request: `allow` lets it through uninspected, `deny` answers 500; both are counted as `engine-error` and logged as errors |
| `grpc_body` | `inspect` | `headers_only`: a POST over HTTP/2 with one Content-Type that is exactly `application/grpc` or `application/grpc+proto` (`;` parameters allowed, no comma, case-sensitive) is decided on its headers, and the messages after them pass without going to the engine, with the uninspected event `grpc-headers-only`. A streaming call's body may never end; deciding on it would hold the whole stream, and a bidirectional call would wait on itself until it times out. Any other request (`grpc-web`, `application/grpc+json` and HTTP/1.1 included) is inspected as usual. **Only for routes that lead to gRPC services alone**: the client names the Content-Type, and if another interface on the route reads bodies as JSON or forms, a request that calls itself gRPC reaches it uninspected. "Over HTTP/2" speaks for the client's side only, not for the backend being gRPC. Do not use it when a filter before MXWAF turns another format into gRPC (such as `grpc_json_transcoder`): the transcoded request meets the conditions and what the JSON held goes uninspected. With `application/grpc` in `response_body_type` and response inspection on, a server stream is held. `max_body_bytes` still counts over the whole stream; `inspect_body_bytes`, `truncated_body` and `unparsed_body` do nothing for these gRPC requests. **Their message bodies are not inspected at all**. Measured (2026-10-30, once on one machine, Envoy 1.39.4, h2c backend): the backend received the call 0.02 s after the client began, against waiting for the body to end (5 s) under `inspect` |
| `behavior` | `off` | `on`: the behaviour layer counts this route's requests by source (IPv4 /24, IPv6 /48, the address being the downstream address Envoy gives), see `behavior.md`. With `on`, at least one of `behavior_score`, `behavior_scan`, `behavior_enumeration`, `behavior_login` and `behavior_rate` is required |
| `behavior_score` | none | `threshold record` or `threshold ban seconds` (1 to 86400 seconds): when the attack points in the window reach the threshold, record it, or ban the source. A ban holds from the request that reached it (which is refused too, with the cause `behavior-score`); after it the source's requests are answered 403 before inspection (counted as `behavior-banned`). Under `mode observe` there are signals only, and no ban |
| `behavior_scan` | none | The same, counting the distinct attack rules matched in the window; at most 32. Each of these also takes `threshold challenge`: the source has to show a pass, see sections 5 and 7 of `behavior.md` |
| `behavior_enumeration` | none | The same, counting requests the backend answered 404 or 403 in the window. Only the backend's own answers count, not what this filter refused. Reached on a response, a ban holds from the next request |
| `behavior_login` | none | `method path status[,status…] threshold action`, such as `POST /login 401,403 10 ban 600`: a request whose method (in upper case, compared byte for byte) and path (without the query, compared loosely as below) match, answered by the backend with a listed status, counts as one failed login. Only the status is looked at, not the body; a site that answers a failed login with 200 cannot use it. The path is compared loosely, the way common frameworks route: each segment without its `;parameters`, percent-decoded once, repeated and trailing `/` dropped, ASCII case ignored (`/LOGIN/`, `/login;jsessionid=x` and `/%6Cogin` are all the login). Suffixes (`/login.json`) and a framework's own aliases are not: a route has one `behavior_login`: if the backend takes those as the login too, they are to be turned off there. Dot segments (`/./`, `/../`) are left to Envoy's `normalize_path`; with it off they get around the count. Failure statuses are 300 to 599 (a 3xx sending a failed login back to the form counts), and the path cannot hold `#` |
| `behavior_exempt` | none, repeatable | `address/length`: these sources are not counted and not acted on; their requests are inspected as usual. Bits below the length must be 0; a range written as `::ffff:` or under NAT64's `64:ff9b::/96` is refused (such addresses are turned into IPv4 before comparing: write the IPv4 range); for the same reason a wider IPv6 range (`::/0`, say) does not cover them |
| `behavior_rate` | none, repeatable, at most 16 per route | A route's own configuration needs both `route_namespace` and `route_name` (counts are kept apart by the route's names) or is refused whole; the default route in the filter's own configuration is told by the content of its rules, and default routes of the same content share counts. `name address\|network prefix\|exact path methods\|* threshold window-seconds record\|limit\|challenge\|ban [ban-seconds]`, such as `api-burst address prefix /api/ * 300 10 limit`. The name is `[a-z0-9-]{1,63}`, unique within the route; `address` counts single addresses (IPv4 /32, IPv6 /64), `network` networks (IPv4 /24, IPv6 /48); the path starts with `/`, holds no white space, `?` or `#`, is at most 1024 bytes, and is refused if the normalisation would change it (`%`, `;`, `\`, dot segments, repeated `/`), so it cannot hold percent-encoding or non-ASCII characters (`/商品/`, say): use a wider ASCII prefix for such paths; methods are upper-case names separated by commas (at most 16 letters each), `*` for all, compared ignoring case; the threshold is 1 to 1 000 000, the window 1 to 3600 seconds, ban seconds 1 to 86400 and only with `ban`. Counted when the request headers arrive, before the engine, every request (clean ones and limited ones too); with the count over the threshold, `record` gives a signal only, `limit` answers 429 uninspected, `challenge` and `ban` are the thresholds' own, in the same challenge and ban lists and in the route's scope (`behavior_scope`), kept for that address alone (IPv4 /32, IPv6 /64) under an `address` rule and for the network under a `network` rule. The path is normalised once for matching only (decoded once, `\` as `/`, `/` merged, `;parameters` dropped, dot segments resolved, ASCII case ignored), and a conservative form without decoding is compared too, either matching counting; the path forwarded is unchanged. Use `prefix` for login-like rules: `exact` does not hold against other spellings a backend takes for the same resource. See section 13 of `behavior.md` |
| `behavior_scope` | `gateway` | Where the bans and demands for a pass this route starts hold: `gateway` on every route of the gateway with the layer on (as without this setting, as before); `route` on this route alone, its thresholds counting apart too. `route` needs both `route_namespace` and `route_name` in the route's own configuration (the scope is known by them), or the configuration is refused whole, never falling back to `gateway`; the filter's own default route has no names, and `route` there is refused too. Needs `behavior on`. A request looks at the gateway's scope and its route's; where both hold something, a ban comes before a demand for a pass. Route scopes hold a bounded share (see `behavior_max_bans`); when full they give `behavior-route-ban-list-full` or `behavior-route-challenge-list-full`. A module from before this version does not know the setting and refuses the whole route configuration. See section 5 of `behavior.md` |
| `context` | `off` | The context layer: `record` gives signals only, `block` lets a request that does not fit the interface definition block on its own (see `context.md`). Needs `openapi` |
| `openapi` | none | The interface definition's absolute path, OpenAPI 3.0 / 3.1 as JSON, at most 4 MiB. Compiled at load time; each construct of it that is not checked is written to the warn log (`mxwaf: not checked: …`; for the default route in the filter configuration too); definitions of the same file, content and base share one compilation in the process; regular files only |
| `openapi_sha256` | none | The definition's SHA-256, 64 lower-case hex digits; a mismatch goes by `openapi_unavailable`. The file is read once, when the configuration is loaded: without this, a file changed under an unchanged configuration keeps the old definition in use, so it is best always given. It is checked to be a regular file before it is opened; swapped for a FIFO between the two, the open still blocks, so the path should be the operators' alone |
| `openapi_base` | empty | The prefix before the definition's paths, such as `/api`: starting with `/`, not ending with one |
| `openapi_unavailable` | `skip` | When the definition cannot be read, its digest differs or it does not compile: `skip` leaves out the context layer on this route only, with `context-unavailable` on each request; `reject` refuses the configuration |
| `openapi_unknown_parameters` | `record` | Query parameters the definition does not have: `allow` does not report them, `record` gives signals only, `block` also blocks under `context block` |
| `semantic` | `record` | The semantic layer: `off` does not run it, `record` gives signals only, `block` lets a high-confidence finding block on its own, `combine` blocks when a rule of the same kind agrees (see `semantic.md` section 4) |

A route with `mode off` may say only `config_version`, `mode` and `max_body_bytes`; anything else is rejected.

A policy that is wrong in itself is rejected at load time: a variable name that is misspelt or given twice, a paranoia level outside 1 to 4, a threshold of 0 or not a number, an exclusion range written backwards, an `exclude_target` or `exclude_semantic` naming a collection it may not, no name, or not one exact name, or more than 1024 of either. When the filter's configuration gives the default policy, a variable that an unconditional `SecAction` in the rule files overwrites on every request rejects it too; a route's configuration is loaded on its own, without the rule set, so for it the engine reports `policy-variable-overridden` on each request instead.

**Not** rejected at load time, and reported on each request instead: rule files that set the engine to detection only or off; `exclude_rules` leaving out a rule that blocks (`blocking-rule-excluded`) or a control rule such as one that adds up the score (`control-rule-excluded`); `exclude_target` taking a value away from a rule that blocks or carries a `ctl` action (`steering-rule-target-excluded`); control rules read only `TX`, which these exclusions cannot touch, and are not reported.

---

## 6. 输出 / What it emits

- **日志**：有信号的裁决一行，`phase`（请求或响应）、`outcome`（`allowed`、`flagged`、`blocked`；`flagged` 是观测模式下「本来会拦」）、`cause`、信号编号、请求号。不写请求内容。
- **计数器**：`mxwaf_decisions`（按 `phase`、`outcome`）、`mxwaf_uninspected`（按 `reason`）、`mxwaf_events_dropped`（按 `type`、`reason`：没写出去的，`type` 是 `event`（安全事件，见 `events.md`）、`log`（模块日志行，`reason="log-line"`）、`summary`、`rate`（流量统计，`reason` 另有 `late`：到期仍未发出，见 `traffic-stats.md` 第 8 节））、`mxwaf_traffic_folded`（超过 `traffic_routes_max` 而并进网关名下的请求数）。
- **动态元数据**（命名空间 `mxwaf`）：`request_outcome`、`request_cause`、`request_signals`，以及响应的三项，还有 `config_version`，供访问日志引用。
- **判断不了就放行并采集**：不能确定判断正确时，默认放行、不影响正常用户，并留下事件和 `mxwaf_uninspected{reason}` 计数，供事后评估（事件要配了 `event_log` 才有，默认部署只有计数和日志；哪条路由要靠事件才看得出）；敏感路由可显式配成拒绝。`openapi_unavailable skip` 下热更新遇到坏文件，原来生效的上下文层也会失效；文件只在加载时读，修好后要重新下发配置才恢复；校验和不符可能是文件被篡改，要留意这条日志。语义层预算用尽（`semantic-value-truncated`）：配了语义 Block 或 Combine 的路由拦截，其他放行。默认放行的有：超过检查上限（`body-truncated`，截断造成的 `body-malformed` 也放行）、不解析的格式（`body-not-parsed`）、写坏的请求体（`body-malformed`）、含义不明的 `Content-Type`、参数太多（`too-many-arguments`）、定义不可用（`context-unavailable`）、路由没有策略（`no-route-policy`，不检查）。这与「失败即拒绝」冲突，是维护者知情后的决定。**已知绕过**：把恶意内容填充到检查上限之后，或改 `Content-Type`；截断的 JSON 读不出字段，只有针对原始字节的规则还能命中。不放行的：Block 模式下明确命中、访问名单、认证、令牌校验、显式配置的 `max_body_bytes`。
- **计数原因**（`mxwaf_uninspected` 的 `reason`）：除第 3 节表里的，还有 `no-route-policy`、`no-route`、`default-route-policy`、`route-off`、`body-too-large`、`engine-error`、`out-of-order`；放行的请求里还有 `body-truncated`、`body-not-parsed`、`body-malformed`、`body-encoded`、`context-unavailable`、`context-refused`、`context-not-checked`、`semantic-value-truncated`、`raw-scan-truncated`、`too-many-arguments`（放行才计，观测模式也计）。

- **事件**：每个裁决与每次未检查各一行 JSON，写到标准输出或文件，格式见 [events.md](events.md)。发往消息队列还没有做。

- **Log**: one line per decision that has signals, with `phase` (request or response), `outcome` (`allowed`, `flagged`, `blocked`; `flagged` means "would have been blocked" while observing), `cause`, signal ids and the request id. No request content.
- **Counters**: `mxwaf_decisions` (by `phase` and `outcome`), `mxwaf_uninspected` (by `reason`), `mxwaf_events_dropped` (by `type` and `reason`: what was not written; `type` is `event` (security events, see `events.md`), `log` (the module's log lines, `reason="log-line"`), or `summary` and `rate` (traffic statistics, whose `reason` may also be `late`: still unsent when its time was up, see section 8 of `traffic-stats.md`)), and `mxwaf_traffic_folded` (requests folded under the gateway itself past `traffic_routes_max`).
- **Dynamic metadata** (namespace `mxwaf`): `request_outcome`, `request_cause`, `request_signals` and the same three for the response, and `config_version`, for access logs to refer to.
- **What cannot be judged passes, and is collected**: where a judgment cannot be trusted, the default lets the request through, unharmed, with an event and a count under `mxwaf_uninspected{reason}` to evaluate later (events only with `event_log` set: a default deployment has counts and logs, and only events tell which route); a sensitive route can be set to refuse. Under `openapi_unavailable skip`, a bad file at a reload ends a context layer that was working; the file is read at load only, so a fix takes sending the configuration again; a digest that differs may mean tampering, so mind that log line. The semantic layer running out of budget (`semantic-value-truncated`) blocks on routes set to semantic Block or Combine and passes elsewhere. Passing by default: over the inspection limit (`body-truncated`, and the `body-malformed` a cut causes), formats not parsed (`body-not-parsed`), malformed bodies (`body-malformed`), an unclear `Content-Type`, too many arguments (`too-many-arguments`), a definition not to be had (`context-unavailable`), a route with no policy (`no-route-policy`, not inspected). This goes against failing closed, as the maintainers decided knowingly. **Known ways round**: padding past the limit, or changing `Content-Type`; a JSON body cut short has no fields to read, so only rules on the raw bytes still match. Not let through: a clear match in block mode, access lists, authentication, pass verification, an explicitly set `max_body_bytes`.
- **Counted reasons** (`reason` of `mxwaf_uninspected`): besides those in the table of section 3, `no-route-policy`, `no-route`, `default-route-policy`, `route-off`, `body-too-large`, `engine-error` and `out-of-order`; among requests let through, also `body-truncated`, `body-not-parsed`, `body-malformed`, `body-encoded`, `context-unavailable`, `context-refused`, `context-not-checked`, `semantic-value-truncated`, `raw-scan-truncated` and `too-many-arguments` (counted when let through, observing routes included).

- **Events**: one JSON line per decision and per uninspected request, to standard output or a file; the format is in [events.md](events.md). Delivery to a message queue is not built yet.

---

## 6a. 拦截 gRPC 调用 / Refusing a gRPC call

Envoy 按客户端发来的原始请求头（任何过滤器改动之前）判断请求是不是 gRPC（`hasGrpcContentType`），是的话本地应答按 gRPC 回：HTTP 200、`content-type: application/grpc`、`grpc-status`。Envoy 1.39.4 的动态模块接口不给状态就填 0（成功），gRPC 客户端会当成调用成功。所以模块的每个拦截应答都同时带 `content-type: text/plain` 和 `grpc-status`（按 Envoy 自己的 `httpToGrpcStatus`：400→13、401→16、403→7、404→12、429/502/503/504→14，其余→2）：按 gRPC 回时 Envoy 换掉 content-type、保留这个状态；按普通应答回时只是多一个头。应答仍是本地应答，响应已经开始时 Envoy 照常重置流。实测（2026-10-30）：不给状态时 `grpc-status: 0`，给出后为 7。

Envoy decides whether a request is gRPC on the headers as the client sent them, before any filter changed them (`hasGrpcContentType`), and if it is, answers a local reply the gRPC way: HTTP 200, `content-type: application/grpc`, `grpc-status`. Given no status through the dynamic module interface of Envoy 1.39.4, it puts 0 (OK), which a gRPC client reads as success. So every refusal from the module carries both `content-type: text/plain` and `grpc-status` (mapped as Envoy's own `httpToGrpcStatus`: 400→13, 401→16, 403→7, 404→12, 429/502/503/504→14, anything else→2): on a gRPC reply Envoy swaps the content type and keeps the status; an ordinary reply has one header more. The reply is still a local reply, so Envoy resets the stream as usual if the response has begun. Measured (2026-10-30): `grpc-status: 0` without the status, 7 with it.

---

## 6b. 拦截页 / The block page

拦截时，只有浏览器打开页面（导航）才回 HTML 拦截页，判断与人机验证相同：带 `Sec-Fetch-Mode` 时要 `navigate` 且 `Sec-Fetch-Dest: document`；不带时要 GET 或 HEAD、`Accept` 含 `text/html`、没有 `X-Requested-With`。`Content-Type` 以 `application/grpc` 开头的（含 `-web`、`+json` 等）一律不回页面。其余请求（接口调用、脚本发起的请求、POST、gRPC）仍是原来的 `text/plain`「Request blocked.」与 `grpc-status`，一个字节不变。HEAD 导航同样交给 Envoy 整张页面：Envoy 对 HEAD 不发正文，但保留 `content-type` 与 `content-length`；正文为空时 Envoy 会去掉这两个头，所以不能只给响应头。状态码不变，用拦截本身的状态码。

页面的响应头：`content-type: text/html; charset=utf-8`、`cache-control: no-store`、`x-content-type-options: nosniff`、`referrer-policy: no-referrer`、`grpc-status`（同第 6a 节），以及

    content-security-policy: default-src 'none'; style-src 'sha256-<哈希>'; img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'

样式表内联在页面唯一的 `<style>` 里（不另开路径），按它的 SHA-256 放行，不用 `'unsafe-inline'`；哈希在加载配置时按最终的样式文本（含 `:root{--mx-brand:<主色>}`）算一次。插图是内联 SVG，没有脚本、图片、外部资源；系统设了减少动态效果时动画停止。

页面上只有：标题、说明、站点名（来自配置）、请求号（`x-request-id`，只留字母数字与 `-`，最多 64 个，没有时显示 `-`）、服务器的 UTC 时间（与事件的 `time` 同格式）。每个值都做 HTML 转义（`& < > " '`），模板只扫一遍，值里的占位符不会再被替换。不显示规则编号、匹配内容、路径、查询串、Host 或请求里的任何其他内容。模板与样式一共不超过 64 KiB（编译期检查）。

**响应阶段的拦截可能仍是重置流**：响应头已经发给客户端后再拦截，Envoy 只能重置流，浏览器看到的是连接错误，不是拦截页。响应头还扣在模块里时（要检查响应体的路由），拦截页能否经 Envoy 的本地应答送到浏览器，**未验证**。

When a request is blocked, only a browser navigating to a page is answered with the HTML block page, judged as for the human check: with `Sec-Fetch-Mode`, it must be `navigate` with `Sec-Fetch-Dest: document`; without it, a GET or HEAD whose `Accept` holds `text/html` and that has no `X-Requested-With`. A `Content-Type` starting with `application/grpc` (`-web`, `+json` and the like included) never gets the page. Every other request (API calls, requests a script makes, POSTs, gRPC) keeps the `text/plain` "Request blocked." and `grpc-status` as before, byte for byte. A HEAD navigation hands Envoy the whole page too: on HEAD, Envoy sends no body but keeps `content-type` and `content-length`, while with an empty body it drops both, so the headers alone would not do. The status code is the block's own, unchanged.

The page's headers: `content-type: text/html; charset=utf-8`, `cache-control: no-store`, `x-content-type-options: nosniff`, `referrer-policy: no-referrer`, `grpc-status` (as in section 6a), and

    content-security-policy: default-src 'none'; style-src 'sha256-<hash>'; img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'

The style sheet is inline, in the page's one `<style>` element (no path of its own), allowed by its SHA-256 rather than by `'unsafe-inline'`; the hash is computed once, when the configuration is loaded, from the final style text (`:root{--mx-brand:<colour>}` included). The illustration is inline SVG; there are no scripts, images or outside resources, and the animation stops when the system asks for reduced motion.

The page shows only the title, the message, the site's name (from the configuration), the request id (`x-request-id` reduced to letters, digits and `-`, at most 64, or `-` when there is none) and the server's time in UTC (in the format of an event's `time`). Every value is HTML-escaped (`& < > " '`), and the template is read once, so a placeholder inside a value is not replaced. No rule id, matched content, path, query, Host or anything else from the request is shown. Template and style sheet together are at most 64 KiB, checked at compile time.

**A block in the response phase may still reset the stream**: once the response headers have gone to the client, Envoy can only reset the stream, and the browser shows a connection error rather than the block page. Whether the page reaches the browser through Envoy's local reply while the module still holds the response headers (on routes whose response bodies are inspected) is **unverified**.

---

## 7. 出错时 / When things go wrong

| 情况 | 行为 |
|---|---|
| 配置或规则加载失败 | 整份配置被拒绝；原因写进日志 |
| 引擎在一个请求上 panic | 由路由的 `on_engine_error` 决定：默认放行，`deny` 时回 500；都计 `engine-error`。同一条流之后不再进入引擎，请求体硬上限照样执行 |
| 过滤器自身（引擎之外）panic | 由 SDK 的 `CatchUnwind` 包装接住：请求路径回 500，响应路径中断这条流，这条流之后的回调都按失败处理，不放行 |
| 请求裁决之前就有回复（Envoy 的超时、超限，或排在前面的过滤器） | 回复原样发出。扣住的请求不再放出 |

| Situation | Behaviour |
|---|---|
| Configuration or rules fail to load | The whole configuration is rejected; the reasons are logged |
| The engine panics on a request | The route's `on_engine_error` decides: let through by default, 500 with `deny`; counted as `engine-error` either way. The engine is not entered again on that stream; the hard body limit still holds |
| The filter itself (outside the engine) panics | Caught by the SDK's `CatchUnwind` wrapper: 500 on the request path, a reset of the stream on the response path, and every later callback on that stream fails too; nothing is let through |
| An answer comes before the request is decided (Envoy's timeout or size limit, or an earlier filter) | The answer goes out as it is. The held request is not released |

---

## 8. 关于 unsafe / About unsafe

引擎库禁止 `unsafe`。模块 crate 里有一处：引擎的检查对象借用着请求、策略与规则集，而 Envoy 是在后来的另一次回调里才送来响应，所以借用方与被借用方必须放进同一个值里一起保存。这一处在 `session.rs`，不变量写在代码旁边；crate 其余部分 `unsafe` 一律被拒绝。SDK 自身大量使用 `unsafe`（与 Envoy 的 C 接口），那部分是 Envoy 项目的代码。

The engine library forbids `unsafe`. The module crate has one use: the engine's inspection borrows the request, the policy and the rule set, while Envoy delivers the response in a later, separate callback, so the borrower and what it borrows have to be kept together in one value. It is in `session.rs`, with its invariants written next to it; `unsafe` is denied everywhere else in the crate. The SDK itself uses `unsafe` extensively (Envoy's C interface); that part is the Envoy project's code.

---

## 9. 端到端验证 / End-to-end verification

`deploy/local/` 把网关起在本地 Kubernetes 集群里，用核心规则集官方的回归工具 go-ftw 2.3.0 对它跑规则集 v4.30.0 的全部用例，设置与上游自己跑回归时相同（见该目录的 README）。

结果（2026-10-14，单机，一次运行）：**5231 例全部通过**，其中 5175 例按上游用例原样通过，56 例按平台差异清单 `deploy/local/overrides.yaml` 里登记的结果通过。不带清单运行时，未通过的就是这 56 例。

| 登记的原因 | 例数 | 说明 |
|---|---|---|
| Envoy 自己拒绝了请求（400 / 404） | 12 | 未知方法、畸形请求行、路径里的非 ASCII 字节、没有配置路由的 `CONNECT`。请求没有到达过滤器 |
| Envoy 删掉了不合法的 `Referer` | 21 | 载荷放在 `Referer` 里且不是合法 URL。过滤器看不到这个请求头（同样的请求直接交给引擎时规则命中）。「是 Envoy 删的」按其行为推断，没有对照它的源码 |
| Envoy 消费或改写了协议层的请求头 | 19 | `Connection`、`Transfer-Encoding`、HTTP 版本、缺失的 `Host`、绝对形式的请求目标；其中 3 例规则已命中，只是用例期望服务器回 400 |
| 引擎判定请求体格式错误 | 4 | 规则 922130 的畸形 multipart。引擎自己出 `body-malformed` 信号，不是规则号 |

前三类（52 例）是「规则引擎前面的 HTTP 服务器不同」造成的，上游对 Apache 与 Nginx 也各有一份这样的差异清单。清单里每一条写的是在这个网关上实测到的结果和原因，是记录不是认可：其中一条（请求头值里的裸回车，921140-1）Envoy 没有拒绝，回车是否到达后端没有查。清单与测试配置绑定：HTTP 版本那几例依赖测试配置里打开的 HTTP/1.0。过滤器看到的是 Envoy 处理之后、交给它的请求，Envoy 删掉或拒绝的内容到不了后端，不构成漏检。排在本过滤器之后的过滤器与路由改写（主机名、路径）所做的改动，规则看不到。

没有验证的：多个工作线程、HTTP/2 与 HTTP/3 的下游连接、真实的 WebSocket 升级、超过上限的请求体与响应体在放行时的缓冲行为（代码按 Envoy 源码的读法处理了缓冲上限，没有实测）、性能。

`deploy/local/` starts the gateway in a local Kubernetes cluster and runs every case of rule set v4.30.0 against it with go-ftw 2.3.0, the Core Rule Set's official regression tool, under the settings upstream uses for its own regression (see the README in that directory).

Result (2026-10-14, one machine, one run): **all 5231 cases pass**: 5175 as upstream wrote them, and 56 with the result recorded for this platform in `deploy/local/overrides.yaml`. Run without that list, those 56 are the ones that do not pass.

| Recorded reason | Cases | Notes |
|---|---|---|
| Envoy rejected the request itself (400 / 404) | 12 | Unknown methods, malformed request lines, non-ASCII bytes in the path, `CONNECT` with no route configured. The request never reached the filter |
| Envoy removed an invalid `Referer` | 21 | The payload is in `Referer` and is not a valid URL. The filter does not see the header (the same request handed to the engine directly does match). That it is Envoy removing it is inferred from its behaviour, not checked against its source |
| Envoy consumed or rewrote protocol-level headers | 19 | `Connection`, `Transfer-Encoding`, the HTTP version, a missing `Host`, an absolute-form request target; in 3 of them the rule did match and the case only expects the server to answer 400 |
| The engine found the body malformed | 4 | Malformed multipart for rule 922130. The engine reports its own `body-malformed` signal rather than the rule id |

The first three groups (52 cases) come from a different HTTP server standing in front of the rule engine; upstream keeps such a list of differences for Apache and for Nginx too. Each entry in the list states the result measured on this gateway and the reason; it is a record, not an approval: in one of them (a bare carriage return in a header value, 921140-1) Envoy does not reject the request, and whether the carriage return reaches the backend has not been checked. The list belongs to the test configuration: the cases about HTTP versions depend on HTTP/1.0 being accepted there. The filter sees the request as Envoy hands it over after its own processing; what Envoy removes or rejects does not reach the backend and is not a missed detection. Changes made by filters after this one and by route rewrites (host, path) are not seen by the rules.

Not verified: more than one worker thread, HTTP/2 and HTTP/3 downstream connections, a real WebSocket upgrade, buffering when a request or response body over the limit is let through (the code handles the buffer limit according to a reading of Envoy's source; it has not been measured), performance.
