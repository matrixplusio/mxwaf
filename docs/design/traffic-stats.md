# 流量统计 / Traffic statistics

每一节先中文、后英文，内容一致。模块一侧（`crates/envoy-module/src/traffic/`）与控制面一侧（事件存储收汇总、入库、管理接口）**都已实现，两边按第 15 节的格式对齐并有跨语言契约测试；整体未在真实 Envoy 与真实集群上验证**。sidecar 收齐分片**尚未实现**；地区按用户的 mmdb 解析（第 6 节）。文中数字是目标或算术值，**未验证**。接口契约同时写在 [management-api.yaml](management-api.yaml)（`traffic` 标签）。

Each section is written in Chinese first, then English, with the same content. The module's side (`crates/envoy-module/src/traffic/`) and the control plane's (the event store taking summaries, storing them, the management API) **are both built, agree on the format of section 15 and are held to it by a cross-language contract test; none of it is verified on a real Envoy or a real cluster**. The sidecar gathering parts is **not built yet**; regions are resolved with the user's mmdb (section 6). The numbers in it are targets or arithmetic, **unverified**. The API contract is also in [management-api.yaml](management-api.yaml) (tag `traffic`).

---

## 1. 目标与边界 / Goals and limits

管理界面的统计报表、防护大屏、应用详情需要：请求数、PV、UV、独立 IP；WAF 自己回复的与后端回复的状态类分开计数；WAF 处理耗时的分位数；每 5 秒的 QPS；Top 榜（客户端系统与浏览器、状态码、来源域名与页面、受访域名与页面）；按路径的请求数、拦截数与最近出现时间；地区分布（访问与拦截，世界到国家、国家到一级行政区）；各模块的计数与趋势（访问名单按条目命中、频率规则按规则名、行为层信号与动作、人机验证）；大屏的「最近攻击」与攻击来源。界面可以同时看多个命名空间，也可以看整个平台。

边界：

- **普通请求不入库，只存汇总。** 事件存储只存安全事件（[events.md](events.md) 第 5 节），这一点不变。汇总是计数、直方图、基数估算草图和有界的 Top 列表，不能还原出单个请求。
- **不拖慢网关。** 热路径只做有上限的内存更新；汇总跟不上就丢并计数，绝不让请求等待。
- **不存原始地址，不存查询串。** 汇总里没有地址；地址只出现在安全事件里（第 6 节）。
- **合并只在服务端做。** 多副本、多网关、多路由、多命名空间、多小时的合并都由管理接口完成，界面不合并草图。
- **估算要标明。** UV、独立 IP、Top 榜、地区、WAF 耗时分位数都是估算，响应里带 `estimate: true`；数据缺了多少由 `coverage` 说明（第 9 节）。

The management console's statistics, dashboard and application pages need: requests, page views, unique visitors, unique addresses; status classes counted apart for replies the WAF made itself and replies from the backend; percentiles of time spent in the WAF; requests per second every 5 seconds; top lists (client OS and browser, status codes, referring hosts and pages, requested hosts and pages); per path, requests, blocks and when it was last seen; where traffic and blocks come from (world to country, country to first-level subdivision); per-module counts and trends (access list hits by entry, rate rules by name, behaviour signals and actions, challenges); and the dashboard's recent attacks and their sources. The console can look at several namespaces at once, or at the whole platform.

Limits:

- **Ordinary requests are not stored, only summarised.** The event store keeps security events only (section 5 of [events.md](events.md)), and that does not change. A summary is counts, histograms, cardinality sketches and bounded top lists, from which no single request can be rebuilt.
- **The gateway is never slowed.** The hot path makes bounded in-memory updates only; summaries that cannot keep up are dropped and counted, and no request ever waits.
- **No raw addresses and no query strings are stored.** Summaries hold no address; addresses appear only in security events (section 6).
- **Merging happens on the server only.** Replicas, gateways, routes, namespaces and hours are merged by the management API; the console never merges sketches.
- **Estimates say so.** Unique visitors and addresses, top lists, regions and WAF time percentiles are estimates, and answers carry `estimate: true`; how much data is missing is given by `coverage` (section 9).

---

## 2. 数据从哪来 / Where the data comes from

```
请求 ──> WAF 模块（每工作线程累计）── 汇报线程：每分钟 summary、每 5 秒 rate ──> 事件 socket
          │                                                                      │
          └─ 安全事件（已有）──────────────────────────────────────────────────>│
                                                                                 v
                                   mxwaf-events sidecar（收齐分片、校验、转发）
                                                                                 │ 双向 TLS（网关自己的证书）
                                                                                 v
                          mxwaf-eventstore（地区解析后丢掉网段）── PostgreSQL（分钟表、小时表、在线表）
                                                                                 │ 只读角色
                                                                                 v
                                   管理接口（授权、跨副本/网关/命名空间合并）──> 界面
```

- **模块**：每个请求结束时（流完成回调）更新它所在路由的状态（第 3 节）。一个汇报线程每分钟把上一分钟各路由的状态取走，写成 `summary` 消息；每 5 秒写一条只含计数的 `rate` 消息。走现有的事件输出（`event_log unix:`）。格式与大小上限见第 5 节。
- **sidecar**（`mxwaf-events`，与发 Kafka、发事件存储的是同一个）：把同一条汇总的分片收齐，校验后与安全事件一起经双向 TLS 发给事件存储。网关由控制器按 Gateway 生成时，sidecar 由控制器按控制面的默认值渲染进代理 Pod，汇总不需要额外的容器或卷。
- **事件存储**：用用户提供的 mmdb 把来源网段解析成地区后丢掉网段，再写进汇总表（第 7 节）；也给安全事件补上地区。5 秒速率保留最近 1 小时（在不记 WAL 的表里，见第 15.5 节）。
- **管理接口**：按调用者的权限选出可见的行，在服务端合并后返回（第 9、10、11 节）。

地区解析放在事件存储而不是 sidecar：mmdb 只需挂进一个 Deployment（用户的 PVC 可以是 ReadWriteOnce），更新 mmdb 不用滚动代理 Pod；代价是网段要经双向 TLS 传到存储进程的内存里，仍然不落盘（第 6 节）。

- **The module** updates the state of the request's route when the request ends (the stream-complete callback; section 3). A reporter thread takes every route's state for the past minute once a minute and writes it as `summary` messages, and every 5 seconds writes a `rate` message with counts only, through the existing event output (`event_log unix:`). Format and size bounds are in section 5.
- **The sidecar** (`mxwaf-events`, the same one that sends to Kafka and to the event store) gathers a summary's parts, checks them and sends them, with the security events, to the event store over mutual TLS. Where the controller provisions a proxy per Gateway, it renders the sidecar into the proxy's Pod from the control plane's defaults; summaries need no extra container or volume.
- **The event store** resolves the source networks to regions with the mmdb the user provides, drops the networks, and writes the summary tables (section 7); it also adds regions to security events. The 5-second rates are kept for the last hour (in an unlogged table; see section 15.5).
- **The management API** selects the rows the caller may see, merges them on the server and answers (sections 9, 10 and 11).

Regions are resolved in the event store rather than the sidecar: the mmdb is mounted into one Deployment only (so the user's PVC may be ReadWriteOnce), and a new mmdb needs no rollout of proxy Pods. The price is that networks travel over mutual TLS into the store's memory; they are still never written (section 6).

---

## 3. 模块里数什么 / What the module counts

按路由（`namespace/route`）各一份，没有路由身份的请求记在网关自己名下（路由为空）。只数经过 HTTP 过滤器链的请求；WebSocket 升级之后的帧与纯 TCP 路由只数升级请求一次（与 WAF 引擎的范围相同）。

| 项 | 怎么数 | 状态（每路由、每工作线程） |
|---|---|---|
| 请求、PV、拦截、只记录、判断不了 | 计数器；PV 是 `GET`、响应 2xx 且 `Content-Type` 为 `text/html` 的请求 | 定长 |
| 状态类，两组 | **`waf`**：模块或访问名单自己回的（拦截页、429、挑战的 302、413、500 等）；**`upstream`**：其他所有响应，含后端不可达时代理代回的 502/503/504。每组 `1xx`–`5xx` 与 `none`（流结束时没有响应，如客户端断开） | 定长 |
| 状态码 | 有界表，最多 32 个（码、组），其余记「其他」 | ≤ 32 项 |
| WAF 耗时 | 模块各回调里实际花的时间之和（单调时钟，不含等请求体到达的时间），进 16 个固定分桶的直方图，上界（微秒）：10、20、50、100、200、500、1 000、2 000、5 000、10 000、20 000、50 000、100 000、200 000、500 000、+∞。可相加合并；分桶属于格式，改分桶要升 `version` | 16 个计数 |
| 独立 IP | 来源地址的带密钥哈希进 HyperLogLog（p=11，2048 个寄存器，每个 1 字节） | 2 KiB |
| UV | 「来源地址 + User-Agent」的带密钥哈希进 HyperLogLog | 2 KiB |
| Top：User-Agent、来源域名、来源页面、受访域名 | 每项一个 Space-Saving 有界 Top（k=32） | 4 × 32 项 |
| Top：受访页面 | Space-Saving（k=32），每项带请求数与拦截数 | 32 项 |
| 来源网段（供地区） | /24（IPv4）、/48（IPv6）网段的 Top（k=64）附「其他」计数；拦截的另一份 | 2 × 64 项 |
| 访问名单 | 被访问名单拒绝的请求：拒绝名单按命中的条目编号计（有界表，k=32，其余记「其他」）；不在放行名单里的记 `allow_miss` | ≤ 32 项 |
| 频率规则 | 按规则名（每路由 ≤ 16 条，[behavior.md](behavior.md) 第 13 节）：`limited`（因这条规则回 429 的请求数）、`started`（一个来源在这条规则下开始超过阈值的次数，即报告为 `over` 的次数） | ≤ 16 项 |
| 行为层 | 每种信号的次数（有界，≤ 32 种）、每种动作（记录、挑战、封禁）的次数 | 定长 |
| 人机验证 | 要求出示通行证、出示了有效的、出示了无效或过期的 | 定长 |

**来源地址**就是行为层用的那个（受可信代理配置约束）。**UV 不下发 Cookie**，按「地址 + UA」估算：同一出口后的多人会算少，同一人换网络会算多，界面写明是估算。

**哈希密钥**：HyperLogLog 用带密钥的哈希（SipHash-2-4，模块内自己实现，见第 15 节）。密钥由控制面生成并存在它自己命名空间的 Secret 里，随模块配置下发给所有网关，所以不同副本、不同网关、不同命名空间的草图可以合并；没有密钥的人造不出把某个寄存器抬高的输入，单靠构造 UA 无法把 UV 估算抬到任意大。文件模式下密钥写在配置里，不写时每个进程随机生成，跨进程的合并就不再成立（启动时警告）。换密钥后，新旧草图合并的结果偏大，接口在跨越换钥时间的查询上带 `incomplete: ["hash-key-changed"]`。

**访问名单的计数依赖 Envoy 的行为，未验证**：访问名单由 Envoy 的 RBAC 过滤器在模块之前执行（[controlplane.md](controlplane.md) 第 15 节），被它拒绝的请求不进模块的请求回调。设计依据是：本地回复会经过整条编码过滤器链，流完成回调对每个过滤器都会调用，所以模块能在结束时看到这个请求，并按 RBAC 写在流信息里的拒绝原因识别它。控制面另在模块的路由配置里放一份该路由合并后的拒绝名单（条目编号与网段），模块在识别出拒绝后对来源地址做最长前缀匹配，得到编号。**这两点都未验证，动手前先在真实 Envoy 上验证。**0.x 的承诺分两级：**按路由的拒绝总数（`allow_miss` 加各条目之和）是必须有的**；**按条目的计数只在验证通过后才做**，否则进下一版，界面在条目处标「未接入」。总数本身也依赖模块能在流结束时看到被拒的请求（同样**未验证**）；若这一点也不成立，总数改由 Envoy 自己的 RBAC 拒绝计数提供（按代理、不分路由，只在 Prometheus 里，不进界面），这时界面的名单总数同样标「未接入」，并写进已知限制。

**条目编号**：`SHA-256("<策略命名空间>/<策略名>\n<allow|deny>\n<网段>")` 的前 16 个十六进制字符。同一条目在配置更新前后编号不变；控制面从它构建的快照知道编号对应的策略与网段（第 11 节）。

**上限**：每个工作线程每分钟最多跟踪 `traffic_routes_max` 条路由（默认 256），超出的路由合进网关名下的「其他路由」并计 `mxwaf_traffic_folded`。按上表，每路由每工作线程约 30 KiB，4 个工作线程、256 条路由时最坏约 30 MiB；默认值压测后定。`traffic_stats off` 整体关闭，关闭时热路径不做任何事。

**热路径成本目标**（压测验收，未验证）：每个请求的统计更新 ≤ 5 µs；开启前后同负载下延迟 P99 增量 ≤ 2%；关闭时为 0。超了就降 k，或把 UA 与来源的 Top 改成抽样，抽样率写进汇总，界面照样标估算。

One per route (`namespace/route`); requests without a route's identity count under the gateway itself (an empty route). Only requests through the HTTP filter chain are counted; frames after a WebSocket upgrade and plain TCP routes count only their upgrade request once (the WAF engine's own scope).

| Item | How | State (per route, per worker) |
|---|---|---|
| Requests, page views, blocked, recorded, unjudged | counters; a page view is a `GET` answered 2xx with `Content-Type` `text/html` | fixed |
| Status classes, two groups | **`waf`**: replies the module or the access list made itself (block page, 429, the challenge's 302, 413, 500, …); **`upstream`**: every other response, including the 502/503/504 the proxy answers when the backend cannot be reached. Each group has `1xx`–`5xx` and `none` (the stream ended without a response, such as a client gone) | fixed |
| Status codes | bounded table, at most 32 (code, group), the rest as "other" | ≤ 32 entries |
| Time in WAF | the time actually spent in the module's callbacks (monotonic clock, not counting the wait for the body to arrive), into a histogram of 16 fixed buckets with upper bounds (µs) 10, 20, 50, 100, 200, 500, 1,000, 2,000, 5,000, 10,000, 20,000, 50,000, 100,000, 200,000, 500,000, +∞. Merged by adding; the buckets belong to the format, and changing them takes a new `version` | 16 counters |
| Unique addresses | a keyed hash of the source address into HyperLogLog (p=11, 2048 one-byte registers) | 2 KiB |
| Unique visitors | a keyed hash of "source address + User-Agent" into HyperLogLog | 2 KiB |
| Top: User-Agent, referring host, referring page, requested host | one Space-Saving bounded top each (k=32) | 4 × 32 entries |
| Top: requested page | Space-Saving (k=32), each entry with requests and blocks | 32 entries |
| Source networks (for regions) | top of /24 (IPv4) and /48 (IPv6) networks (k=64) with an "other" count; another for blocks | 2 × 64 entries |
| Access list | requests the access list refused: deny entries counted by the id of the entry matched (bounded table, k=32, the rest as "other"); a client outside the allow list counts as `allow_miss` | ≤ 32 entries |
| Rate rules | per rule name (≤ 16 per route, section 13 of [behavior.md](behavior.md)): `limited` (requests answered 429 by that rule) and `started` (times a source began to exceed that rule's threshold, i.e. reports of `over`) | ≤ 16 entries |
| Behaviour layer | times each signal fired (bounded, ≤ 32 kinds), times each action (record, challenge, ban) was taken | fixed |
| Challenges | asked for a pass, showed a valid one, showed an invalid or expired one | fixed |

**The source address** is the behaviour layer's (bounded by the trusted proxies setting). **No cookie is set on visitors**: unique visitors are estimated from "address + UA"; several people behind one exit count as fewer, one person changing networks as more, and the console says it is an estimate.

**Hash key**: the HyperLogLogs use a keyed hash (SipHash-2-4, written in the module; see section 15). The control plane generates the key, keeps it in a Secret in its own namespace and sends it with the module configuration to every gateway, so sketches of different replicas, gateways and namespaces merge; without the key no one can craft input that raises a chosen register, so crafted UAs alone cannot push the visitor estimate arbitrarily high. In file mode the key is in the configuration; without it each process draws a random one and merges across processes no longer hold (warned at start). After a key change old and new sketches merge too high, and the API answers a query spanning the change with `incomplete: ["hash-key-changed"]`.

**Counting the access list rests on Envoy behaviour, unverified**: the access list is enforced by Envoy's RBAC filter ahead of the module (section 15 of [controlplane.md](controlplane.md)), and a request it refuses never reaches the module's request callbacks. The design relies on a local reply passing through the whole encoder filter chain and on the stream-complete callback being called for every filter, so the module sees the request when it ends and recognises the refusal by the reason RBAC writes in the stream info. The control plane also puts the route's merged deny list (entry ids and networks) in the module's route configuration, and on a refusal the module finds the longest prefix matching the source address to get the id. **Both points are unverified and are tested on a real Envoy before building on them.** 0.x promises two levels: **the per-route total of refusals (`allow_miss` plus all entries) is required**; **counts by entry are built only once verified**, otherwise they move to the next version and the console shows entries as not wired. The total itself also rests on the module seeing the refused request when it ends (equally **unverified**); should that not hold either, the total comes from Envoy's own RBAC deny counter (per proxy, not per route, in Prometheus only, not in the console), the console then shows list totals as not wired too, and this goes into the known limits.

**Entry ids**: the first 16 hex characters of `SHA-256("<policy namespace>/<policy name>\n<allow|deny>\n<network>")`. An entry keeps its id across configuration updates; the control plane knows from the snapshots it builds which policy and network an id stands for (section 11).

**Bounds**: each worker tracks at most `traffic_routes_max` routes a minute (256 by default); routes beyond fold into the gateway's "other routes" and count in `mxwaf_traffic_folded`. By the table, about 30 KiB per route per worker, about 30 MiB at worst with 4 workers and 256 routes; defaults are set after load tests. `traffic_stats off` turns all of it off, and the hot path then does nothing.

**Hot path targets** (to be load tested, unverified): ≤ 5 µs of statistics per request; ≤ 2% added P99 latency at the same load with it on; nothing with it off. If they are missed, k is lowered or the UA and referrer tops are sampled, with the rate written in the summary and the console still marking estimates.

---

## 4. 高基数字段的归并 / Folding high-cardinality fields

这些字段由请求方决定，不归并会撑爆 Top 表、泄露查询串。模块在更新前就归并：

| 字段 | 归并 |
|---|---|
| 受访页面、来源页面 | 去掉 `?` 与 `#` 起的部分和每段 `;` 起的路径参数；路径段里全是数字（≥ 4 位）的换成 `{n}`，像 UUID 或 ≥ 16 位十六进制的换成 `{id}`；可能是秘密或个人信息的段也换成 `{id}`：含 `@` 的、JWT 形状（三段 base64url）、≥ 12 位且大小写与数字齐全的、≥ 24 位不含 `-`/`_` 且有 ≥ 4 位数字的（汇总保留数周，读汇总的权限低于读业务数据，一次请求就可能进当分钟 Top）；最多 8 段、128 字节，超出的截断并加 `…` |
| 来源域名、受访域名 | 小写，去端口，最多 253 字节；不是合法主机名的记 `(invalid)` |
| 来源（Referer） | 只取方案为 http/https 的；同站来源单独计入「站内」，不进来源域名 Top |
| User-Agent | 最多 256 字节；解析成系统和浏览器在事件存储里做（第 7 节） |

所有字符串按事件格式转义（只输出可打印 ASCII）；**长度上限按转义之后算**，截断只在转义序列之间。Top 表的每项只是一个归并后的字符串和计数。路径页（第 11 节）用的就是这里归并后的受访页面，所以路径是「归并后的形式」，带 `{n}`、`{id}`。

These fields are the requester's to choose; unfolded they would swamp the top tables and leak query strings. The module folds them before counting:

| Field | Folding |
|---|---|
| Requested and referring pages | drop everything from `?` or `#` and each segment's path parameters from `;`; path segments of digits only (4 or more) become `{n}`, ones like a UUID or 16+ hex digits become `{id}`, as do segments that may be a secret or a person's: with an `@`, shaped like a JWT (three base64url parts), 12+ characters mixing upper case, lower case and digits, or 24+ characters without `-` or `_` and with 4+ digits (summaries are kept for weeks, read with less than the application's own rights, and one request can reach a minute's top); at most 8 segments and 128 bytes, the rest cut and marked `…` |
| Referring and requested hosts | lower case, no port, at most 253 bytes; not a valid host name gives `(invalid)` |
| Referer | http and https only; same-site referrers count apart as "internal", not in the referring host top |
| User-Agent | at most 256 bytes; it is parsed into OS and browser in the event store (section 7) |

Every string is escaped as in the event format (printable ASCII only); **length bounds apply after escaping**, and a cut falls only between escape sequences. An entry of a top table is just a folded string and its count. The paths page (section 11) uses the requested page folded here, so paths are given in their folded form, with `{n}` and `{id}`.

---

## 5. 消息与大小上限 / Messages and size bounds

与事件同一输出、同样每条一个 JSON 对象，`version` 跟随事件格式。网关身份不在消息里，由事件存储从客户端证书取（与事件相同）。新类型：

**`summary`**（每个实例、每分钟、每条有流量的路由一条，外加网关名下一条）：

```json
{"version":1,"type":"summary","time":"2026-11-03T08:15:00Z","instance":"9f2c4e1a7b3d5c60",
 "namespace":"shop","route":"web","part":1,"parts":2,
 "counts":{"requests":1200,"page_views":310,"blocked":14,"recorded":3,"unjudged":1,
   "waf":{"1xx":0,"2xx":0,"3xx":2,"4xx":12,"5xx":0,"none":0},
   "upstream":{"1xx":0,"2xx":1101,"3xx":40,"4xx":42,"5xx":3,"none":0},
   "challenge":{"asked":2,"passed":1,"invalid":0},
   "actions":{"record":0,"challenge":2,"ban":0},
   "allow_miss":0,"list_other":0,"folded_routes":0},
 "codes":[[200,"upstream",1050],[403,"waf",12]],
 "latency":[300,500,250,100,30,10,8,2,0,0,0,0,0,0,0,0],
 "signals":[["behavior-rate",5]],
 "rate":[["api-burst",5,1]],
 "lists":[["3fa1c09b2e4d7a10",4]],
 "hll":{"addresses":"<base64，2048 字节>"},
 "top":{"page":[["/products/{n}",800,2]]}}
```

- `instance`：模块进程启动时随机生成的 16 位十六进制，用来分辨同一网关的副本、算覆盖率。
- **每分钟至少一条**：没有任何流量时也发一条网关名下（`route` 为空）的空汇总，作为「这个实例这一分钟活着」的心跳。
- **分片**：计数单元（`counts`、`codes`、`latency`、`signals`、`rate`、`lists`，合计最坏约 6 KB）在**每一片里都完整重复**；草图单元（两个 HLL、五个 Top、`networks`）各自只放进一片，所以 `parts` ≤ 8。接收方按 `(gateway, instance, time, namespace, route)` 合并，计数取先到的一片；缺片只少草图，不少计数，并计入 `parts_missing`。
- 汇报线程把一分钟的发送**分散在这一分钟的前 45 秒里**（每个实例随机起点），避免每分钟整点的突发撑满 Linux 默认长度只有 10 的数据报队列；它不在请求路径上，遇到 `would-block` 可以稍等重试，到第 45 秒还没发出的丢弃并计数（`reason="late"`）。这一点与安全事件不同：事件由工作线程发，绝不等待。

**`rate`**（每个实例每 5 秒一条，可能拆成多条，每条独立、无需重组）：

```json
{"version":1,"type":"rate","time":"2026-11-03T08:15:05Z","instance":"9f2c4e1a7b3d5c60","step":5,
 "routes":[["shop","web",510,3]],"other":[0,0]}
```

**各段的大小上限**：

| 段 | 上限 | 超过时 |
|---|---|---|
| 模块 → sidecar，一个数据报 | `traffic_part_bytes`，默认 60 000，不超过 65 507；单个单元必须装得下（HLL 的 base64 约 2.7 KB，单个 Top 最坏约 9 KB） | 这个单元丢掉，计 `mxwaf_events_dropped{type="summary",reason="oversize"}`。macOS 上单个数据报只到 2048 字节，本机开发时 HLL 装不下，草图会以 `oversize` 丢，计数不受影响 |
| 一条路由一分钟的汇总（全部分片） | 最坏约 50 KB（算术，Top 全满且键都到上限） | — |
| 一个实例一分钟 | 最坏约 256 条路由 × 50 KB ≈ 12.8 MB，平均约 210 KB/s（算术，极端情形） | 超出 `traffic_routes_max` 的路由先在模块里合并 |
| sidecar 收齐分片 | 等最后一片最多 10 秒；同时在收的最多 4096 条、合计 16 MiB | 到时把收到的转发，计 `mxwaf_eventship_summary_partial_total`；表满时新到的丢弃，计 `mxwaf_eventship_summary_dropped_total{reason="buffer-full"}` |
| sidecar → 存储，一条收齐的汇总 | 64 KiB（解析后） | 丢弃，`mxwaf_eventstore_summary_dropped_total{reason="too-large"}` |
| sidecar → 存储，一批 | 请求体 4 MiB，与事件相同 | 同事件 |

Same output as events, one JSON object each, `version` following the event format. The gateway's identity is not in the message; the event store takes it from the client certificate (as for events). New types:

**`summary`** (one per instance, minute and route with traffic, plus one under the gateway itself): as above.

- `instance`: 16 hex characters drawn at random when the module's process starts, telling a gateway's replicas apart and used for coverage.
- **At least one a minute**: with no traffic at all, an empty summary under the gateway itself (empty `route`) is still sent, as the heartbeat that says this instance was alive that minute.
- **Parts**: the count units (`counts`, `codes`, `latency`, `signals`, `rate`, `lists`, about 6 KB at worst together) are **repeated whole in every part**; each sketch unit (two HLLs, five tops, `networks`) goes in exactly one part, so `parts` ≤ 8. The receiver merges by `(gateway, instance, time, namespace, route)` and takes the counts from the first part to arrive; a missing part loses sketches, never counts, and counts towards `parts_missing`.
- The reporter thread **spreads a minute's sending over the first 45 seconds of the minute** (from a random start per instance), so that a burst on the minute does not fill a Linux datagram queue that holds only 10 by default; it is not on the request path and may wait briefly and retry on `would-block`, and what is still unsent at 45 seconds is dropped and counted (`reason="late"`). This differs from security events, which workers send without ever waiting.

**`rate`** (one per instance every 5 seconds, possibly split, each part standing alone with nothing to reassemble): as above.

**Bounds at each leg**:

| Leg | Bound | When over |
|---|---|---|
| Module → sidecar, one datagram | `traffic_part_bytes`, 60,000 by default, at most 65,507; each unit must fit (an HLL in base64 is about 2.7 KB, one top about 9 KB at worst) | that unit is dropped, counted as `mxwaf_events_dropped{type="summary",reason="oversize"}`. On macOS one datagram holds 2,048 bytes, so on a development machine an HLL does not fit and sketches drop as `oversize`, counts unaffected |
| One route's summary for a minute (all parts) | about 50 KB at worst (arithmetic, every top full with keys at their bounds) | — |
| One instance for a minute | about 256 routes × 50 KB ≈ 12.8 MB at worst, about 210 KB/s on average (arithmetic, an extreme) | routes past `traffic_routes_max` are folded in the module first |
| Sidecar gathering parts | waits at most 10 seconds for the last part; at most 4,096 summaries and 16 MiB in progress | what arrived is sent on, counted in `mxwaf_eventship_summary_partial_total`; when full, new ones are dropped as `mxwaf_eventship_summary_dropped_total{reason="buffer-full"}` |
| Sidecar → store, one gathered summary | 64 KiB once parsed | dropped, `mxwaf_eventstore_summary_dropped_total{reason="too-large"}` |
| Sidecar → store, one batch | a 4 MiB body, as for events | as for events |

---

## 6. 地址、地区与隐私 / Addresses, regions and privacy

- **汇总不存地址。** 独立 IP 与 UV 只在 HyperLogLog 里（带密钥哈希的寄存器，不能反推地址）。来源网段（/24、/48，不是单个地址）从模块经 sidecar 传到事件存储的内存，解析成地区后丢掉，不写库、不进日志、不经任何接口返回。
- **Top 来源只给地区，不给网段。** 汇总里没有「Top 来源地址或网段」这一维。大屏的「最近攻击」「攻击来源 Top」「攻击飞线」要的是攻击者的地址，它们**取自安全事件**（已存客户端地址，保留期内按命名空间授权），见第 11 节 `attackers`。这是原始地址出现的唯一地方，规则与现有事件相同。
- **地区**：事件存储用 mmdb 把网段解析成「国家（ISO 3166-1 两字母）+ 一级行政区（ISO 3166-2，如 `CN-BJ`）」，入库的是按地区的计数。mmdb 没有行政区信息时只有国家；不合 `^[A-Z]{2}(-[A-Z0-9]{1,3})?$` 的代码一律记为未知。地图上的坐标由界面按代码取中心点（界面自带公有领域的中心点表），库里不存经纬度。
- **安全事件**：存储按事件的 `client` 补上 `region`（国家、行政区代码），入事件表，查询接口返回。这是事件表新增的列，升级时启动自动加上；只读角色若是手工按列授权的，要补授权（与 `rate`、`release` 列相同）。
- **mmdb 由用户提供**，放在用户自己的 PVC 里挂给事件存储，项目不打包任何地址库，**不按 URL 下载**，文档不推荐供应商。存储每 5 分钟看一次文件的大小与修改时间，有变化就整份重新读入并原子替换；读不了的新文件不替换旧的，计 `mxwaf_eventstore_mmdb_load_failures_total` 并打日志。文件超过 `GOMEMLIMIT` 的十分之一或 1 GiB 拒绝读入（第 15 节）。mmdb 是外部文件，按不可信数据解析（只用内存安全的读取库，不执行其中任何内容）。没配 mmdb 时地区为未知，接口返回 `available: false`，界面显示未接入。

- **Summaries keep no address.** Unique addresses and visitors live only in HyperLogLogs (registers of a keyed hash, from which no address can be read back). Source networks (/24 and /48, never single addresses) travel from the module through the sidecar into the event store's memory, are resolved to regions and dropped: never written, never logged, never returned by any API.
- **Top sources are given as regions, not networks.** Summaries have no "top source address or network" dimension. The dashboard's recent attacks, top attack sources and attack arcs need attackers' addresses, and they **come from security events** (which hold the client address, within retention, authorised by namespace); see `attackers` in section 11. That is the one place raw addresses appear, under the same rules as events today.
- **Regions**: the event store resolves networks with the mmdb to "country (ISO 3166-1 alpha-2) + first-level subdivision (ISO 3166-2, such as `CN-BJ`)", and what is stored is counts by region. Where the mmdb has no subdivisions there is the country only; a code not matching `^[A-Z]{2}(-[A-Z0-9]{1,3})?$` is taken as unknown. Map coordinates are taken by the console from the code (it ships its own public-domain table of centres); no latitude or longitude is stored.
- **Security events**: the store adds `region` (country and subdivision codes) from the event's `client`, keeps it in the events table, and the query API returns it. It is a new column of the events table, added when the store starts after an upgrade; a read-only role granted column by column by hand needs the grant added (as for `rate` and `release`).
- **The mmdb is the user's**, kept in a PVC of the user's and mounted into the event store; the project ships no address database, **never downloads one by URL**, and its documents recommend no vendor. The store checks the file's size and modification time every 5 minutes and, when they change, reads it whole and swaps it in atomically; a new file that cannot be read does not replace the old one, counts in `mxwaf_eventstore_mmdb_load_failures_total` and is logged. A file over a tenth of `GOMEMLIMIT`, or over 1 GiB, is refused (section 15). The mmdb is an outside file and parsed as untrusted data (with a memory-safe reader only, nothing in it executed). Without an mmdb regions are unknown, the API answers `available: false`, and the console shows it as not wired.

---

## 7. 存储 / Storage

三张表，都在事件存储的库里，分区维护与事件一样靠 advisory lock 轮流做：

| 表 | 一行是 | 内容 | 默认保留 | 可配范围 |
|---|---|---|---|---|
| `traffic_minute` | （分钟，网关，实例，命名空间，路由） | 所有计数单元：计数、状态码表、耗时分桶、信号、频率规则、名单命中 | 24 小时（`-summary-minute-retention`） | 1–72 小时 |
| `traffic_hour` | （UTC 小时，网关，命名空间，路由），副本已合并 | 同样的计数单元相加；两个 HLL（各 2048 字节 bytea，寄存器取最大）；Top（系统、浏览器、状态码、来源域名、来源页面、受访域名各留前 64，受访页面留前 128，每项带最近出现的分钟）；按地区计数（全部、拦截各 ≤ 512 个代码）；`summaries`、`parts_missing` | 31 天（`-summary-hour-retention`） | 1–400 天 |
| `traffic_presence` | （UTC 小时，网关，实例） | 60 位的分钟位图：这个实例哪几分钟有汇总到达 | 同小时表 | — |

- **写入即合并**：一条汇总到达时，在同一个事务里写分钟行、把草图与计数并进它所在小时的小时行（行锁），并在位图上置位。同一小时、同一路由的多条汇总在存储内存里最多攒 10 秒再一起并入，减少小时行的改写次数。所以小时行永远与已接受的汇总一致，不需要「整点后再合并」，也不怕进程中途退出。小时行的改写量（每次改写整行，含 4 KiB 的 HLL）要压测，**未验证**。
- **UA 解析**：入库时只对 Top 里的 UA 做（每条汇总 ≤ 32 条，结果有缓存且有上限），存成「系统」「浏览器」两个 Top；原始 UA 串不入库。
- **时间**：汇总的分钟只接受 15 分钟前到 2 分钟后，其余计 `reason="time"` 丢弃。
- **每个网关的上限**：同一分钟的实例最多 `-summary-max-instances-per-gateway`（默认 64），多出的丢弃（`reason="instances"`）；同一分钟的路由最多 `-summary-max-routes-per-gateway`（默认 1024），多出的并进这个网关名下的「其他路由」行（`mxwaf_eventstore_summary_folded_total`）；速率额度 `-summary-per-gateway-bytes-per-second` 默认是总速率的一半（`reason="gateway-rate"`），与事件同理：一个被攻破的网关最多占一半。
- **总额度**：`-summary-bytes-per-second`（默认 1 MiB/s，按收齐后的汇总实际大小计，超出 `reason="total-rate"`）与容量 `-summary-max-bytes`（默认 2 GiB），**与安全事件的额度分开**，互不挤占。**容量满时提前删最旧的小时行，继续写新的**（2026-11-03 定）：总大小达到 `-summary-max-bytes` 时，按天分区从最旧的一天删起，直到降到 90% 以下；每删一天计 `mxwaf_eventstore_summary_evicted_days_total`，`mxwaf_eventstore_summary_oldest_hour` 给出现存最早的小时，并告警。查询范围碰到被提前删掉的部分时响应带 `incomplete: ["evicted"]`。只有分钟行自己就超过容量、已经没有小时行可删时，才停写并计 `reason="capacity"`、`mxwaf_eventstore_summary_full` 为 1。**这与安全事件不同**：事件只按保留期删、满了停写，因为事件是证据，提前删会让一次洪水抹掉它之前的攻击记录；汇总只是统计，不是证据，丢掉最旧的统计比停掉最新的统计代价小。内置 PostgreSQL 时，事件与汇总的容量之和不能超过卷的 80%（Helm 校验）。
- **算术估计（未验证）**：小时行最坏约 70 KB（Top 全满且键都到上限）；256 条路由 × 744 小时的最坏约 13 GB，远超默认容量，但这要求每条路由每小时都有满表的长键；常见站点每行几 KB。分钟行每行约 1.5 KB，256 条路由 × 4 个实例 × 1440 分钟最坏约 2.2 GB/天。默认值压测后定。
- **5 秒速率**：原设计是只在存储进程内存里保留最近 1 小时、0.x 只支持单副本事件存储；实现改成不记 WAL 的表，保留 1 小时，多副本各自写入、查询时相加（偏离原设计，已接受，见第 15.5 节）。每个 5 秒段的序列数上限 `-rate-max-series`（默认 2048），多出的并进网关名下的「其他路由」。

Three tables, in the event store's database, their partitions maintained in turns by an advisory lock as for events:

| Table | A row is | What it holds | Kept by default | Settable |
|---|---|---|---|---|
| `traffic_minute` | (minute, gateway, instance, namespace, route) | every count unit: counts, status code table, time buckets, signals, rate rules, list hits | 24 hours (`-summary-minute-retention`) | 1–72 hours |
| `traffic_hour` | (UTC hour, gateway, namespace, route), replicas merged | the same count units added; two HLLs (2,048-byte bytea each, registers at their maximum); tops (OS, browser, status code, referring host, referring page, requested host, the first 64 each; requested page, the first 128, each entry with the minute it was last seen); counts by region (all and blocked, ≤ 512 codes each); `summaries` and `parts_missing` | 31 days (`-summary-hour-retention`) | 1–400 days |
| `traffic_presence` | (UTC hour, gateway, instance) | a 60-bit map of minutes: which minutes of this instance had a summary arrive | as the hour table | — |

- **Merged as written**: when a summary arrives, one transaction writes its minute row, merges its sketches and counts into the hour row of its hour (under a row lock) and sets its bit in the map. Summaries of the same hour and route are held in the store's memory for at most 10 seconds and merged in together, to rewrite hour rows less often. So an hour row always agrees with the summaries accepted, with no rollup after the hour and nothing lost to a process stopping half way. The rewriting of hour rows (each rewrite rewrites the row, its 4 KiB of HLL included) is to be load tested, **unverified**.
- **UA parsing** happens at ingest, on the top UAs only (≤ 32 per summary, results cached within a bound), stored as "OS" and "browser" tops; the raw UA strings are not stored.
- **Time**: a summary's minute is accepted from 15 minutes ago to 2 minutes ahead; the rest is dropped as `reason="time"`.
- **Bounds per gateway**: at most `-summary-max-instances-per-gateway` (64 by default) instances in one minute, the rest dropped (`reason="instances"`); at most `-summary-max-routes-per-gateway` (1,024 by default) routes in one minute, the rest folded into the gateway's "other routes" row (`mxwaf_eventstore_summary_folded_total`); a rate share `-summary-per-gateway-bytes-per-second`, half the total by default (`reason="gateway-rate"`), as for events: a gateway taken over takes half at most.
- **Totals**: `-summary-bytes-per-second` (1 MiB/s by default, by the gathered summary's real size, `reason="total-rate"` beyond) and the capacity `-summary-max-bytes` (2 GiB by default), **apart from the security events' budgets**, neither taking from the other. **When full, the oldest hour rows are deleted early and new ones keep being written** (decided 2026-11-03): once the total reaches `-summary-max-bytes`, daily partitions are deleted oldest first until it is under 90%; each day deleted counts in `mxwaf_eventstore_summary_evicted_days_total`, `mxwaf_eventstore_summary_oldest_hour` gives the earliest hour left, and an alert fires. A query reaching into what was deleted early carries `incomplete: ["evicted"]`. Only when the minute rows alone exceed the capacity and no hour rows are left to delete do new summaries stop, counted as `reason="capacity"`, with `mxwaf_eventstore_summary_full` at 1. **This differs from security events**, which go by retention only and stop when full, because events are evidence and deleting them early would let a flood erase the attacks before it; summaries are statistics, not evidence, and losing the oldest statistics costs less than stopping the newest. With the built-in PostgreSQL, the events' and the summaries' capacities together may not pass 80% of the volume (Helm checks).
- **Arithmetic (unverified)**: an hour row is about 70 KB at worst (every top full of keys at their bounds); 256 routes × 744 hours make about 13 GB at worst, far over the default capacity, but only if every route has full tables of long keys every hour; a common site's rows are a few KB. A minute row is about 1.5 KB; 256 routes × 4 instances × 1,440 minutes make about 2.2 GB a day at worst. Defaults are set after load tests.
- **5-second rates**: the design kept them in the store process's memory for the last hour, with a single event store replica in 0.x; the implementation keeps them in an unlogged table for an hour, several replicas each writing theirs and queries adding them up (a departure from the design, accepted; see section 15.5). At most `-rate-max-series` series per 5-second slot (2,048 by default), the rest folded into the gateway's "other routes".

---

## 8. 丢弃与计数 / Drops and their counters

每一段丢了什么都有计数，界面上的「部分」靠第 9 节的覆盖率，运维靠这些指标：

| 段 | 指标 | `reason` |
|---|---|---|
| 模块 | `mxwaf_events_dropped{type,reason}`，`type` 新增 `summary`、`rate` | `oversize`、`unavailable`、`would-block`、`misconfigured`（同事件），`late`（汇报线程第 45 秒仍未发出） |
| 模块 | `mxwaf_traffic_folded` | 并进「其他路由」的请求数 |
| sidecar | `mxwaf_eventship_summary_received_total`、`mxwaf_eventship_summary_partial_total`、`mxwaf_eventship_summary_dropped_total{reason}` | `invalid`、`buffer-full`、`failed` |
| 事件存储 | `mxwaf_eventstore_summary_dropped_total{reason}` | `invalid`、`too-large`、`time`、`instances`、`gateway-rate`、`total-rate`、`capacity`、`size-unknown`、`database`、`stopping`、`duplicate`、`pending-full`、`pending-gateway`、`folded-full`、`off`（统计关闭）；5 秒速率的 `mxwaf_eventstore_rate_dropped_total` 另有 `off` |
| 事件存储 | `mxwaf_eventstore_summary_evicted_days_total`、`mxwaf_eventstore_summary_oldest_hour`、`mxwaf_eventstore_summary_folded_total`、`mxwaf_eventstore_summary_full`、`mxwaf_eventstore_summary_last_measured_timestamp_seconds`、`mxwaf_eventstore_summary_size_unknown`、`mxwaf_eventstore_mmdb_load_failures_total`、`mxwaf_eventstore_region_lookups_total{result}`（`found`、`not-found`、`no-mmdb`） | — |

存储的 Helm 告警规则加上：汇总提前删除了小时行、汇总停写（容量满且无可删）、汇总持续丢弃、mmdb 读不了。

Every leg counts what it drops; the console's "partial" comes from the coverage of section 9, and operators have these metrics: see the table above. The store's Helm alert rules gain: hour rows deleted early, summaries stopped (full with nothing left to delete), summaries dropped persistently, and an mmdb that cannot be read. The store's metrics also include `mxwaf_eventstore_summary_evicted_days_total`, `mxwaf_eventstore_summary_oldest_hour`, and when the tables' size was last measured and whether it cannot be (`mxwaf_eventstore_summary_last_measured_timestamp_seconds`, `mxwaf_eventstore_summary_size_unknown`).

---

## 9. 合并、时间与覆盖率 / Merging, time and coverage

**服务端合并**：所有字段都可合并，管理接口按请求选出的行合并：计数与耗时分桶相加；HLL 逐寄存器取最大（同一密钥下，这对草图是精确的合并）；Top 按键相加后取前 N（近似，标估算）；地区计数相加。界面只拿合并后的结果，不拿草图。

**两种粒度**：

- 计数类（请求、PV、状态类、拦截、耗时分位、模块计数）在分钟保留期内按分钟算，`from`/`to` 是整分钟就精确到分钟；更早的按小时行算。
- 草图类（UV、独立 IP、Top、地区、路径）**只有小时粒度**，包括当前这一小时（到目前为止）。`from`/`to` 不在整点时，草图类用覆盖它的整小时，响应里的 `sketchFrom`、`sketchTo` 写明实际范围。

**时区**：`from`、`to` 必须在整分钟上（RFC 3339，可带偏移）；`tz` 是相对 UTC 的分钟偏移（−720 到 +840，默认 0），决定 `step=day` 的日界和返回时间的写法。小时行按 UTC 整点对齐，所以**`tz` 不是整小时（如 +330、+345）时，`series` 的 `step=hour`、`step=day`（以及超出分钟保留期而改用小时的 `step=minute`）回 400**，不给错位的桶；分钟粒度不受影响。其他接口在这类时区下只用 `tz` 写时间。响应带 `alignment: "utc-hour"`。

**分位数**：WAF 耗时的 p50、p95、p99 由合并后的分桶算，取累计数首次达到该比例的那个桶的上界，所以是「不超过」的值，精度到一个桶（相邻桶的比例约 2–2.5 倍）。落在最后一个桶时给出最后一个有限上界并带 `overflow: true`。

**估算**：UV、独立 IP、Top、地区、分位数在响应里带 `estimate: true`。HLL（p=11）的标准误差约 2.3%，基数约 5 000 到 10 000 时偏高可达约 10%（第 15.5 节）；Top 的计数可能偏大，排名靠后的可能缺；地区只覆盖每分钟 Top 64 的网段，其余记入 `unresolved`。

**覆盖率**：`coverage` 说明数据收齐了多少，单位是「实例·分钟」：

- `expected`：视图里的每个网关的每个实例，从它在范围内第一次有汇总到最后一次有汇总之间的每一分钟（由在线表算出）。
- `received`：其中确实有汇总到达的分钟。
- `partsMissing`：计数到了、但部分草图分片没到的汇总数。sidecar 还不收齐分片，所以一条分成几片的汇总，在补全它的那片到达前一直算缺片（补全时由存储减回）。
- `settledTo`：最近一个认为已收齐的分钟（当前分钟往前 2 分钟）；之后的分钟不计入期望，界面显示为「进行中」。

`received < expected` 时界面显示「部分」，计数类数字显示为「≥」。实例在范围开头之前就停发、或在结尾之后才开始的，算不出来，这是这种算法的局限，写明。

**Merging on the server**: every field merges, and the API merges the rows the request selects: counts and time buckets add; HLLs take each register's maximum (under one key, an exact merge of the sketches); tops add by key and keep the first N (approximate, marked as estimates); region counts add. The console gets the merged result only, never sketches.

**Two granularities**:

- Counts (requests, page views, status classes, blocks, time percentiles, module counts) are by the minute within the minute retention, exact to the minute when `from`/`to` are whole minutes; older ranges use the hour rows.
- Sketches (unique visitors and addresses, tops, regions, paths) are **by the hour only**, the current hour (so far) included. When `from`/`to` are not on the hour, sketches use the whole hours covering them, and the answer's `sketchFrom` and `sketchTo` give the range actually used.

**Time zones**: `from` and `to` must be whole minutes (RFC 3339, an offset allowed); `tz` is an offset from UTC in minutes (−720 to +840, 0 by default) and sets the day boundary of `step=day` and how times are written back. Hour rows align with UTC hours, so **with a `tz` that is not whole hours (such as +330 or +345), `series` with `step=hour` or `step=day` (or `step=minute` past the minute retention, which falls back to hours) answers 400** rather than misplaced buckets; minutes are unaffected. Other endpoints only write times in such a zone. Answers carry `alignment: "utc-hour"`.

**Percentiles**: p50, p95 and p99 of time in the WAF come from the merged buckets, as the upper bound of the bucket where the running count first reaches that share, so they are "at most" values, accurate to one bucket (about 2 to 2.5 times between neighbouring bounds). One falling in the last bucket is given as the last finite bound with `overflow: true`.

**Estimates**: unique visitors and addresses, tops, regions and percentiles carry `estimate: true`. An HLL at p=11 has a standard error of about 2.3%, and runs up to about 10% high for cardinalities of about 5,000 to 10,000 (section 15.5); top counts may be high and lower entries may be missing; regions cover only each minute's top 64 networks, the rest counted as `unresolved`.

**Coverage**: `coverage` says how much of the data arrived, in instance-minutes:

- `expected`: for each instance of each gateway in the view, every minute from its first summary in the range to its last (from the presence table).
- `received`: those minutes in which a summary did arrive.
- `partsMissing`: summaries whose counts arrived but some of whose sketch parts did not. With no sidecar gathering parts yet, a summary in several parts counts as missing parts until the part completing it arrives (the store then takes it back).
- `settledTo`: the latest minute taken as complete (2 minutes before the current one); later minutes are not expected, and the console shows them as in progress.

With `received < expected` the console shows "partial" and counts as "≥". An instance that stopped before the range began, or started after it ended, cannot be told; that is a limit of this method, stated as such.

---

## 10. 授权 / Authorisation

每个请求选一种视图，三选一；不选或多选回 400。授权失败一律 403，不说对象存不存在。

| 视图 | 参数 | 看到的行 | Kubernetes 令牌 | 界面账号 |
|---|---|---|---|---|
| 命名空间 | `namespaces=a,b,…`（1–20 个） | 这些命名空间的行，且只来自**此刻服务该命名空间路由的网关**（与事件相同） | 每个命名空间各做一次 `list httproutes`（与命名空间事件相同）；有任何一个不通过就整个回 403，`problems` 里逐个写「不能读命名空间 x」（只是复述调用者给的名字，不透露是否存在），不返回部分结果 | 每个命名空间都在账号的可访问列表里 |
| 网关 | `gateway=<ns>/<name>` | 这个网关的所有行，含没有路由身份的、「其他路由」的 | 子资源 `gateways/events` 的 `get`，带命名空间与名字（与网关事件相同） | 账号可访问全部命名空间 |
| 平台 | `platform=true` | 所有网关的所有行 | **只给全局管理员**：集群范围的 `list wafpolicies.mxwaf.matrixplus.io`（SubjectAccessReview 不带命名空间） | **只给全局管理员**：账号可访问全部命名空间 |

- 可选的 `routes=<ns>/<name>,…`（≤ 20）只在已选视图里再收窄：命名空间视图下，路由的命名空间必须在 `namespaces` 里；网关视图下只留这个网关的行。不在视图里的路由回 400，不回空结果。
- **全局管理员**（2026-11-03 定）：可访问全部命名空间的界面账号，或带集群范围 `list wafpolicies` 的令牌。平台视图只给他们；普通租户只能用命名空间视图看自己能读的命名空间（以及有 `gateways/events` 权限的网关视图）。
- `attackers` 带地址：命名空间视图、网关视图的授权与事件完全相同（`list httproutes`、`gateways/events`）；平台视图同样只给全局管理员，令牌另要集群范围的 `list httproutes`。
- **名单条目的遮蔽**：`modules` 返回的名单条目来自哪条策略，与路由视图同一规矩（[management-api.md](management-api.md) 第 3 节）：调用者能 `get` 那条策略时给出策略名与网段；不能时只给策略的命名空间和 `masked: true`，不给网段。
- **写入不校验，查询按当前关系过滤**：与事件同样的局限：被攻破的网关能写假的汇总（计数、草图、声称属于别的命名空间的行），这些行在那个命名空间的路由挂到它之后会出现在租户视图里。写进已知限制。
- **资源上限**：每次查询最多扫描 31 天，单次响应不超过 4 MiB，数据库语句超时 10 秒（超时回 503）；与其他接口共用按调用者的限速（429）。

Each request picks one view of three; none or more than one answers 400. Every authorisation failure answers 403 without telling whether anything exists.

| View | Parameter | Rows seen | Kubernetes token | UI account |
|---|---|---|---|---|
| Namespaces | `namespaces=a,b,…` (1–20) | those namespaces' rows, only from **gateways serving a route of that namespace right now** (as for events) | one `list httproutes` per namespace (as for a namespace's events); if any fails the whole request answers 403, with `problems` naming each "may not read namespace x" (only repeating names the caller gave, telling nothing of existence), and no partial result | every namespace is in the account's list |
| Gateway | `gateway=<ns>/<name>` | all of that gateway's rows, including those without a route's identity and "other routes" | `get` on the subresource `gateways/events`, with namespace and name (as for a Gateway's events) | an account for all namespaces |
| Platform | `platform=true` | every gateway's rows | **global administrators only**: cluster-wide `list wafpolicies.mxwaf.matrixplus.io` (a SubjectAccessReview without a namespace) | **global administrators only**: an account for all namespaces |

- An optional `routes=<ns>/<name>,…` (≤ 20) only narrows the chosen view: in a namespaces view each route's namespace must be among `namespaces`; in a gateway view only that gateway's rows remain. A route outside the view answers 400, not an empty result.
- **Global administrators** (decided 2026-11-03): UI accounts that may see all namespaces, or tokens with cluster-wide `list wafpolicies`. Only they get the platform view; ordinary tenants use the namespaces view for the namespaces they may read (and a gateway view where they hold `gateways/events`).
- `attackers` carries addresses: its namespaces and gateway views are authorised exactly as events are (`list httproutes`, `gateways/events`); its platform view is for global administrators only as well, and a token also needs cluster-wide `list httproutes`.
- **Masking list entries**: which policy an entry returned by `modules` comes from follows the route view's rule ([management-api.md](management-api.md), section 3): where the caller may `get` that policy, its name and the network are given; otherwise only the policy's namespace and `masked: true`, with no network.
- **Writes are not checked; queries filter by the current relation**: the same limit as for events: a gateway taken over can write false summaries (counts, sketches, rows claiming another namespace), which show in that namespace's view once one of its routes attaches to that gateway. Listed among the known limits.
- **Resource bounds**: a query scans 31 days at most, an answer is at most 4 MiB, and the database statement times out after 10 seconds (answering 503); the per-caller rate limit shared with the other endpoints applies (429).

---

## 11. 接口契约 / API contract

都在 `/api/v1` 下，都是 `GET`，控制面已实现（未在真实集群验证）。OpenAPI 定义见 [management-api.yaml](management-api.yaml) 的 `traffic` 标签，字段名以那里为准。

All under `/api/v1`, all `GET`, built in the control plane (unverified on a real cluster). The OpenAPI definitions are under the tag `traffic` in [management-api.yaml](management-api.yaml), which is authoritative for field names.

**公共参数 / Common parameters**

| 参数 / Parameter | 含义 / Meaning |
|---|---|
| `namespaces` \| `gateway` \| `platform` | 视图，三选一（第 10 节）/ The view, exactly one (section 10) |
| `routes` | 可选，`ns/name` 逗号分隔，≤ 20 / Optional, comma-separated `ns/name`, ≤ 20 |
| `from`、`to` | RFC 3339，整分钟，`from < to`，跨度 ≤ 31 天，不早于小时保留期；默认最近 1 小时 / RFC 3339, whole minutes, `from < to`, ≤ 31 days apart, not before the hour retention; the last hour by default |
| `tz` | 分钟偏移，−720 到 840，默认 0 / Offset in minutes, −720 to 840, 0 by default |

**公共响应字段 / Common answer fields**：`from`、`to`、`tz`、`alignment`、`coverage`（`expected`、`received`、`partsMissing`、`settledTo`）、`incomplete`（与事件相同的取值，另加 `hash-key-changed`、`evicted`（容量满时提前删掉的部分）、`minute-retention`（请求的分钟粒度已超出分钟保留期，改用小时））。草图类另有 `sketchFrom`、`sketchTo`、`estimate`。 / `from`, `to`, `tz`, `alignment`, `coverage` (`expected`, `received`, `partsMissing`, `settledTo`), `incomplete` (the values events use, plus `hash-key-changed`, `evicted` (deleted early when storage was full) and `minute-retention`: minute granularity was asked past the minute retention and hours were used). Sketch answers also have `sketchFrom`, `sketchTo` and `estimate`.

**端点 / Endpoints**

| 路径 / Path | 额外参数 / Extra parameters | 返回 / Returns |
|---|---|---|
| `/traffic/summary` | — | 总览 / Totals |
| `/traffic/series` | `step=minute\|hour\|day`、`metrics`（≤ 8 个）| 时间序列，≤ 1 500 点 / Series, ≤ 1,500 points |
| `/traffic/top` | `dimension=os\|browser\|status\|referrer-host\|referrer-page\|host\|page`、`limit`（1–64，默认 10）| Top 列表 / A top list |
| `/traffic/paths` | `sort=requests\|blocked\|last-seen`、`limit`（1–128，默认 50）| 按路径 / By path |
| `/traffic/regions` | `kind=all\|blocked`、`scope=world\|country:<ISO 3166-1>` | 按地区 / By region |
| `/traffic/rate` | `last`（秒，60–3600，5 的倍数，默认 300）；不接受 `from`、`to`、`tz` | 每 5 秒 / Every 5 seconds |
| `/traffic/modules` | — | 名单、频率规则、行为层、人机验证 / Lists, rate rules, behaviour, challenges |
| `/traffic/attackers` | `limit`（1–100，默认 20）；跨度不超过事件保留期 / span within the event retention | 攻击来源（取自安全事件）/ Attack sources (from security events) |

`series` 的指标 / `series` metrics：`requests`、`pageViews`、`blocked`、`recorded`、`unjudged`、`waf.4xx`、`waf.5xx`、`waf.3xx`、`upstream.2xx`、`upstream.3xx`、`upstream.4xx`、`upstream.5xx`、`upstream.none`、`wafP50`、`wafP95`、`wafP99`、`listHits`、`rateLimited`、`rateStarted`、`challengeAsked`、`challengePassed`、`challengeInvalid`、`bans`，以及只在 `step=hour|day` 可用的 `visitors`、`addresses`（在 `step=minute` 下要它们回 400）。 / and, only with `step=hour|day`, `visitors` and `addresses` (asked with `step=minute`, 400).

**响应示例 / Example answers**

`/traffic/summary`：

```json
{"from":"2026-11-03T00:00:00+08:00","to":"2026-11-04T00:00:00+08:00","tz":480,"alignment":"utc-hour",
 "sketchFrom":"2026-11-03T00:00:00+08:00","sketchTo":"2026-11-04T00:00:00+08:00",
 "requests":1820000,"pageViews":402000,
 "visitors":{"value":51200,"estimate":true},"addresses":{"value":38900,"estimate":true},
 "outcomes":{"blocked":2310,"recorded":420,"unjudged":35},
 "status":{"waf":{"1xx":0,"2xx":0,"3xx":110,"4xx":2200,"5xx":0,"none":0},
           "upstream":{"1xx":0,"2xx":1702000,"3xx":60000,"4xx":52000,"5xx":1300,"none":2390}},
 "wafLatency":{"p50Micros":100,"p95Micros":500,"p99Micros":2000,"overflow":false,"estimate":true},
 "coverage":{"expected":5760,"received":5752,"partsMissing":3,"settledTo":"2026-11-03T23:58:00+08:00"},
 "incomplete":[]}
```

`/traffic/series`：

```json
{"from":"…","to":"…","tz":480,"step":"hour","alignment":"utc-hour",
 "times":["2026-11-03T00:00:00+08:00","2026-11-03T01:00:00+08:00"],
 "series":{"requests":[80000,61000],"visitors":[2100,1700]},
 "estimate":{"visitors":true},
 "coverage":{"expected":[240,240],"received":[240,238],"partsMissing":[0,1],"settledTo":"…"},
 "incomplete":[]}
```

`/traffic/top`（`status` 维度的项另带 `group`，`waf` 或 `upstream`）/ (items of the `status` dimension also carry `group`, `waf` or `upstream`)：

```json
{"dimension":"browser","sketchFrom":"…","sketchTo":"…","estimate":true,
 "items":[{"key":"Chrome","count":910000},{"key":"Safari","count":402000}],
 "other":508000,"total":1820000,"coverage":{…},"incomplete":[]}
```

`/traffic/paths`：

```json
{"sketchFrom":"…","sketchTo":"…","estimate":true,
 "items":[{"namespace":"shop","route":"web","path":"/products/{n}","requests":800000,"blocked":120,
           "lastSeen":"2026-11-03T23:57:00+08:00"}],
 "coverage":{…},"incomplete":[]}
```

`lastSeen` 是这个路径最近一次进入某分钟 Top 的分钟，不是逐请求的时间。 / `lastSeen` is the latest minute in which the path made that minute's top, not a per-request time.

`/traffic/regions`：

```json
{"kind":"blocked","scope":"country:CN","available":true,"sketchFrom":"…","sketchTo":"…","estimate":true,
 "items":[{"code":"CN-BJ","count":120},{"code":"CN-GD","count":95}],
 "unknown":14,"unresolved":31,"coverage":{…},"incomplete":[]}
```

`scope=world` 时 `code` 是国家代码（ISO 3166-1），`scope=country:XX` 时是该国的一级行政区代码（ISO 3166-2）；`unknown` 是 mmdb 查不到或只有国家的，`unresolved` 是不在每分钟 Top 64 网段里、没有解析的。没有 mmdb 时 `available: false`、`items` 为空。 / With `scope=world`, `code` is a country (ISO 3166-1); with `scope=country:XX`, that country's first-level subdivisions (ISO 3166-2). `unknown` counts what the mmdb could not place or placed at country level only; `unresolved`, what was outside each minute's top 64 networks and never looked up. Without an mmdb, `available: false` and `items` is empty.

`/traffic/rate`：

```json
{"step":5,"times":["2026-11-03T23:55:00+08:00","…"],"requests":[510,498],"blocked":[3,1],
 "instances":[4,4],"expectedInstances":4,"incomplete":[]}
```

`/traffic/modules`：

```json
{"lists":{"items":[
   {"id":"3fa1c09b2e4d7a10","list":"deny","network":"203.0.113.0/24","policy":{"namespace":"edge","name":"deny-scanners"},"hits":40},
   {"id":"77c0d2e1f9a35b48","list":"deny","masked":true,"policy":{"namespace":"platform"},"hits":12},
   {"id":"0b9e5a3c1d2f4e67","list":"deny","known":false,"hits":3}],
   "allowMiss":7,"other":0},
 "rate":{"items":[{"namespace":"shop","route":"web","rule":"api-burst","limited":5100,"started":12}]},
 "behavior":{"signals":{"behavior-rate":5300,"behavior-scan":20},"actions":{"record":0,"challenge":40,"ban":3}},
 "challenge":{"asked":40,"passed":31,"invalid":2},
 "coverage":{…},"incomplete":[]}
```

名单条目：`known: false` 表示控制面从启动以来构建的快照里都没有这个编号（策略已删改、或控制面重启过），只给编号；每次最多 64 项（按命中数），其余计入 `other`。 / List entries: `known: false` means no snapshot the control plane built since it started has that id (the policy was changed or deleted, or the control plane restarted), and only the id is given; at most 64 entries a time (by hits), the rest in `other`.

`/traffic/attackers`：

```json
{"items":[{"address":"198.51.100.7","events":310,"lastSeen":"2026-11-03T23:56:12.120+08:00",
           "region":{"country":"US","subdivision":"US-CA"}}],
 "incomplete":["not-served-now"]}
```

按客户端地址统计「拦截」类安全事件（[events.md](events.md) 第 5 节的 `blocked` 类：拦截、标记、模块回了状态码的）；计数是存下来的事件数，不是请求数，受事件存储的额度与丢弃影响，所以带事件的 `incomplete`。「最近攻击」直接用已有的事件列表（`type=blocked`）。 / Counts "blocked"-kind security events by client address (the `blocked` kind of section 5 of [events.md](events.md): blocked, flagged, or answered with a status by the module); counts are events stored, not requests, subject to the event store's budgets and drops, hence the events' `incomplete`. "Recent attacks" use the existing event list (`type=blocked`).

已有的事件接口：`Event` 增加 `region`（`country`、`subdivision`）。 / Existing event endpoints: `Event` gains `region` (`country`, `subdivision`).

**错误 / Errors**：400（参数不合法、视图不是恰好一个、`routes` 越出视图、指标与粒度不配）、401、403、429、503（没有事件存储、数据库不可用或查询超时），格式同其他接口（RFC 9457）。文件模式下只有 `namespaces=file` 与 `platform=true` 有意义，后者用静态令牌即可。 / 400 (invalid parameters, not exactly one view, `routes` outside the view, a metric that does not go with the step), 401, 403, 429, 503 (no event store, the database unavailable, or the query timed out), in the same format as the other endpoints (RFC 9457). In file mode only `namespaces=file` and `platform=true` make sense, the latter with the static token.

---

## 12. 部署 / Deployment

- **安装开关，默认关**（2026-11-03 定，压测通过前不改默认）：控制面参数 `--traffic-stats`，Helm 值 `controlplane.traffic.enabled`（默认 `false`）。关着时控制面不下发任何统计配置，模块热路径不做任何事，`/info` 的 `traffic.enabled` 为 `false`，界面各统计页显示「未开启」。测试环境可手工打开（`--set controlplane.traffic.enabled=true`），不代表默认值。
- **控制面**：开启后把 `traffic_stats on`、`traffic_routes_max`、`traffic_part_bytes` 与哈希密钥写进下发给所有网关的模块配置。密钥 Secret 在控制面命名空间里，控制面首次启动时生成，卸载时保留（删了之后新旧草图不能合并）。控制面还要给每条有访问名单的路由下发拒绝名单的条目编号（第 3 节）。
- **代理**：控制器按 Gateway 生成的代理 Pod 里，事件 sidecar 照常由控制器按控制面的默认值渲染；汇总不加容器、不加卷。开统计而没开事件 sidecar 时，模块的汇总全部计 `unavailable`，控制面启动时警告。
- **事件存储**：`eventStore.traffic.mmdb.existingClaim`（用户的 PVC）与 `eventStore.traffic.mmdb.path`；额度与保留期见第 7 节的参数，Helm 里对应 `eventStore.traffic.*`。
- `/info` 增加 `traffic`：`enabled` 即上面的安装开关，`regions` 表示是否有可用的 mmdb；界面据此显示「未开启」或「未接入」。

- **An installation switch, off by default** (decided 2026-11-03; the default stays until load tests pass): the control plane flag `--traffic-stats`, the Helm value `controlplane.traffic.enabled` (default `false`). While off, the control plane sends no statistics settings, the module's hot path does nothing, `/info` has `traffic.enabled` at `false`, and the console's statistics pages show "not enabled". The resident development environment turns it on by hand (`--set controlplane.traffic.enabled=true`), which says nothing about the default.
- **Control plane**: when on, it writes `traffic_stats on`, `traffic_routes_max`, `traffic_part_bytes` and the hash key into the module configuration of every gateway. The key's Secret is in the control plane's namespace, generated at its first start and kept on uninstall (once deleted, old and new sketches no longer merge). The control plane also sends, for every route with an access list, the deny entries' ids (section 3).
- **Proxies**: in the Pods the controller provisions per Gateway, the events sidecar is rendered by the controller from the control plane's defaults as before; summaries add no container and no volume. With statistics on and no events sidecar, every summary counts as `unavailable` in the module, and the control plane warns at start.
- **Event store**: `eventStore.traffic.mmdb.existingClaim` (the user's PVC) and `eventStore.traffic.mmdb.path`; budgets and retentions are the settings of section 7, under `eventStore.traffic.*` in Helm.
- `/info` gains `traffic`: `enabled` is the installation switch above, `regions` whether a usable mmdb is loaded; from them the console shows "not enabled" or "not wired".

---

## 13. 依赖 / Dependencies

都**待核对**（存在、来源、版本、维护、许可证、漏洞），核对前不加：

- 模块（Rust）：HyperLogLog 与 Space-Saving 自己实现（各约百行、无 unsafe），不加依赖；SipHash-2-4 也自己实现（标准库的 `SipHasher` 已弃用，且标准库的哈希不保证跨版本不变；只在测试里拿它对照），按论文与参考实现的向量测试。
- 事件存储（Go）：mmdb 读取，候选 `github.com/oschwald/maxminddb-golang`；UA 解析，候选 `github.com/ua-parser/uap-go`（含其规则文件），或只做常见系统与浏览器的简单匹配、不加依赖。

All **to be checked** (exists, source, version, maintenance, licence, vulnerabilities) before being added:

- Module (Rust): HyperLogLog and Space-Saving written in-house (about a hundred lines each, no unsafe), no dependency; SipHash-2-4 written in-house as well (the standard library's `SipHasher` is deprecated, and its hashers are not promised to stay the same across releases; it is used in the tests only, to check against), tested with the vectors of the paper and the reference implementation.
- Event store (Go): mmdb reading, candidate `github.com/oschwald/maxminddb-golang`; UA parsing, candidate `github.com/ua-parser/uap-go` (with its rule file), or simple matching of common systems and browsers with no dependency.

---

## 14. 下一版与未决 / Next version and open

- **已知限制**：路径归并只换掉全数字（≥ 4 位）与像 UUID、≥ 16 位十六进制的段；更短的令牌、会话号等若出现在路径段里，会进受访页面与来源页面 Top。下一版考虑按熵或字符类再归并。
- **给界面实现者**：Top 的键（受访页面、来源页面、来源域名、受访域名、UA）是请求方能控制的文本（第 4 节的转义形式），界面必须当文本转义后显示，不能当 HTML 插入，也不能直接做成可点的链接。
- **下一版**：人机验证按客户端类型（页面导航、XHR、带通行证头的原生客户端）分开计数；访问名单按条目计数（未验证；在真实 Envoy 上验证不通过就在下一版做）；名单编号映射持久化（现在控制面重启后旧编号只能给编号）；sidecar 收齐分片；去掉 HyperLogLog 中段偏差的估算公式。
- **未决**：`traffic_routes_max`、k 值、`-summary-*` 的默认值，压测后定；统计的默认开关压测通过后再议。
- 「实时 QPS」最多晚约 5–10 秒（5 秒一条，加传输与查询），不是逐请求实时。

- **Known limit**: path folding replaces only all-digit segments (4 or more) and ones like a UUID or 16+ hex digits; shorter tokens, session ids and the like in path segments reach the requested and referring page tops. The next version considers folding by entropy or character classes.
- **For UI implementers**: top keys (requested and referring pages, referring and requested hosts, UAs) are text the requester controls (in the escaped form of section 4); the console must escape them as text, never insert them as HTML, and never make them clickable links as they are.
- **Next version**: challenges counted by client type (page navigation, XHR, native clients sending the pass header); counting the access list by entry (unverified; next version if it does not pass on a real Envoy); keeping the id mapping across control plane restarts (for now, after a restart old ids are given as ids only); the sidecar gathering parts; an estimator without the HyperLogLog's mid-range bias.
- **Open**: defaults for `traffic_routes_max`, the k values and `-summary-*`, after load tests; the default of the switch is revisited once load tests pass.
- "Live" requests per second lag by about 5–10 seconds (one message every 5 seconds, plus delivery and query); not per request.

---

## 15. 实现定下的格式与细节 / The format and details the implementation settled

两边的代码：模块 `crates/envoy-module/src/traffic/`；控制面 `controlplane/traffic`（解析与合并）、`controlplane/eventstore`、`controlplane/mgmtapi`、`controlplane/traffickey`、`controlplane/dataplane/traffic.go`（下发的配置行）。下面是设计没写死、实现时定下的；**两边都以这里为准**。

The code: the module in `crates/envoy-module/src/traffic/`; the control plane in `controlplane/traffic` (parsing and merging), `controlplane/eventstore`, `controlplane/mgmtapi`, `controlplane/traffickey` and `controlplane/dataplane/traffic.go` (the configuration lines). What the design left open and the implementation settled is below; **both sides go by it**.

### 15.1 契约测试 / Contract tests

`controlplane/traffic/testdata/` 下两份文件把两边钉在一起，任何一边改格式都会让测试失败：

- `module-messages.jsonl`：模块的测试（`traffic::message::tests::the_store_is_tested_on_these_messages`）生成的真实消息——空心跳、含全部单元的一条、拆成 4 片的一条、带网关自身路由与 `other` 的 `rate`。模块输出与文件不一致时 Rust 测试失败（用 `MXWAF_WRITE_TRAFFIC_FIXTURE=1` 重写）；Go 测试 `TestParsesTheModulesMessages` 逐条严格解析，`TestTrafficTakesTheModulesMessages`（要 PostgreSQL）把它们经存储写入并核对分片只计一次计数、草图都并入。
- `controlplane-global.conf`：控制面 `dataplane` 生成的全局配置（Go 测试断言逐字相同）；模块测试 `reads_the_control_planes_traffic_lines` 解析它并核对四项设置。

Two files under `controlplane/traffic/testdata/` pin the two sides together, so a format change on either fails a test:

- `module-messages.jsonl`: real messages written by the module's tests (`traffic::message::tests::the_store_is_tested_on_these_messages`): an empty heartbeat, one with every unit, one cut into 4 parts, and a `rate` with the gateway's own route and `other`. When the module's output differs from the file the Rust test fails (rewrite it with `MXWAF_WRITE_TRAFFIC_FIXTURE=1`); the Go test `TestParsesTheModulesMessages` parses each strictly, and `TestTrafficTakesTheModulesMessages` (needs PostgreSQL) writes them through the store and checks that the parts count once and all their sketches merge.
- `controlplane-global.conf`: the global configuration the control plane's `dataplane` writes (the Go test asserts it byte for byte); the module's test `reads_the_control_planes_traffic_lines` parses it and checks the four settings.

### 15.2 配置行 / Configuration lines

控制面在 `--traffic-stats` 打开时（Helm `controlplane.traffic.enabled`）在模块全局配置里写四行：`traffic_stats on`、`traffic_routes_max N`（1–4096，默认 256）、`traffic_part_bytes N`（1024–65507，默认 60000）、`traffic_hash_key <32 位小写十六进制>`。范围与模块的相同，控制面越界时拒绝启动，不会生成让模块整份拒绝的配置。关闭时一行都不写（旧模块仍能加载）。`traffic_*` 必须有 `event_log`。

With `--traffic-stats` on (Helm `controlplane.traffic.enabled`) the control plane writes four lines into the module's global configuration: `traffic_stats on`, `traffic_routes_max N` (1–4096, 256 by default), `traffic_part_bytes N` (1024–65507, 60000 by default) and `traffic_hash_key <32 lower-case hex digits>`. The bounds are the module's; out of them the control plane refuses to start rather than write a configuration the module would refuse whole. Off, no line is written (an older module still loads). `traffic_*` needs `event_log`.

### 15.3 消息格式 / Message format

两种消息，每条一个 JSON 对象，只含可打印 ASCII，`version` 为 1。存储**严格解析**：未知字段、越界、重复键、格式不对，整条丢弃并计 `invalid`（半条也会被当真）。

**`summary`** 的字段：

- 头：`version`、`type`、`time`（这一分钟的开始，整秒 UTC `YYYY-MM-DDTHH:MM:SSZ`；存储只收 15 分钟前到 2 分钟后）、`instance`（16 位小写十六进制，进程启动时随机）、`namespace`、`route`（网关自身两者皆空，否则两者都必须有，只有命名空间的整条丢弃；超过 `traffic_routes_max` 的路由并进网关自身并计 `folded_routes`）、`part`、`parts`（1–8）。sidecar 收齐后另加 `parts_missing`（模块从不写）。
- `counts`：`requests`、`page_views`、`blocked`、`recorded`、`unjudged`；`waf` 与 `upstream` 两组，各 `1xx`–`5xx` 与 `none`（不在 100–599 的响应码也记 `none`）；`challenge`（`asked`、`passed`、`invalid`）；`actions`（`record`、`challenge`、`ban`）；`allow_miss`、`list_other`、`folded_routes`；`codes_other`（状态码表满后的、或不在 100–599 的码）；`signals_other`（信号种类满后的）；`referrer_internal`（同站来源）。每个数 0 到 2^40。模块总是写全；存储只要求 `waf`、`upstream` 存在，其余缺省为 0。
- `codes`：`[码, "waf"|"upstream", 数]`，码 100–599，≤ 32 项，没有「其他」项（在 `codes_other`）。
- `latency`：正好 16 个数，分桶见第 3 节。
- `signals`：`[信号编号, 数]` ≤ 32，编号是小写字母、数字与 `-_.`。
- `rate`：`[规则名, limited, started]` ≤ 16，规则名与模块 `behavior_rate` 的字母表相同（小写字母、数字、`-`，≤ 63）。
- `lists`：`[16 位十六进制编号, 数]` ≤ 32；**模块现在总写空数组**（按条目计数未做，见下）。
- `hll`：`{"addresses": …, "visitors": …}`，各为 2048 字节的标准 base64（带 `=`），寄存器 ≤ 54；空的不发。
- `top`：键 `user_agent`、`referrer_host`、`referrer_page`、`host`（项为 `[键, 数]`）与 `page`（项为 `[键, 数, 拦截数]`），各 ≤ 32 项；空的不发。键是模块转义后的形式（第 4 节）原样作为 JSON 字符串内容：非可打印字节写成 `\u00XX` 六个字符，存储收到的就是这串文本，不还原成原字节；解码后 ≤ 1536 字节。
- `networks`：`{"all": [[网段, 数]…], "all_other": n, "blocked": […], "blocked_other": n}`，每组 ≤ 64；网段只能是对齐的 IPv4 /24 或 IPv6 /48，单个地址或别的长度整条丢弃。

**分片**：计数单元（头、`counts`、`codes`、`latency`、`signals`、`rate`、`lists`）在每片里完整重复；草图单元（两个 HLL、五个 Top、`networks`）各只进一片，能合放的合放，同组合在一个对象里。计数单元单独都放不进一片时整条汇总丢弃，计 1 加草图单元数个 `oversize`；单个草图单元放不进时只丢它。**sidecar 收齐分片没有实现**，现在原样转发；存储自己去重：同一（网关、实例、分钟、命名空间、路由）第一片带来计数，之后没见过的片只并草图（计数表也不再并），见过的片计 `duplicate`。并进「其他路由」的汇总按（实例、原命名空间与路由、分片）在存储内存里记住，同样只算第一片的计数、重发计 `duplicate`；记录超过实例上限 × 路由上限时计 `folded-full` 丢弃。这份记忆只在一个存储进程、15 分钟的接收窗口内有效：多副本存储或重启后的重发仍会重复计入其他路由。没收齐的汇总记一次 `parts_missing`，补全的那片到达时减回。默认 60000 字节下一条路由一分钟通常只有一片。

**`rate`**：`version`、`type`、`time`（5 秒段的开始；存储只收 30 秒前到 10 秒后）、`instance`、`step`（恒为 5）、`routes`（`[命名空间, 路由, 请求, 拦截]`，按（命名空间，路由）排序；`["","",…]` 是网关自身的请求）、`other`（`[请求, 拦截]`，超过 `traffic_routes_max` 的路由，只在第一条里非零）。路由多时拆成多条，每条独立，接收方直接相加；没有流量时每 5 秒仍发一条空的。存储把网关自身与 `other` 都记在网关名下的同一行；同一实例同一段同一路由重复的计 `duplicate`。

Two messages, one JSON object each, printable ASCII only, `version` 1. The store **parses strictly**: an unknown field, a value out of bounds, a repeated key or a wrong shape drops the whole message, counted as `invalid` (half of one would still be believed).

**`summary`** fields:

- Head: `version`, `type`, `time` (the start of its minute, whole seconds UTC `YYYY-MM-DDTHH:MM:SSZ`; the store takes 15 minutes ago to 2 minutes ahead), `instance` (16 lower-case hex digits, drawn when the process starts), `namespace`, `route` (both empty for the gateway itself, otherwise both set: a namespace alone drops the message; routes past `traffic_routes_max` fold into it and count in `folded_routes`), `part`, `parts` (1–8). Once gathered, the sidecar adds `parts_missing` (the module never writes it).
- `counts`: `requests`, `page_views`, `blocked`, `recorded`, `unjudged`; two groups `waf` and `upstream`, each `1xx`–`5xx` and `none` (a response code outside 100–599 counts as `none` too); `challenge` (`asked`, `passed`, `invalid`); `actions` (`record`, `challenge`, `ban`); `allow_miss`, `list_other`, `folded_routes`; `codes_other` (codes past the full table, or outside 100–599); `signals_other` (signal kinds past the full table); `referrer_internal` (same-site referrers). Each number from 0 to 2^40. The module always writes all of them; the store requires `waf` and `upstream` and takes the rest as 0 when missing.
- `codes`: `[code, "waf"|"upstream", n]`, codes 100–599, at most 32, no "other" entry (that is `codes_other`).
- `latency`: exactly 16 numbers, the buckets of section 3.
- `signals`: `[signal id, n]`, at most 32; ids are lower-case letters, digits and `-_.`.
- `rate`: `[rule name, limited, started]`, at most 16; names in the alphabet of the module's `behavior_rate` (lower-case letters, digits and `-`, at most 63).
- `lists`: `[16 hex digit id, n]`, at most 32; **the module writes an empty array for now** (counting by entry is not built, see below).
- `hll`: `{"addresses": …, "visitors": …}`, each 2,048 bytes in standard base64 (with `=`), registers ≤ 54; empty ones are not sent.
- `top`: keys `user_agent`, `referrer_host`, `referrer_page`, `host` (items `[key, n]`) and `page` (items `[key, n, blocked]`), at most 32 items each; empty ones are not sent. A key is the module's escaped form (section 4) taken as the JSON string's content as it is: a byte that is not printable is the six characters `\u00XX`, and that text is what the store gets, not turned back into the byte; at most 1,536 bytes decoded.
- `networks`: `{"all": [[network, n]…], "all_other": n, "blocked": […], "blocked_other": n}`, at most 64 each; a network is an aligned IPv4 /24 or IPv6 /48 only, and a single address or any other length drops the message.

**Parts**: the count units (the head, `counts`, `codes`, `latency`, `signals`, `rate`, `lists`) are repeated whole in every part; each sketch unit (two HLLs, five tops, `networks`) goes into one part only, units that fit together sharing one, those of a group in one object. When the count units alone fit no part the whole summary is dropped, counted as one `oversize` plus one per sketch unit; a sketch unit that fits no part is dropped alone. **The sidecar gathering parts is not built**: it passes them on as they are, and the store deduplicates itself: for one (gateway, instance, minute, namespace, route) the first part brings the counts, later parts not seen before add their sketches only (not the count tables either), and a part seen before counts as `duplicate`. Summaries folded into the other routes are remembered in the store's memory by (instance, their own namespace and route, part), so they too count the first part's counts only and a resend counts as `duplicate`; past instances × routes such records, `folded-full` drops them. The memory holds within one store process and the 15-minute window only: with several store replicas, or after a restart, a resend still adds to the other routes again. A summary not yet whole counts once in `parts_missing`, taken back when the part completing it arrives. At the default 60,000 bytes a route's minute is normally one part.

**`rate`**: `version`, `type`, `time` (the start of its 5 seconds; the store takes 30 seconds ago to 10 seconds ahead), `instance`, `step` (always 5), `routes` (`[namespace, route, requests, blocked]`, sorted by (namespace, route); `["","",…]` is the gateway's own requests) and `other` (`[requests, blocked]`, routes past `traffic_routes_max`, non-zero in the first message only). Many routes are split over messages that each stand alone, and a receiver simply adds; with no traffic an empty one still goes every 5 seconds. The store keeps the gateway's own and `other` in one row under the gateway; the same route from the same instance in the same slot again counts as `duplicate`.

### 15.4 模块一侧 / The module's side

- **哈希**：SipHash-2-4（不是第 3 节原写的 1-3：2-4 有公开向量可逐字核对）。密钥 16 字节，按参考实现读成两个小端 64 位字。输入：独立 IP 是「族字节（4 或 6）+ 地址字节」（IPv4 映射的 IPv6 先还原）；UV 是同样的前缀后接原始 User-Agent。没有来源地址的请求不进两个草图，也不进网段 Top。
- **HyperLogLog 寄存器**：寄存器号是哈希的高 11 位；值是其余 53 位的前导零个数加 1（1 到 54），没有落入为 0。合并只取逐寄存器最大，所有代理的算法与密钥必须一致。
- **请求的结局**（互斥，取最强的）：`blocked` 是模块或访问名单拒绝了请求（拦截、封禁、频率限制 429、413、500 等）；人机验证要求（302 或 429）不算拦截，计入 `challenge.asked`。`recorded` 是观测模式下「本来会拦」，或放行但有规则、语义、上下文层的命中。`unjudged` 是因判断不了而放行（与 `mxwaf_uninspected` 同一组原因）。
- **状态**：流结束时 Envoy 的响应码，没有时用模块看到的响应头，都没有记 `none`。`waf` 组是模块自己回的、或响应码详情以 `rbac_access_denied` 开头（访问名单）；其余是 `upstream`。PV 只看 `upstream` 组。
- **访问名单**：在流结束回调里按 RBAC 的响应码详情识别：`rbac_access_denied_matched_policy[none]` 计 `allow_miss`，其他计 `list_other`；按条目计数没做，`lists` 总是空，管理接口的 `lists.items` 也恒为空。**依据是读 Envoy 源码，未在运行中的 Envoy 上验证**；被名单拒绝的请求是否真的触发模块的流结束回调同样**未验证**。
- **行为层**：`actions` 计行为层阈值的发现与频率规则「开始超过」时的动作；观测模式的路由只计记录。`signals` 与 `mxwaf_behavior` 计同一批信号，每个请求最多 32 个。频率规则的 `limited` 只记真的回了 429 的规则，`started` 是报告为 `over` 的次数。
- **时间与汇报**：请求按结束时的系统时钟归到分钟与 5 秒段。汇报线程至少每 250 毫秒看一次各工作线程；工作线程最多替它留 3 个已结束的分钟、12 个已结束的 5 秒段，跟不上时最旧的丢掉并计 `late`。一分钟的汇总从下一分钟前 15 秒内的随机起点（由实例号与分钟数决定）均匀排到第 45 秒；接收方满了每 20 毫秒重试，到第 45 秒仍未发出的计 `late`。`rate` 最多等到下一段之前 4 秒。一个进程按最后加载的配置汇报，最后加载的配置关了统计就停止发送。
- **热路径成本**（2026-11-03，本机 Apple M4 Max 一次，release，单线程直接调用记录函数，**不代表在 Envoy 里的数字**）：普通流量约 0.87 µs/请求；恶意流量（每个 Top 都要替换最小项）约 1.7 µs；256 条路由轮流约 0.62 µs；一次 SipHash-2-4（约 25 字节）约 16 ns。复现：`cargo test --release -p mxwaf-envoy-module traffic::tests::cost -- --ignored --nocapture`。开启前后的延迟 P99 增量与每路由内存**未测**。

- **Hashing**: SipHash-2-4 (not the 1-3 section 3 first named: 2-4 has public vectors to check against byte for byte). The 16-byte key is read as two little-endian 64-bit words, as the reference implementation does. Input: for addresses, "a family byte (4 or 6) + the address's bytes" (an IPv4-mapped IPv6 address turned into IPv4 first); for visitors, the same prefix followed by the raw User-Agent. A request without a source address goes into neither sketch, nor into the network top.
- **HyperLogLog registers**: the register is the hash's top 11 bits; its value is the number of leading zeros of the other 53 bits plus one (1 to 54), 0 when nothing fell in it. Merging takes each register's maximum only; every proxy must hash with the same algorithm and key.
- **A request's outcome** (exclusive, the strongest kept): `blocked` is a refusal by the module or the access list (block, ban, a rate rule's 429, 413, 500, …); a demand for a pass (302 or 429) is not a block and counts in `challenge.asked`. `recorded` is "would have blocked" while observing, or a pass with a match of the rules, semantic or context layer. `unjudged` is a pass for want of a judgment (the reasons of `mxwaf_uninspected`).
- **Status**: Envoy's response code when the stream ends, else the response headers the module saw, else `none`. The `waf` group is what the module answered itself, or a response whose code details start with `rbac_access_denied` (the access list); the rest is `upstream`. Page views look at `upstream` only.
- **Access list**: recognised in the stream-complete callback by the RBAC filter's response code details: `rbac_access_denied_matched_policy[none]` counts as `allow_miss`, anything else as `list_other`. Counting by entry is not built, `lists` is always empty, and so are the management API's `lists.items`. **This rests on reading Envoy's source and is unverified on a running Envoy**; whether a refused request reaches the module's stream-complete callback at all is equally **unverified**.
- **Behaviour**: `actions` counts the behaviour thresholds' findings and a rate rule's action when a source starts exceeding it; observing routes count records only. `signals` counts the signals `mxwaf_behavior` counts, at most 32 per request. A rate rule's `limited` counts only rules that actually answered 429; `started` counts reports of `over`.
- **Time and reporting**: a request belongs to the minute and slot of the system clock when it ends. The reporter looks at the workers at least every 250 ms; a worker keeps up to 3 finished minutes and 12 finished slots for it, and when it falls behind the oldest go, counted as `late`. A minute's summaries start at a random point within the first 15 seconds of the next minute (from the instance id and the minute) and are spread evenly to second 45; a full receiver is asked again every 20 ms, and what is unsent at second 45 counts as `late`. A `rate` waits at most until 4 seconds into the next slot. A process reports under the configuration loaded last; if that one has statistics off, sending stops.
- **Hot path cost** (2026-11-03, once on one Apple M4 Max, release, one thread calling the recording function directly; **not a number inside Envoy**): ordinary traffic about 0.87 µs a request; hostile traffic (every top replacing its smallest entry) about 1.7 µs; 256 routes in turn about 0.62 µs; one SipHash-2-4 of about 25 bytes about 16 ns. To reproduce: `cargo test --release -p mxwaf-envoy-module traffic::tests::cost -- --ignored --nocapture`. The added P99 latency and the memory per route are **not measured**.

### 15.5 存储一侧 / The store's side

- 分钟行按小时分区，小时行与在线表按天分区，保留期到了整个分区删掉，所以分钟行最多多留约 1 小时、小时行最多多留约 1 天。
- **5 秒速率放在不记 WAL 的 PostgreSQL 表 `traffic_rate` 里，保留 1 小时**（多留 1 分钟供边界查询），存储进程内存只攒最近约 10 秒的格再写入。**这偏离了第 2、7 节原来「只在存储进程内存里」的设计**（已接受）：管理接口在控制面进程里，读不到存储进程的内存。代价是每 2.5 秒一次小批量写，且表不记 WAL，数据库崩溃后速率表清空（速率只看最近一小时，可接受）；好处是多副本事件存储各自写入后在查询时相加（实例数也相加），不再「只支持单副本」。环的上限 `-rate-max-series` 仍按每个 5 秒段计。
- 并进「其他路由」的行，路由记为 `-other`（不是合法路由名，汇总不能冒充）；这种分钟行只留计数，不留状态码、信号等表，小时行里有。
- 分钟行新写还是并入新的分片，由写入后的分片位图判断（分区表不能读 `xmax`）：一条路由的行只会被它没有的片更新，所以更新后的位比新片多。
- 容量：`-summary-max-bytes` 按分钟、小时、在线三张表的分区与速率表的实际大小算；提前删掉的范围写进 `traffic_state` 的 `evicted_before`，查询范围早于它带 `evicted`。当天的小时行不提前删。
- 存储把分钟、小时、事件的保留期与「有没有 mmdb」写进 `traffic_state`，管理接口据此校验 `from` 并回答 `/info` 的 `traffic.regions`（缓存 30 秒）。
- 只读角色：存储启动时给 `traffic_minute`、`traffic_hour`、`traffic_presence`、`traffic_rate`、`traffic_state` 整表 `SELECT`，事件表补 `region` 列。
- UA 解析不用依赖，按常见系统与浏览器的子串匹配（`Bot`、`Other` 兜底）；只对每条汇总的 Top UA 做。
- 待合并的汇总在内存里最多 `-summary-pending-bytes`（默认 16 MiB），一个网关最多占四分之一。放不下时**只丢汇总**（计 `pending-full` 或 `pending-gateway`），同一批的事件照收，不让被拦请求的事件陪着重发。网关的汇总额度按汇总在内存里的大小（报文加约 5 KiB 的草图与表）扣，与占用内存的算法相同，小汇总不能以低额度占满内存。
- 统计关闭时（控制面没有 `--traffic-stats`，Helm 不给事件存储传 `-traffic`），存储不收汇总与速率，计 `off` 丢弃，所以卷的容量校验不计汇总仍然成立。
- 被并进「其他路由」的数据在命名空间视图或按路由收窄的视图里看不到：存储在在线表里按分钟记下「有路由被并」（存储并的，或模块报 `folded_routes`），这类查询的响应带 `incomplete: ["folded"]`。网关视图与平台视图里有「其他路由」行，不带。
- **HyperLogLog 估算的已知偏差**：用经典公式，基数 ≤ 2.5 倍寄存器数（约 5 120）且有空寄存器时改用线性计数；没有 HLL++ 的偏差修正表，所以**基数约在 5 000 到 10 000 之间时估算偏高，最多约 10%**，其余范围约为标准误差 2.3%。这是估算的已知限制，界面照样标估算；要消掉它需要换估算公式（如 Ertl 2017 的改进估算），属于下一版。估算只在存储一侧做，模块只发寄存器。
- **地区**：mmdb 用 `github.com/oschwald/maxminddb-golang/v2` v2.9.0（ISC）读，只在 `-traffic-stats` 打开时读。整份读进内存（不映射：卷上的文件被原地截断时，映射会让进程收到 SIGBUS），读入时用库的 `Verify` 整份校验，记录只取 `country.iso_code` 与第一个 `subdivisions[].iso_code`（拼成 `CN-BJ`），查找按网段的首个地址。读不了的新文件不替换旧的，同一份坏文件不重复读。没有可用的库时所有网段计入 `unknown`，`/traffic/regions` 回 `available: false`；启动后才读到的库由存储写进 `traffic_state`，`/info` 的 `traffic.regions` 随之变 `true`（管理接口缓存 30 秒）。读不在启动路径上（与连库一样，慢或读不了都不该让存活探针杀掉进程）。打开时不跟随符号链接、不等 FIFO 等特殊文件；校验失败的错误不转述库的报错（它可能引用文件内容）。读入加校验实测最多约为文件的七倍（构造的一字节记录树；城市级库约两倍），所以文件上限取 `GOMEMLIMIT` 的十分之一、且不超过 1 GiB，按文件大小一次分配，读完须正好到文件末尾。只看大小与修改时间判断变化，换库要写临时文件再改名。

**哈希密钥**：Secret `<控制面名>-traffic-key`（chart 在开关打开时建空的，带 `helm.sh/resource-policy: keep`），项 `hash-key` 为 16 字节，注解 `mxwaf.matrixplus.io/hash-key-created` 为生成时间。控制面启动时读它，空就生成并写入（只有这一个 Secret 的 get、update 权限）；有别的东西或长度不对就拒绝启动，不覆盖。换钥：删掉 `hash-key`（或删掉 Secret 让 chart 重建空的）再重启控制面；之后跨越生成时间的查询带 `hash-key-changed`。换钥要重启控制面，多副本控制面在各自重启前可能短暂下发不同的密钥，这段时间的草图合并偏大（同样落在 `hash-key-changed` 的范围内）。

**密钥在代理里可见（接受）**：密钥作为 `traffic_hash_key` 写在模块配置里，能看 Envoy `config_dump`（admin 接口）的人能读到它。影响只限于：拿到密钥的人能构造输入把某个寄存器抬高，从而把 UV、独立 IP 估算抬大；不能还原地址，不影响拦截与计数。admin 接口只在 Pod 内的 unix socket 上，接受这一风险；以后可改成挂载文件、配置里只写路径。

**管理接口**：

- 视图授权、`routes`、时间参数按第 10、11 节。命名空间视图里，每个命名空间只看此刻服务它的网关的行，且只看这个命名空间对象创建之后的行。
- `summary`、`modules` 的计数：`from` 在分钟保留期内全用分钟行；更早的部分用小时行到分钟行开始的第一个整点，之后用分钟行；小时行越出所问范围时带 `minute-retention`。
- `series`：`step=minute` 而 `from` 早于分钟保留期时改用小时并带 `minute-retention`，响应的 `step` 为 `hour`；`step=day` 的第一个桶从 `from` 所在整点开始，之后按 `tz` 的零点。
- `top` 的 `codes` 只列表里的码；表外的（`codes_other`）与 Top 截掉的一起在 `other` 里（总数减已列出）。
- `attackers` 的 `from` 不得早于事件保留期；地区只在格式合法时返回。文件模式不提供 `/traffic`。

**Helm**：只有 `controlplane.traffic.enabled` 为 `true` 时，`eventStore.traffic.maxBytes` 才计入「事件与汇总容量之和不超过卷的 80%」。汇总容量默认 **2 GiB**（`-summary-max-bytes` 同），`eventStore.postgres.storage` 默认留空：统计关时为 20Gi，开时为 **24Gi**，这样默认的 16 GiB 事件加 2 GiB 汇总（18 GiB）在 80%（19.2 GiB）之内，`make chart-check` 两种都渲染并核对卷大小。只调小汇总不够（16 GiB 事件已占满 20 GiB 的 80%）；只把卷默认改成 24Gi 会让所有已装实例升级时 StatefulSet 的卷模板变化而被拒绝，所以只在打开统计时变大。已有实例在原 20Gi 卷上打开统计时要显式设 `storage: 20Gi` 并调小两份容量之一（StatefulSet 的卷大小不能这样改，要扩容得另行处理）。

- Minute rows are in hourly partitions, hour rows and presence maps in daily ones; retention drops whole partitions, so minute rows stay up to about an hour longer and hour rows up to about a day.
- **5-second rates are in an unlogged PostgreSQL table `traffic_rate`, kept one hour** (plus a minute for queries at the edge); the store's memory holds only the last 10 seconds or so of slots before writing them. **This departs from the design of sections 2 and 7, which kept them in the store process's memory only** (accepted): the management API runs in the control plane's process and cannot read the store's memory. The price is a small batch written every 2.5 seconds, and, the table being unlogged, rates are emptied by a database crash (they cover the last hour only, which is acceptable); the gain is that several event store replicas each write theirs and the query adds them up (instances included), so rates no longer need a single replica. `-rate-max-series` still bounds the series of each 5-second slot.
- Rows folded into "other routes" have the route `-other` (no valid route name, so no summary can claim it); such minute rows keep counts only, not the status code, signal and other tables, which their hour rows do have.
- Whether a minute row was new or took a new part is told by its part bits after the write (a partitioned table gives no `xmax`): a route's row is only updated by parts it has none of, so an update leaves more bits than the part brought.
- Room: `-summary-max-bytes` counts the real size of the partitions of the minute, hour and presence tables and of the rate table; how far rows were deleted early is written to `traffic_state` as `evicted_before`, and a query reaching before it carries `evicted`. The current day's hour rows are never deleted early.
- The store writes the minute, hour and event retentions and whether it has an mmdb into `traffic_state`; the API checks `from` with them and answers `/info`'s `traffic.regions` from them (cached 30 seconds).
- The read-only role: at start the store grants it `SELECT` on the whole of `traffic_minute`, `traffic_hour`, `traffic_presence`, `traffic_rate` and `traffic_state`, and the `region` column of events.
- UA parsing uses no dependency: substring matching of common systems and browsers (`Bot` and `Other` as fallbacks), on each summary's top UAs only.
- Summaries waiting to be merged in hold at most `-summary-pending-bytes` (16 MiB by default) of memory, a quarter of it at most for one gateway. When they do not fit, **only the summaries are dropped** (counted as `pending-full` or `pending-gateway`) and the events of the same batch are taken, so blocked requests' events are never sent back with them. A gateway's summary budget is charged with a summary's size in memory (the message plus about 5 KiB of sketches and tables), the same measure as the memory it holds, so small summaries cannot fill the memory faster than the budget allows.
- With statistics off (the control plane without `--traffic-stats`, and Helm passing the event store no `-traffic`) the store takes no summaries or rates and counts them as `off`, so the volume check that leaves summaries out stays true.
- What was folded into the other routes cannot be seen by a namespace view or one narrowed to routes: the store marks in the presence table the minutes in which routes were folded (by the store, or by the module as `folded_routes`), and such answers carry `incomplete: ["folded"]`. Gateway and platform views hold the other routes' row and do not.
- **The HyperLogLog estimate's known bias**: the classic formula, switching to linear counting at or below 2.5 times the registers (about 5,120) while some register is empty; without HLL++'s bias tables, **cardinalities of about 5,000 to 10,000 are estimated high, by up to about 10%**, and elsewhere within about the 2.3% standard error. This is a known limit of the estimate, and the console marks it as an estimate as ever; removing it takes another estimator (such as Ertl's 2017 improved estimator), for the next version. Only the store estimates; the module sends registers.
- **Regions**: the mmdb is read with `github.com/oschwald/maxminddb-golang/v2` v2.9.0 (ISC), only with `-traffic-stats` on. It is read whole into memory (not mapped: a mapped file truncated in place on the volume would send the process SIGBUS) and checked whole with the library's `Verify` as it is read; of a record only `country.iso_code` and the first `subdivisions[].iso_code` are taken (joined as `CN-BJ`), and a network is looked up by its first address. A new file that cannot be read does not replace the old one, and the same bad file is not read again. With no usable database every network counts as `unknown` and `/traffic/regions` answers `available: false`; a database read after the start is recorded by the store in `traffic_state`, and `/info` then has `traffic.regions` at `true` (the management API caches it for 30 seconds). It is read off the start (as the database is connected to: being slow or unreadable must not get the process killed by the liveness probe). It is opened without following a symbolic link or waiting on a FIFO or other special file, and a failed check does not pass on the library's message, which may quote the file. Reading and checking took up to about seven times the file's size, measured (a crafted tree of one-byte records; about twice for a city database), so the file may be at most a tenth of `GOMEMLIMIT` and 1 GiB; it is read in one allocation of its size and must end there. A change is told by size and modification time only, so a new database is written to a temporary file and renamed over the old.

**The hash key**: the Secret `<control plane name>-traffic-key` (made empty by the chart while the switch is on, with `helm.sh/resource-policy: keep`), entry `hash-key` of 16 bytes, annotation `mxwaf.matrixplus.io/hash-key-created` for when it was made. The control plane reads it at start and, empty, makes and writes one (it may get and update that one Secret only); holding anything else, or a key of the wrong length, it refuses to start rather than overwrite. A new key: delete `hash-key` (or the Secret, and have the chart make it empty again) and restart the control plane; queries across the time it was made then carry `hash-key-changed`. It takes a restart, and control plane replicas may send different keys for a short while until each has restarted; sketches merged over that time run high (within the range `hash-key-changed` covers too).

**The key is visible in the proxy (accepted)**: it is written into the module configuration as `traffic_hash_key`, so whoever can read Envoy's `config_dump` (the admin interface) can read it. The impact is limited to crafting input that raises chosen registers, inflating the visitor and address estimates; no address can be read back, and blocking and counts are unaffected. The admin interface is a unix socket inside the Pod only, and this risk is accepted; mounting the key as a file, with only its path in the configuration, is a later option.

**The management API**:

- Views, `routes` and time parameters as sections 10 and 11. In a namespaces view each namespace sees the rows of the gateways serving it now, and only those since the namespace object of that name was made.
- Counts of `summary` and `modules`: with `from` within the minute retention, minute rows alone; otherwise hour rows up to the first whole hour of the minute rows and minute rows after it, with `minute-retention` when the hour rows reach past the range asked.
- `series`: with `step=minute` and `from` before the minute retention, hours are used, the answer's `step` is `hour`, and it carries `minute-retention`; with `step=day` the first bucket starts at the whole hour of `from`, the later ones at `tz`'s midnights.
- `top`'s `codes` lists the codes of the table only; those outside it (`codes_other`) are in `other` with what the top cut (the total less what is listed).
- `attackers` refuses a `from` before the event retention; a region is returned only when well formed. File mode has no `/traffic`.

**Helm**: `eventStore.traffic.maxBytes` counts towards "events and summaries together at most 80% of the volume" only while `controlplane.traffic.enabled` is `true`. The summaries' room is **2 GiB** by default (as is `-summary-max-bytes`), and `eventStore.postgres.storage` is empty by default: 20Gi with statistics off, **24Gi** with them on, so that the default 16 GiB of events and 2 GiB of summaries (18 GiB) are within its 80% (19.2 GiB); `make chart-check` renders both and checks the volume size. Lowering the summaries alone would not do (16 GiB of events already take the whole 80% of 20 GiB); making 24Gi the default always would change the StatefulSet's volume template for every installation on upgrade, which is refused, so the volume grows only with statistics on. An existing installation turning statistics on over its 20Gi volume sets `storage: 20Gi` explicitly and lowers one of the two rooms (a StatefulSet's volume size cannot change this way; growing it is done separately).
