# 等候室 / The waiting room

每一节先中文、后英文，内容一致。模块侧与控制面已经实现、有单元测试，**在真实 Envoy 上端到端未验证**。

Each section is written in Chinese first, then English, with the same content. The module's side and the control plane are built and unit-tested; **end to end on a real Envoy it is unverified**.

---

## 1. 它做什么 / What it does

秒杀、开售、突发新闻时，正常访客会在几秒内涌进来。等候室限制同时在一条路由上的人数，超出的人排队，按到达先后放进去，而不是一律回 503。

它管的是负载，不是攻击：放进去的请求照样经过规则、语义层与行为层；被封禁的来源先被拒，行为层要求人机验证的来源先验证，都轮不到排队。分散来源的占位它防不住（见第 6 节）。

At a flash sale, a launch or breaking news, ordinary visitors pour in within seconds. The waiting room limits how many people are on a route at once; those beyond the number wait and are let in in the order they came, rather than all being answered 503.

It manages load, not attacks: what it lets in still goes through the rules, the semantic layer and the behaviour layer; a banned source is refused first, and a source the behaviour layer challenges is challenged first, before any queue. It does not stop places being taken from many sources (section 6).

---

## 2. 配置 / Configuration

WAFPolicy 的 `waitingRoom`，与 `behavior` 一样整段取自最具体的一层：

```yaml
spec:
  waitingRoom:
    activeUsers: 2000    # 整条路由同时在线的人数；0 关掉上层设的
    idleTimeout: 5m      # 多久没有请求算离开：1m–1h，默认 5m
```

`activeUsers` 是整条路由的数，网关的每个代理各数各的一份：控制面按该 Gateway 的 Deployment 当前副本数（含自动扩缩容的结果）均分、向上取整，副本数一变就重新下发。数据面无状态，不依赖共享存储。

WAF 关着的路由（`mode: Off`）也能开等候室。建议只在页面路由上开；接口与服务间调用一般不开（第 4 节）。文件模式不支持。

`waitingRoom` on a WAFPolicy is, like `behavior`, taken whole from the most specific layer:

```yaml
spec:
  waitingRoom:
    activeUsers: 2000    # how many may be on the route at once; 0 turns off one set above
    idleTimeout: 5m      # how long without a request counts as gone: 1m to 1h, 5m by default
```

`activeUsers` is the route's number; each proxy of the gateway counts its own share: the control plane divides it by the current replica count of the Gateway's Deployment (the autoscaler's choice included), rounding up, and sends it again when that count changes. The data plane keeps no shared state and needs no shared store.

A route with the WAF off (`mode: Off`) can have a waiting room too. Turn it on for page routes; APIs and service-to-service calls are better left without (section 4). File mode does not support it.

---

## 3. 怎么排队 / How the queue works

- **排队票**（`q1.`）：没有有效入场令牌、又轮不到的请求，代理签一张排队票，里面写签发的那一秒、路由、宿主名与客户端网络（IPv4 /24、IPv6 /48），带 HMAC。代理不记谁在排队：位置就在票里。
- **放行水位**：每个代理记每一秒有多少张票在排队：同一网络同一秒只算一张；票被第一次带回来时才计入，之后要一直轮询，10 秒没再来就不算了（领了票不回来、或带回一次就走的，都不算排队、也不占名额）。还记「签发时间到哪一秒为止的票可以进来」。有空位时水位往后推，推过的票数按秒预留 10 秒（两次轮询），等它们下次来；每一批预留到点就作废，不会因为后面又空出位置而顺延。一秒的票多于空位时只放空位那么多，其余等下一个空位，不会挡住后面，也不会在房间空下来时一次涌入；一秒的预留过期没人用，这一秒剩下的票就都算轮到，有空位才进；不走预留、用空位进来的票也从这一秒里扣掉，不会事后再为它预留一次；水位不会推进当前这一秒。轮到的票先用它那一秒的预留；预留用完或过期了（来晚了，或轮询落到了别的副本），它记进一张「欠位」表（按票编号去重，有上限，180 秒不回这个副本就作废），空出来的位置先给欠位的票，再推进后面的秒；这时显示的前面人数是欠位表里的人数。**只有这一秒被推过后 60 秒内回来的票才能记欠位**：更晚回来的（后台标签页很久没回来，或囤着不用的票）换一张现在的新票重新排队，队列空且有空位时像新来的人一样直接进。这 60 秒不超过最短的空闲时间（1 分钟），所以已经进过、又因空闲被忘掉的票不会再记欠位。欠位只在持有人最近 10 秒内来过时才占着空位：人不在，空位照常给别人，资格仍留到 180 秒。**每个副本各自排队，多副本时要求会话粘连**（同一客户端总落到同一个副本：代理 Service 的 `sessionAffinity: ClientIP` 或负载均衡粘连，见 [provisioning.md](provisioning.md) 第 4d 节与已知限制）：不粘连时，轮询落到别的副本，那里按自己的轮次处理这张票。票的编号按路由、客户端网络与签发秒算，不含宿主名：同一网络同一秒换宿主名拿到的票是同一个人。入场令牌的编号由票的路由、网络、签发秒和验票的那把密钥算出（不含宿主名）：同一张票再来只是同一个人，不会多占名额，换了密钥也一样。入场时清掉排队票的 Cookie；用请求头的客户端拿到 `Mxwaf-Admit` 后应丢掉排队票。队列空、又有空位时，新来的人直接进。
- **入场令牌**（`w1.`）：带一个只有代理算得出的编号，有效期等于 `idleTimeout`；剩一半时随响应换一张新的。在 `idleTimeout` 内没再来，令牌过期，就算离开、腾出位置。已经在里面的人不会因为超员被请出去：人数只限制谁进来。
- **计数**：每个代理在最近 `idleTimeout` 到两倍 `idleTimeout` 内见过的不同编号就是在线人数（分两半轮换，保留时间不短于入场令牌的寿命，偏差落在少放人那一边）；表的大小固定（人数的两倍加 64），满了不再接新入场（`waiting-room-full-table`，放行并留痕，见下）。排队计数的表也有上限（65536 对），满了新票不计数，旧项不被挤掉重算。
- **每请求成本有上限**：每种令牌最多校验两个，至多签一次；水位每次最多推 600 格；算前面人数最多读 3600 格；预留与欠位表的维护摊销为常数。都在该路由的锁里做。

- **Queue tickets** (`q1.`): a request with no valid admission that cannot come in yet gets a ticket signed by the proxy, holding the second it was issued, the route, the host and the client network (IPv4 /24, IPv6 /48), under an HMAC. The proxy keeps no list of who waits: the place is in the ticket.
- **The watermark**: each proxy counts, for each second, the tickets waiting: one per network per second; a ticket counts the first time it comes back, and stops counting once it has not polled for 10 seconds (one taken and never brought back, or brought back once and dropped, neither waits nor takes a place). It also keeps how far tickets may come in. While there is room the watermark moves on; the tickets it moves past are reserved, second by second, for 10 seconds (two polls), until they come back; each batch of places lapses at its own time, never put off by places freed later. A second with more tickets than places lets in only as many as there are places, the rest as places free up: it neither holds up the seconds behind it nor floods the room once it empties; a second whose places lapse unused has the rest of its tickets let in, on free places only; a ticket let in on a free place rather than a reserved one comes off its second too, so no place is held for it again. The watermark never moves into the current second. A ticket let in takes a place reserved for its second; with those gone or lapsed (it came late, or polled on another replica), it is put on a table of those owed a place (by ticket id, bounded, dropped after 180 seconds without coming back to this replica), and places that free up go to those owed first, before any second not yet let in; it is told how many are owed before it. **Only a ticket back within 60 seconds of its second's turn may be owed**: one later (a tab long in the background, a ticket kept back) is given a ticket of now and queues again, or goes straight in as a newcomer would with nobody waiting and room to spare. The 60 seconds are no longer than the shortest idle time (a minute), so a ticket let in and forgotten for idling is never owed again. A claim holds a free place back only while its holder came within the last 10 seconds: one not around leaves the place to others, keeping the claim to 180 seconds. **Each replica keeps its own queue, so several replicas need session affinity** (a client always on the same replica: `sessionAffinity: ClientIP` on the proxies' Service or a sticky load balancer, see section 4d of [provisioning.md](provisioning.md) and the known limits): without it, a poll on another replica is judged by that replica's turns. A ticket's person is worked out from the route, the client network and the second it was issued, not the host: tickets one network takes in one second under several hosts are one person. An admission's id comes from its ticket's route, network and second, and the key that checked it (not the host): the same ticket back again is the same person, never another place, across a key rotation too. Entering clears the queue cookie; a client using the headers drops its ticket once given `Mxwaf-Admit`. With nobody waiting and room to spare, a newcomer goes straight in.
- **Admissions** (`w1.`): they carry a number only the proxy can work out and last `idleTimeout`; past half of it, the response brings a fresh one. One not seen again within `idleTimeout` expires: its holder counts as gone and frees the place. Those inside are never sent out for being too many: the number limits who comes in.
- **Counting**: the people on a route are the distinct numbers a proxy has seen within the last one to two `idleTimeout`s (kept in two halves that take turns, never for less than an admission lasts, so any error lets fewer in, not more); the table has a fixed size (twice the share plus 64), and when it is full no one more is let in (`waiting-room-full-table`, let through and recorded, below). The table counting the queue is bounded too (65536 pairs): when it is full a new ticket is not counted, and none counted is pushed out to count again.
- **A bounded cost per request**: at most two tokens of each kind are checked and one is signed; the watermark moves at most 600 slots per decision; how many are ahead reads at most 3600 slots; the reservations and the owed table are kept at an amortized constant cost. All under the route's lock.

---

## 4. 客户端 / Clients

- **浏览器**（导航请求）：302 到 `/.mxwaf/queue?r=<原地址>&n=<前面的人数>`，带排队票 Cookie（HTTPS 下 `__Host-mxwaf-queue`，`HttpOnly`、`SameSite=Lax`）。排队页由人机验证服务提供，不用脚本：`Refresh` 响应头每 5 秒把浏览器带回原地址，轮到了就进去，没轮到就再被送回排队页。入场令牌放在 Cookie `__Host-mxwaf-admit`（HTTP 下去掉 `__Host-` 与 `Secure`）。
- **其他客户端与原生 App**：503，带 `Retry-After: 5`、`Mxwaf-Queue: <前面的人数>`、`Mxwaf-Queue-Ticket: <票>`。按 `Retry-After` 带着请求头 `Mxwaf-Queue-Ticket` 重试；进去之后响应带 `Mxwaf-Admit`，以后的请求带同名请求头，不再带排队票。只有请求里带了这两个头之一，响应才回 `Mxwaf-Admit`。gRPC 客户端看到的是 `grpc-status: 14`。
- 只有 GET、HEAD 的导航才会被送去排队页：回跳是一次 GET，POST 等带请求体的请求若被送去，请求体就丢了，所以它们一律按上一条收 503，由客户端重试。
- 回跳地址由模块从被挡的请求自己的路径与查询推出（只取路径，绝对形式只留主机之后的部分，以 `//`、`/\` 开头的改为 `/`，非保留字符一律百分号编码）。排队页再按人机验证页的同一规则校验 `r`（必须是 `/` 开头的同源相对路径），写进 `Refresh` 头之前把可打印 ASCII 以外的字节与 `"`、`'`、`;`、`,` 百分号编码，所以既不会跳到别的站点，也不能在头里注入换行或分号。
- 不按 User-Agent 区分客户端。令牌与票在转发之前从请求里摘掉，后端与规则都看不到。

- **Browsers** (navigations): a 302 to `/.mxwaf/queue?r=<where it was going>&n=<how many ahead>` with the ticket in a cookie (`__Host-mxwaf-queue` over HTTPS, `HttpOnly`, `SameSite=Lax`). The page is served by the challenge service and has no script: a `Refresh` response header takes the browser back to where it was going every 5 seconds, where it is let in or sent back to the page. The admission is the cookie `__Host-mxwaf-admit` (without `__Host-` and `Secure` over plain HTTP).
- **Other clients and native apps**: a 503 with `Retry-After: 5`, `Mxwaf-Queue: <how many ahead>` and `Mxwaf-Queue-Ticket: <ticket>`. Retry after `Retry-After` with the request header `Mxwaf-Queue-Ticket`; once in, the response carries `Mxwaf-Admit`, to be sent back as a request header of that name, and the ticket is dropped. Only a request that came with one of those two headers is answered `Mxwaf-Admit`. gRPC clients see `grpc-status: 14`.
- Only GET and HEAD navigations are sent to the page: going back is a GET, and a POST or any request with a body sent there would lose its body, so those all get the 503 above and the client retries.
- The address to go back to is worked out by the module from the held request's own path and query (the path only; of an absolute form only what follows the host; one starting `//` or `/\` becomes `/`; everything but unreserved characters percent-encoded). The page checks `r` again by the challenge page's rule (a same-origin relative path starting with `/`), and before it goes into the `Refresh` header, bytes outside printable ASCII and `"`, `'`, `;`, `,` are percent-encoded: it cannot lead to another site, nor carry a line break or a semicolon into the header.
- Clients are not told apart by User-Agent. Tokens and tickets are taken off a request before it is forwarded: neither the backend nor the rules see them.

---

## 5. 令牌与密钥 / Tokens and keys

- 用人机验证的密钥文件（第一行签、全部验，轮换与通行令牌相同）。HMAC 的输入以 `q1.` / `w1.` 开头，载荷第一个字段是用途词（`queue` / `admit`）；通行令牌以 `v1.` 开头。三者签名输入的第一个字节就不同，任何一种都不能当另一种用；单元测试证明了两两互换都通不过。
- 令牌绑定路由、宿主名与客户端网络：换路由、换站点、换网络都失效。MAC 用常量时间比较；编号由密钥对进程内不重复的计数算 MAC 得来，客户端猜不出。
- 密钥没有就绪、代理里的配置已持有 256 个等候室（只回收不再被任何配置持有的房间，正在用的不会被清；拿不到房间的路由在请求时每秒最多再要一次，有空位就拿到）、请求说不清来源时，等候室不生效，**放行**，并记计数与事件（`waiting-room-no-key`、`waiting-room-too-many-rooms`、`waiting-room-unbound`、`waiting-room-full-table`）；前两种是持续性的状态，每条路由每分钟最多一条事件，计数照常；没有密钥时控制面在路由状态里写明，网关要列进 `challenge.gateways`。说不清形式的宿主名（名字与地址以外的字符、超过 253 字节等）不放行：按原值小写、截到 255 字节后的摘要绑定，照常排队。等候室管的是可用性，按「判断不了就放行」。控制面每个网关最多给 256 条路由开等候室（每个命名空间最多 64 条；已有房间的路由优先保留，其余按路由创建先后、命名空间、名字排序，不按监听器端口；一条路由挂在几个监听器上只算一个），超出的路由不下发等候室并在路由状态写明。分名额在路由都定下来之后（关掉的、超出 WAF 配置总额的路由不占名额；先分名额再算 WAF 配置总额，没拿到名额的路由按去掉等候室后的长度计；有路由因总额让出时，不算它再分一次、再算一次总额，最多两轮）。哪些路由已有房间，按网关记在控制面自己命名空间的 ConfigMap `<控制面>-waiting-rooms` 里（只存这个网关的 UID 与路由名的哈希，租户写不到，控制面只能读写这一个；同名重建的网关 UID 不同，不继承旧记录），控制面重启、换主之后仍先保留在用的房间；有这个网关的记录时，非 leader 副本只用记录、leader 用记录加自己刚算出的，所以各副本算出同样的结果；只有 leader 写，且这个进程成功读到过它之后才写；记录变化时只重建值变了的网关，leader 自己写入的那一版不重建（按写入后的资源版本认）；改 WAF 策略、访问策略只重建策略目标涉及的网关（目标不存在时只写策略状态），改 ReferenceGrant 只重建授权来源命名空间里、引用确实跨进授权所在命名空间的本控制器网关（证书或后端）；路由指向本控制器从未有过的网关名时不重排、不刷新状态；读不到、没有记录或写失败时用本副本内存里的快照顶上，记计数 `mxwaf_waiting_room_hold_errors_total`（写失败另记日志；写入时记录已被改过单记 `conflict`，只重试、不记日志），不摘房间；整份超过 512 KiB 时这个网关的记录整条删掉、不再存（计数 `size`），各副本一律用自己的快照；删网关（或网关改用别的网关类）时立即删它的记录；读或写失败都会重试（1 秒起，连续失败加倍，至多 1 分钟；ConfigMap 不存在时不定时重试，它重新建出来时所有网关重建）。这个 ConfigMap 被删掉后控制面不会自己重建，重跑一次 `helm upgrade` 即可。持有者合计超过名额时按路由创建先后排。文件模式不支持等候室，也就没有这份记录。没有路由名的配置、过滤器级默认路由上写 `waiting_room`，代理直接拒收。

- They use the challenge's key file (the first key signs, all check; rotation as for passes). An HMAC input starts `q1.` or `w1.`, and the first payload field is a purpose word (`queue` or `admit`); a pass starts `v1.`. The signed inputs of the three differ in their first byte, so none can stand for another; unit tests show that every swap fails.
- Tokens are bound to the route, the host and the client network: another route, site or network and they are void. MACs are compared in constant time; an admission's number is a MAC under the key of a counter that never repeats within the process, which no client can guess.
- With the keys not ready, the proxy's configurations already holding 256 rooms (only rooms no configuration holds are given back, never one in use; a route without one asks again on requests, at most once a second, and gets one once there is space), or a request whose source cannot be told, the room does not act: the request **passes**, counted and recorded (`waiting-room-no-key`, `waiting-room-too-many-rooms`, `waiting-room-unbound`, `waiting-room-full-table`); the first two are standing states, so each route records at most one event a minute for them, counted every time; without keys the control plane says so in the route's status, and the gateway must be listed in `challenge.gateways`. A host of no form the room knows (characters past the names and addresses it reads, over 253 bytes) does not pass: it is bound by a digest of itself, lower-cased and cut at 255 bytes, and waits as any other. The room is about availability; what cannot be decided passes. The control plane gives at most 256 routes of a gateway a waiting room (at most 64 of one namespace; routes that have a room keep it first, the rest go by the route's age, namespace and name, not by listener port; a route on several listeners counting once); routes beyond get none sent, and their status says so. Rooms are handed out once routes are decided (routes closed, or over the WAF configuration budget, take none; rooms are handed out before the WAF configuration budget is counted, a route refused one counting without it, and when a route gives way to the budget the rooms are handed out once more without it and the budget counted again: two rounds at most). Which routes hold a room is kept per Gateway in a ConfigMap of the control plane's own namespace, `<control plane>-waiting-rooms` (the Gateway's UID and hashes of route names only; tenants cannot write it, and the control plane may touch it alone; a Gateway made again under the same name has another UID and inherits nothing), so that rooms in use are kept first across control plane restarts and a change of leader; with the Gateway's entry there, a replica that is not the leader takes the entry alone and the leader the entry and its own new holds, so every replica builds the same; only the leader writes, and only once this process has read it; a change rebuilds only the Gateways whose entries changed, and none for the version the leader itself wrote (told by its resource version); a change to a WAF or access policy rebuilds only the Gateways its target reaches (with none, only the policy's status is written), and one to a ReferenceGrant only this controller's Gateways of the namespaces it grants from whose references (certificates, backends) do cross into the grant's namespace; a route naming a Gateway this controller never had is neither come back for nor has status refreshed; when it cannot be read, has no entry, or cannot be written, the replica's own snapshot stands in, counted under `mxwaf_waiting_room_hold_errors_total` (a failed write logged as well; one over a record changed since counted as `conflict`, tried again and not logged), and no room is taken away; past 512 KiB in all, the Gateway's entry is removed rather than stored (counted under `size`), and every replica uses its own snapshot; a Gateway deleted (or moved to another class) has its entry removed at once; a failed read or write is tried again (from a second, doubled for each failure in a row, up to a minute; with the ConfigMap missing nothing is tried on a timer, and its creation rebuilds every Gateway). The control plane does not make the ConfigMap again once deleted: run `helm upgrade` again. With more holders than places, the oldest routes come first. File mode has no waiting room, and so no such record. A configuration without the route's names, or `waiting_room` on the filter's default route, is refused by the proxy.

---

## 6. 限制 / Limits

- 人数是近似的：每个代理各数一份，负载均衡不均、扩缩容的那一刻都会有偏差；用户刷新落到另一个代理时，排队位置可能跳动。
- 名额可以被占住：不按网络限名额（运营商 NAT、手机网络、公司出口后面是很多正常用户）。队列空、又有空位时，不带票的请求直接进，所以单一来源就能在冷启动时占满名额，并以约「名额 ÷ 空闲超时」的速率一直占住；这个速率远低于常见的频率阈值，按来源的频率规则挡不住，分散的来源同样能占。领了票不回来的请求不占名额。缓解见已知限制。
- 排队票一小时内有效，等得更久要重新排。
- 代理重启后计数清零，已在里面的人仍凭令牌进出，新来的人可能比设定的多一轮。
- 后端出错或被熔断时不自动收紧放行。
- 统计（排队人数、放行速度）只有计数器 `mxwaf_waiting_room{result}`，界面还没有。

- The number is approximate: each proxy counts its own share, so uneven balancing and the moment of scaling skew it; a refresh that lands on another proxy can move a place in the queue.
- Places can be held: no network is limited to a share (behind a carrier NAT, a mobile network or an office exit are many ordinary users). With nobody waiting and room to spare a request without a ticket goes straight in, so a single source can fill the room on a cold start and keep it full at about the room size divided by the idle timeout, a rate far below usual request rate thresholds, which per-source rate rules therefore do not stop; many sources can do the same. Tickets taken and never brought back take no places. See the known limits for mitigations.
- A ticket keeps its place for an hour; a longer wait starts again.
- A restarted proxy starts counting from zero: those inside come and go on their admissions, and up to one round more than the number may come in.
- Errors or an open circuit breaker at the backend do not tighten the room by themselves.
- Statistics (queue length, admissions) are only the counter `mxwaf_waiting_room{result}`; the console does not show them yet.
