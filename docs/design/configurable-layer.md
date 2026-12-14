# 网关参数可配置层 / Gateway parameter configurable layer

状态：设计（批 1），未实现完。
Status: design (batch 1), implementation in progress.

## 目的 / Purpose

中文：把现在写死在渲染层的 Envoy 监听器级调参（各类超时、HTTP/2 窗口与并发流、请求头上限）开放为可配置，按 nginx `http`/`server`/`location` 式分层：**安装级 → 网关类 → 单个 Gateway → 路由级**，下层覆盖上层，留空取上层或官方建议值。只调值、不开关基线（自我保护、N3 预算不受影响）；越界拒绝并写状态；修改记审计；监听器级参数只给全局管理员与 Gateway 属主。

English: open the Envoy listener-level tunables that are currently hardcoded in the render layer (timeouts, HTTP/2 window and concurrency, request-header limits) to configuration, layered like nginx `http`/`server`/`location`: **install → GatewayClass → single Gateway → route**, a lower layer overriding a higher one, an unset value falling back to the layer above or to the vendor-recommended default. Values only — a layer can never turn a safety baseline off (self-protection and the N3 budget are untouched); out-of-range is refused with a status, not silently clamped; every change is audited; listener-level parameters are writable only by a global admin or the Gateway's owner.

## 分层模型 / Layering

| 层 / Layer | 载体 / Carrier | 现状 / Today | 谁可改 / Who |
|---|---|---|---|
| 安装级 Install | Helm values → `provision.Defaults` (`provision/defaults.go`) | 有，承载 maxConnections/concurrency 等 | 全局管理员 / global admin |
| 网关类 GatewayClass | ConfigMap via parametersRef → `provision.Parameters` (`provision/parameters.go`) | 有，字段窄（service/replicas/http…） | 全局管理员 / global admin |
| 单 Gateway Single Gateway | **新 CRD `GatewayPolicy`**，`targetRef` 指向 Gateway | **无，本批新增 / new in this batch** | Gateway 属主 / Gateway owner |
| 路由级 Route | WAFPolicy / BackendPolicy… | 有（WAF、后端策略） | 路由属主 / route owner |

中文：批 1 开放的参数是**监听器级**的，属于整个 Gateway，不能按路由配（见 `envoycfg/generate.go` 常量块注释）。因此批 1 的继承链只到「单 Gateway」为止：安装级给全局默认，网关类覆盖该类所有 Gateway，单个 `GatewayPolicy` 覆盖它 `targetRef` 的那一个 Gateway。路由级不参与这组参数——这也天然隔离了共享网关里的租户：租户只有路由级策略，碰不到监听器参数。

English: the parameters opened in batch 1 are **listener-level**: they belong to the whole Gateway and cannot be set per route (see the comment block in `envoycfg/generate.go`). So the batch-1 inheritance chain stops at "single Gateway": install gives the global default, GatewayClass overrides every Gateway of that class, a single `GatewayPolicy` overrides the one Gateway its `targetRef` names. The route level does not carry this group — which also isolates tenants on a shared gateway by construction: a tenant has route-level policies only and cannot reach listener parameters.

## 批 1 参数 / Batch 1 parameters

中文：只开放「纯值、不碰自我保护边界」的一组。每个都有上下限，留空取下方「默认」（即现在写死的值）。
English: only the "plain values, no self-protection boundary" group. Each has a range; unset takes the "default" below (the value hardcoded today).

| 参数 / Parameter | 源常量 / Source const | 默认 / Default | 范围 / Range |
|---|---|---|---|
| `connectTimeout` | `generate.go:46` | 5s | 1s–75s |
| `idleConnectionTimeout` | `generate.go:48` | 60s | 1s–10m |
| `requestHeadersTimeout` | `generate.go:49` | 10s | 1s–30s |
| `streamIdleTimeout` | `generate.go:50` | 5m | 1s–1h |
| `http2.connectionWindowBytes` | `generate.go:53` | 1048576 (1 MiB) | 64 KiB–1 MiB（只许调紧） |
| `http2.maxConcurrentStreams` | `generate.go:44` | 100 | 1–100（只许调紧） |
| `maxRequestHeaders` | `generate.go:40` | 100 | 1–200 |

中文：这些默认值是加固，不是 Envoy 自己的默认值，所以上限不放回 Envoy 的默认（2026-11-21 定）。HTTP/2 连接窗口与每连接并发流**只许调紧**：调宽会成倍放大一个客户端连接能让代理占用的内存，超过默认连接上限推导所依据的每连接成本，任意客户端就能把代理打到内存耗尽；调宽留批 2，与连接数内存核算一起做。每流窗口不开放（默认已是 Envoy 下限）。空闲与请求头超时的上限只是默认的小倍数——它们限定静默或慢速客户端占用一个连接槽的时长；真正防止连接槽被占满要靠按来源限制（下一版），这几个值做不到。`streamIdleTimeout` 放到 1h，长 gRPC 调用需要。请求头总大小上限 60 KiB 不变。
English: these defaults are hardening, not Envoy's own defaults, so the ceilings do not reach back to Envoy's (decided 2026-11-21). The HTTP/2 connection window and per-connection stream count **can only be tightened**: widening either multiplies what one client connection can make the proxy hold, past the per-connection cost the default connection cap is derived from, which would let any client exhaust the proxy's memory; widening belongs with that accounting in batch 2. The per-stream window is not exposed (its default is already Envoy's minimum). The idle and request-headers ceilings are a small multiple of the defaults, which bound how long a silent or slow client holds a connection slot; keeping every slot from being taken needs per-source limits (next version), which these are not. `streamIdleTimeout` goes to 1h, which long gRPC calls need. The 60 KiB cap on total request-header size is unchanged.

## 不在批 1 / Out of scope for batch 1

中文：**缓冲相关一律不碰**——`connectionBufferBytes`（32 KiB，`generate.go:63`）与 `maxConnections` 和 WAF 按流调缓冲、N3 每请求预算直接联动，开放它们会动自我保护边界，留**批 2**，按硬规矩走攻击者视角独立审查。压缩下放 + BREACH 警告、熔断/健康检查/负载均衡的网关级默认留**批 3**；界面参数页留**批 4**。缓存不做。

English: **anything buffer-related is excluded** — `connectionBufferBytes` (32 KiB, `generate.go:63`) and `maxConnections` tie directly into the WAF's per-stream buffer raise and the N3 per-request budget; opening them touches a self-protection boundary, deferred to **batch 2** under the mandatory attacker-view independent review. Compression push-down + BREACH warning, and gateway-level defaults for circuit breaking / health check / load balancing, are **batch 3**; the UI parameter page is **batch 4**. Caching is not done.

## 校验 / Validation

中文：CRD 用 kubebuilder 标注做 API-server 侧校验；控制面**再校验一遍**，不依赖 API server 已应用（与 BackendPolicy 同样，见其注释）。三层都走同一个 `kube.ListenerSettings`。越界、不是时长、负数 → 拒绝该 `GatewayPolicy`，在其 status 写 `Accepted=False`、reason `Invalid`，该 Gateway 退回上一层的值（不是退回全硬编码默认——退回它本该继承的）；不合法的值从不带进配置生成，否则会让整个 Gateway 的配置生成失败。连接窗口的下限 64 KiB 正是每流窗口（不开放），所以「连接窗口不小于每流窗口」恒成立、没有单独检查；将来若改下限或开放每流窗口，必须补上这条检查。网关类参数里 `listener` 写错，按参数 ConfigMap 的既有规矩整份作废（更严不是更松），该类的扩展方法、HTTP/1.0、错误页、外部后端一并退回严格默认，类的状态写明原因。
English: the CRD validates on the API-server side with kubebuilder markers; the control plane **re-validates**, not relying on the API server having applied them (same as BackendPolicy, per its comment). All three layers go through one `kube.ListenerSettings`. Out of range, not a duration, negative → the `GatewayPolicy` is refused, its status carries `Accepted=False` with reason `Invalid`, and the Gateway falls back to the layer above (not to the hardcoded default — to what it would otherwise inherit); an invalid value never reaches generation, where it would fail the whole Gateway's configuration. The connection window's floor of 64 KiB is the per-stream window (not exposed), so "connection window not below the stream window" always holds and is not checked separately; should the floor change or the per-stream window be opened, that check must be added. A bad `listener` in a class's parameters makes the whole ConfigMap unusable, as any bad key does (stricter, not looser): the class's extra methods, HTTP/1.0, error pages and external backends go back to the strict defaults as well, and the class's status says why.

## 权限 / Authorization

中文：`GatewayPolicy` 的 `targetRef` 只能指向**同命名空间**的 Gateway；引用里没有命名空间字段，不可能跨命名空间。控制面核对该 Gateway 存在、由本控制器管理（类归 mxwaf）且不在删除中，否则 reason `TargetNotFound`；Gateway 删除或换类时状态当场改写。安装级与网关类参数只经由 Helm / 受登记的 ConfigMap 下发（已有机制），普通租户改不到。
English: a `GatewayPolicy`'s `targetRef` may name a Gateway **in its own namespace** only; the reference has no namespace field, so it cannot reach across. The control plane checks the Gateway exists, is served by this controller (its class is mxwaf's) and is not being deleted, otherwise reason `TargetNotFound`; when the Gateway goes or changes class, the status is rewritten at once. Install and GatewayClass parameters flow only through Helm / registered ConfigMaps (existing mechanism), out of a plain tenant's reach.

## 审计 / Audit

中文：若 `GatewayPolicy` 的写入经管理 API，复用 `mgmtapi.Auditor.Record`（已记 before/after + caller + reason）。若只经 kube-apiserver（kubectl apply），审计由集群 apiserver 审计日志承担，控制面在接受/拒绝时写 status 作为可观测记录。
English: when a `GatewayPolicy` is written through the management API, reuse `mgmtapi.Auditor.Record` (already records before/after + caller + reason). When it comes only through the kube-apiserver (kubectl apply), auditing is the cluster apiserver's audit log; the control plane writes status on accept/reject as the observable record.

## 升级兼容 / Upgrade compatibility

中文：`GatewayPolicy` 是新增 CRD，纯加法。旧控制面不认它 → 配了的 Gateway 失去这层覆盖、退回继承值（fail-safe，不是变不安全）。未配 `GatewayPolicy` 的 Gateway 行为与现在逐字节一致（渲染取继承链末端 = 硬编码默认）。升级文档写明这一点。
English: `GatewayPolicy` is a new, purely additive CRD. An older control plane that does not know it → a Gateway that configured one loses that override and falls back to the inherited value (fail-safe, not less safe). A Gateway with no `GatewayPolicy` behaves byte-for-byte as today (render takes the end of the inheritance chain = the hardcoded default). The upgrade doc states this.

## 批 2a：缓冲与连接数 / Batch 2a: buffers and connections

中文：两件事，都只会让防护更严。2026-11-21 定范围与默认值，2026-11-22 据独立审查把路由级请求缓冲挪到 2b（见下）。
1. **内存安全网（默认开，随 `gateway.memoryGuard`）**：overload manager 开按流缓冲记账（128 KiB 起记——Envoy 首个桶从给定 2 的幂的一半起），容器内存超过 85% 后，按压力逐步重置持有缓冲最多的流（`envoy.overload_actions.reset_high_memory_stream`，阈值 kind 实测后定）。**它是尽力而为，不是上界**：Envoy 只给 HTTP/2 流记账（HTTP/1 codec 不把缓冲绑到流账户，Envoy 1.39.6 `source/common/http/http2/codec_impl.cc`），路由器复制出的副本不记账，压力上升太快时一个刷新周期可能来不及。HTTP/1.1 靠连接数上限与监听器的 32 KiB 缓冲约束 Envoy 自己持有的部分；内核套接字缓冲目前按连接没有上限。被重置的流直接失败，不会未经检查就被转发。
2. **`GatewayPolicy.maxConnections`**：代理取「安装级推导值」与它的较小者，只能调低；更高的值不生效，状态写明。它是代理 Pod 的启动参数，改了会滚动该 Gateway 的代理。

English: two things, both of which only tighten. Scope and defaults decided on 2026-11-21; on 2026-11-22, after the independent review, the per-route request buffer moved to batch 2b (below).
1. **Memory safety net (on by default, with `gateway.memoryGuard`)**: the overload manager accounts per-stream buffers (from 128 KiB — Envoy's first bucket starts at half the given power of two) and, once the container's memory is past 85%, resets the streams holding the most buffered data as pressure rises (`envoy.overload_actions.reset_high_memory_stream`; thresholds to be set from kind measurements). **It is a best effort, not a bound**: Envoy accounts HTTP/2 streams only (the HTTP/1 codec does not tie its buffers to a stream's account, Envoy 1.39.6 `source/common/http/http2/codec_impl.cc`), copies the router makes are not charged, and a refresh can come too late for a fast rise. For HTTP/1.1 the connection cap and the listener's 32 KiB buffer bound what Envoy itself holds; the kernel's socket buffers have no per-connection cap yet. A reset stream fails; it is never forwarded uninspected.
2. **`GatewayPolicy.maxConnections`**: the proxies take the lower of the installation's derived cap and this; it can only lower. A higher value has no effect and the status says so. It is a proxy pod argument: changing it rolls the Gateway's proxies.

## 后续批 / Later batches

- 批 2b / Batch 2b：调宽 HTTP/2 窗口与并发流 + **路由级请求缓冲**（原 2a ②），一起做每连接、每流的内存核算。2026-11-22 独立审查（2a ② 的实现，未合入）给的事实，2b 要从这里出发：路由的 `request_body_buffer_limit` 抬的是整条流的 FilterManager 上限（`conn_manager_impl.cc` refreshBufferLimit → `filter_manager.cc`），重试副本、上游未连上时的待发副本、每个镜像（每路由最多 4 个）各占一份，每条 HTTP/1.1 连接最坏 2~6 倍上限，不能只按 1 倍推导；这些副本由路由器新建切片，不记账；HTTP/2 每连接 100 条流各可占多份。只靠安全网兜不住，要么全部计入连接数推导、要么联动压低并发流数并禁用镜像路由上的抬高。上传 >32 KiB 不重发的已知限制到那时才解除。
  Batch 2b: widening the HTTP/2 window and stream count, **with the per-route request buffer** (formerly 2a item 2), one memory accounting for both. Facts from the 2026-11-22 independent review of 2a item 2's implementation (not merged), which 2b starts from: a route's `request_body_buffer_limit` raises the whole stream's FilterManager limit, which bounds the retry copy, the copy pending while the upstream connects, and each mirror (up to 4 per route) separately, so an HTTP/1.1 connection can hold 2 to 6 times the limit, not once; those copies are new slices the router makes and are not accounted; an HTTP/2 connection's 100 streams can each hold several. The net cannot carry that alone: either all of it goes into the connection cap, or the stream count is lowered with it and the raise refused on mirrored routes. The known limit that uploads over 32 KiB are not sent again lifts only then.
- 批 3 / Batch 3：压缩下放 + BREACH 警告；熔断/健康检查/负载均衡的网关与安装级默认。
- 批 4 / Batch 4：界面参数页（权限分级、监听器级改动重建连接提示、BREACH 警告）。
