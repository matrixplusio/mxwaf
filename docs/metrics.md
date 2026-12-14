# 指标 / Metrics

每一节先中文、后英文，内容一致。没有实际验证过的内容标为「未验证」。

Each section is written in Chinese first, then English, with the same content. Anything that has not actually been verified is marked "unverified".

---

## 1. 网关 / Gateway

网关的统计以 Prometheus 格式输出，地址是单独端口上的 `/stats/prometheus`，默认关闭。Helm 里设 `gateway.metrics.enabled=true`（端口 `gateway.metrics.port`，默认 19001）；不用 Helm 时给 `mxwaf-render` 加 `-stats-port` 与 `-admin-socket`。

Envoy 只在它的管理接口上提供统计，而管理接口还能导出整份配置（含私钥）、改日志级别、关停代理。所以：

- 管理接口只监听一个 unix 套接字，权限 0600，只有代理自己的用户能打开；Helm 把它放在只挂给代理容器的内存卷里。
- 统计端口是一个单独的监听器，只把 `GET` 或 `HEAD` 且路径**恰好**是 `/stats/prometheus`（不带查询串）的请求转给管理接口，其它一律由 Envoy 自己回 404。
- 这个监听器不挂 WAF 模块，抓取不计入裁决统计。

在 Envoy 1.39.4 上实测：上面两种请求回 200；`POST`、带查询串、`/config_dump`、`/stats/prometheus/../config_dump`、`%2e%2e` 写法、双斜杠、`/quitquitquit`、大写路径都回 404；套接字是 `srw-------`，属于 envoy 用户。从控制面取配置的代理，要等第一次配置下发完成（或等待超时）才开放统计端口；实测控制面不可达时约 30 秒。

**统计不需要认证就能读，并且列出每条路由与后端的名字。** 端口不在 Service 里，但集群内仍可直连 Pod。开了 `networkPolicy.enabled`（默认开）时，控制面给每个 Gateway 的代理一份 NetworkPolicy：监听器端口对所有来源开放，统计端口与事件 sidecar 的指标端口只对 `gateway.metrics.scraperNamespace`（默认 `monitoring`）命名空间里的 Pod 开放，其它端口不放行（见 `docs/design/provisioning.md`）。这要 CNI 执行 NetworkPolicy 才生效。

还有两点：在观测模式下，`flagged` 计数实时反映一个请求是否被识别，能读到它的人可以拿来调试绕过手法；路由后端如果指向网关 Pod 自己的地址与统计端口，统计就能经网关被外部读到（Pod 访问自己的地址是否受 NetworkPolicy 约束，取决于网络插件，未验证）。统计端口不能与 Gateway 的监听端口相同：控制面建代理时知道统计端口（以及事件 sidecar 的指标端口），用到它们的监听器不服务，监听器状态 `Accepted=False`，原因 `PortUnavailable`。

统计监听器有自己的连接上限（16 个），不计入、也不占用网关的全局连接上限；只走 HTTP/1.1；对管理接口一次只转一个请求、最多排队 4 个，因为管理接口跑在 Envoy 处理配置的主线程上。

装了 Prometheus Operator 的，可以设 `gateway.metrics.podMonitor.enabled=true` 生成 PodMonitor，设 `alerts.enabled=true` 生成放行告警（`MxwafRoutesUninspected`、`MxwafRoutesDegraded`、`MxwafRoutesOverNamespaceQuota`、`MxwafGatewayWAFTotalExceeded`、`MxwafRoutesRefused`、`MxwafEngineErrors`、`MxwafEventsLost`、`MxwafContextLayerSkipped`、`MxwafRequestsWithoutRoutePolicy`、`MxwafRequestsPassedUnjudged`，后者的阈值是 `alerts.passedPerSecond`）。开告警要先开 `gateway.metrics` 和 `controlplane.metrics`，否则渲染失败；chart 不生成控制面的 ServiceMonitor（抓取要令牌和 CA，见第 2 节），要自己配抓取，否则路由类告警永不触发。

WAF 模块自己的计数器（名字是实测的输出）：

| 指标 | 标签 | 含义 |
|---|---|---|
| `envoy_dynamicmodulescustom_mxwaf_decisions` | `phase`、`outcome`（`allowed`、`flagged`、`blocked`） | 裁决数，见 [events.md](design/events.md) |
| `envoy_dynamicmodulescustom_mxwaf_uninspected` | `reason` | 没交给引擎就放过或拒绝的请求，原因见 [envoy-module.md](design/envoy-module.md) |
| `envoy_dynamicmodulescustom_mxwaf_capacity` | `reason` | 容量保护做的、既不是放行也不是拒绝的事：`prebuffer-pool-full`（先收的池满了，另有事件）、`prebuffer-network-full`、`prebuffer-struck`（没先收、改去占隔舱名额）、`bulkhead-timer-down`（计时线程没起来，测速不生效，另有事件） |
| `envoy_dynamicmodulescustom_mxwaf_events_dropped` | `type`（`event` 安全事件、`log` 模块日志行、`summary`、`rate` 流量统计）、`reason`（`oversize`、`unavailable`、`would-block`、`misconfigured`、`log-line`，统计另有 `late`） | 发往 `unix:` 事件输出时没发出去的，见 [events.md](design/events.md) 与 [traffic-stats.md](design/traffic-stats.md) 第 8 节。第一次发生才出现这个序列；模块不为 `would-block` 打日志，**这是看到这类丢失的唯一地方**。告警 `MxwafEventsLost` 只看 `type="event"`：统计与日志行丢了不丢判定 |

其余是 Envoy 自己的统计（`envoy_http_downstream_rq_xx`、`envoy_cluster_upstream_rq_xx` 等）。

**不保留的统计。** 代理启动时用 `stats_matcher` 去掉三类统计，它们在别处已经有同样的计数，本项目的告警、文档与界面都不读：`vhost.*`（按虚拟主机与虚拟集群，集群与连接管理器的统计已经数过这些请求）、`listener.<地址>.http.<前缀>.*`（每个监听器对自己连接管理器请求计数的副本，`http.<前缀>.*` 本来就按 Gateway 监听器分开）、`listener.<地址>.worker_<n>.*`（按工作线程，监听器自己的计数是它们的和）。其余全部保留：`http.*`、`cluster.*`（含健康检查、异常剔除、`lb_healthy_panic`）、`tcp.*`、监听器的连接计数与 `ssl.*`（客户端证书校验失败只在这里看得到）、`server.*`、RBAC 与连接上限、模块的 `dynamicmodulescustom.*`。清单在 `controlplane/render/stats.go`，改动要重启代理才生效。在真实 Envoy 上未验证。

**按集群找统计。** 集群名形如 `<命名空间>.<Gateway>/<命名空间>.<Service>.<端口>`，里面的点会被 Envoy 默认的标签提取截断：`envoy_cluster_name` 只取到第一个点，其余并进指标名。所以控制面给每个集群设了 `alt_stat_name`，统计用它而不用集群名：`.` 换成 `_`，`/` 换成 `__`，开头的下划线去掉，只含小写字母、数字、`_`、`-`（默认的标签正则都按点切分，不动这几个字符）。例如集群 `mxwaf-system.edge/mxwaf-demo.web.80` 的统计是 `envoy_cluster_upstream_rq_xx{envoy_cluster_name="mxwaf-system_edge__mxwaf-demo_web_80"}`；控制面自己的集群（挑战服务、链路追踪收集器、拒绝用的集群）以 `___mxwaf-` 接在 Gateway 后面，如 `mxwaf-system_edge___mxwaf-otlp`。同一份配置里两个集群换出来相同、或换出来不合规时，后面那个再加 `_` 和集群名 sha256 的前 8 位十六进制，保证每个集群的统计各自独立。集群名本身不变（路由表、端点与 xDS 版本都按它）。在真实 Envoy 上按这个名字取统计未验证。

The gateway's statistics are served in Prometheus format at `/stats/prometheus` on a port of its own, off by default. In Helm set `gateway.metrics.enabled=true` (port `gateway.metrics.port`, 19001 by default); without Helm give `mxwaf-render` `-stats-port` and `-admin-socket`.

Envoy serves statistics only on its admin interface, which can also dump the whole configuration (private keys included), change log levels and shut the proxy down. So:

- The admin interface listens only on a unix socket with mode 0600, which only the proxy's own user can open; Helm puts it on a memory volume mounted into the proxy container only.
- The stats port is a listener of its own that passes to the admin interface only `GET` or `HEAD` requests whose path is **exactly** `/stats/prometheus`, without a query string; Envoy answers everything else with 404 itself.
- The listener has no WAF module, so scrapes are not counted as decisions.

Tested on Envoy 1.39.4: those two requests are answered 200; `POST`, a query string, `/config_dump`, `/stats/prometheus/../config_dump`, the `%2e%2e` form, a double slash, `/quitquitquit` and an upper-case path are all answered 404; the socket is `srw-------`, owned by the envoy user. A proxy that takes its configuration from the control plane opens the stats port only once its first configuration has arrived or the wait for it has timed out; with the control plane unreachable that took about 30 seconds in a test.

**The statistics are readable without authentication and name every route and backend.** The port is not part of the Service, but pods can still be reached directly inside the cluster. With `networkPolicy.enabled` (on by default), the control plane gives each Gateway's proxies a NetworkPolicy: the listener ports open to every source, the stats port and the events sidecar's metrics port only to pods in the namespace `gateway.metrics.scraperNamespace` (`monitoring` by default), nothing else (see `docs/design/provisioning.md`). It takes a CNI that enforces NetworkPolicy.

Two more points. In observe mode the `flagged` count shows live whether a request was recognised, which helps whoever reads it work out an evasion. And a route whose backend points at a gateway pod's own address and stats port makes the statistics readable through the gateway from outside (whether NetworkPolicy applies to a pod reaching its own address depends on the network plugin; unverified). The stats port must differ from the Gateway's listener ports: the control plane, which makes the proxies, knows it (with the events sidecar's metrics port), and a listener on one of them is not served, its status `Accepted=False` with reason `PortUnavailable`.

The stats listener has a connection limit of its own (16) and neither counts toward nor uses up the gateway's global one; it speaks HTTP/1.1 only, and passes one request at a time to the admin interface with at most 4 waiting, since the admin interface runs on the Envoy thread that also applies configuration.

With the Prometheus Operator, `gateway.metrics.podMonitor.enabled=true` creates a PodMonitor. `alerts.enabled=true` adds alerts on what passes (`MxwafRoutesUninspected`, `MxwafRoutesDegraded`, `MxwafRoutesOverNamespaceQuota`, `MxwafGatewayWAFTotalExceeded`, `MxwafRoutesRefused`, `MxwafEngineErrors`, `MxwafEventsLost`, `MxwafContextLayerSkipped`, `MxwafRequestsWithoutRoutePolicy`, `MxwafRequestsPassedUnjudged`, the last at the threshold `alerts.passedPerSecond`). Alerts need `gateway.metrics` and `controlplane.metrics` on, or rendering fails; the chart makes no ServiceMonitor for the control plane (a scraper needs a token and the CA, see section 2), so set that scrape up yourself, or the rules on routes never fire.

The WAF module's own counters (names as actually exported):

| Metric | Labels | Meaning |
|---|---|---|
| `envoy_dynamicmodulescustom_mxwaf_decisions` | `phase`, `outcome` (`allowed`, `flagged`, `blocked`) | Decisions; see [events.md](design/events.md) |
| `envoy_dynamicmodulescustom_mxwaf_uninspected` | `reason` | Requests passed or refused without the engine; the reasons are in [envoy-module.md](design/envoy-module.md) |
| `envoy_dynamicmodulescustom_mxwaf_capacity` | `reason` | What the capacity guards did that is neither a pass nor a refusal: `prebuffer-pool-full` (the pool of bodies collected first is full; an event too), `prebuffer-network-full`, `prebuffer-struck` (not collected first, sent to take a bulkhead place instead), `bulkhead-timer-down` (the timer thread did not start, no pace is checked; an event too) |
| `envoy_dynamicmodulescustom_mxwaf_events_dropped` | `type` (`event` for security events, `log` for the module's log lines, `summary` and `rate` for traffic statistics), `reason` (`oversize`, `unavailable`, `would-block`, `misconfigured`, `log-line`, and `late` for statistics) | What was not sent to a `unix:` event output; see [events.md](design/events.md) and section 8 of [traffic-stats.md](design/traffic-stats.md). The series appears at the first one; the module logs nothing for `would-block`, **so this is the only place that loss shows**. The `MxwafEventsLost` alert reads `type="event"` only: lost statistics and log lines lose no decision |

The rest are Envoy's own statistics (`envoy_http_downstream_rq_xx`, `envoy_cluster_upstream_rq_xx` and so on).

**Statistics not kept.** At start the proxy leaves out three kinds with `stats_matcher`, each counted elsewhere as well and read by none of this project's alerts, documents or UI: `vhost.*` (per virtual host and virtual cluster; the cluster and connection manager statistics count the same requests), `listener.<address>.http.<prefix>.*` (each listener's copy of its connection manager's request counts; `http.<prefix>.*` is per Gateway listener already) and `listener.<address>.worker_<n>.*` (per worker thread; the listener's own counts are their sum). Everything else is kept: `http.*`, `cluster.*` (health checks, outlier ejection, `lb_healthy_panic` included), `tcp.*`, the listeners' connection counts and `ssl.*` (failed client certificate checks show only there), `server.*`, RBAC and connection limits, and the module's `dynamicmodulescustom.*`. The list is in `controlplane/render/stats.go`; a change takes a proxy restart. Unverified on a real Envoy.

**Finding a cluster's statistics.** Cluster names look like `<namespace>.<gateway>/<namespace>.<service>.<port>`, and Envoy's default tag extraction cuts them at the dots: `envoy_cluster_name` takes up to the first dot and the rest is folded into the metric name. So the control plane gives every cluster an `alt_stat_name`, which statistics use instead of the name: `.` becomes `_`, `/` becomes `__`, leading underscores go, leaving lower-case letters, digits, `_` and `-` only (the default tag expressions all split on dots and leave these alone). The cluster `mxwaf-system.edge/mxwaf-demo.web.80`, for example, has its statistics as `envoy_cluster_upstream_rq_xx{envoy_cluster_name="mxwaf-system_edge__mxwaf-demo_web_80"}`; the control plane's own clusters (the challenge service, the tracing collector, the reject cluster) follow the Gateway with `___mxwaf-`, as in `mxwaf-system_edge___mxwaf-otlp`. When two clusters of one configuration would come out alike, or one would not fit the pattern, the later one gets `_` and the first 8 hexadecimal digits of the sha256 of its name, so that each cluster's statistics are its own. The cluster names themselves are unchanged (route tables, endpoints and xDS versions go by them). Reading statistics by these names on a real Envoy is unverified.

---

## 1.1 事件 sidecar / Events sidecar

`gateway.events.kafka` 开启时，sidecar 在 `gateway.events.kafka.metricsPort`（默认 9102）以明文、不认证的方式提供 `/metrics`，不属于 Service。`gateway.metrics.podMonitor.enabled` 生成的 PodMonitor 会一起抓取。

| 指标 | 标签 | 含义 |
|---|---|---|
| `mxwaf_eventship_received_total` | 无 | 从模块收到的数据报 |
| `mxwaf_eventship_delivered_total` | 无 | Kafka 确认的事件 |
| `mxwaf_eventship_dropped_total` | `reason`（`invalid`、`buffer-full`、`failed`） | 没送达的事件 |
| `mxwaf_eventship_topic_purges_total` | 无 | topic 被当成已重建而从 Kafka 客户端清除的次数，当时缓冲的事件丢失 |
| `mxwaf_eventship_buffered` | 无 | 正在等 Kafka 的事件。持续不降说明 broker 连不上 |
| `mxwaf_eventship_store_delivered_total` | 无 | 事件存储收下的事件 |
| `mxwaf_eventship_store_dropped_total` | `reason`（`buffer-full`、`failed`） | 没送到事件存储的事件 |
| `mxwaf_eventship_store_buffered` | 无 | 正在等事件存储的事件 |
| `mxwaf_eventship_store_skipped_total` | 无 | 普通事件没有发给事件存储，不是丢失：没有任何发现的放行（`980xxx` 上报不算发现），以及配置决定不检查的 `uninspected` |
| `mxwaf_eventstore_ordinary_total` | 无 | 存储收到但不保存的普通事件，不是丢失；正常情况下 sidecar 不发 |
| `mxwaf_eventstore_received_total` | 无 | 存储收到的事件（`mxwaf-eventstore`，`-metrics-listen`），退回的批次不算 |
| `mxwaf_eventstore_written_total` | `kind`（`blocked`、`passed`） | 写进数据库的事件。`blocked` 是拦截、标记或模块回了状态码的 |
| `mxwaf_eventstore_dropped_total` | `reason`（`invalid`、`time`、`too-large`、`capacity`、`size-unknown`、`gateway-rate`、`total-rate`、`database`、`stopping`）、`kind`（`blocked`、`passed`；读不出的是 `unknown`） | 存储丢掉的事件 |
| `mxwaf_eventstore_refused_batches_total` | `reason`（`queue-full`、`busy`） | 退回让发送方重试的批次 |
| `mxwaf_eventstore_queued` | 无 | 等写数据库的事件 |
| `mxwaf_eventstore_bytes` | 无 | 事件占用的大小，含索引、不含 WAL，最近一次测量 |
| `mxwaf_eventstore_full` | 无 | 达到容量上限、正在丢弃所有新事件时为 1 |
| `mxwaf_eventstore_passes_stopped` | 无 | 放行事件已停写、只写拦截事件时为 1 |
| `mxwaf_eventstore_size_unknown` | 无 | 大小连续约一分钟量不出来、放行事件被丢弃时为 1 |
| `mxwaf_eventstore_database_connected` | 无 | 上次问数据库时它回答了为 1，连上之前为 0 |
| `mxwaf_eventstore_last_measured_timestamp_seconds`、`mxwaf_eventstore_last_maintained_timestamp_seconds` | 无 | 上次量大小、上次维护分区的时间 |

发给 Kafka 这一路：收到的 = 确认的 + 丢弃的 + 还在缓冲的；只开事件存储时这个等式不适用（`mxwaf_eventship_delivered_total` 恒为 0，`mxwaf_eventship_buffered` 不注册），看 `mxwaf_eventship_store_*`。模块那一侧丢的不在其中，要一起看 `envoy_dynamicmodulescustom_mxwaf_events_dropped`。

NetworkPolicy 示例（放行 Kafka 与抓取方，端口与命名空间换成自己的；出站策略还要放行 DNS 与 xDS）：

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: mxwaf-gateway-events }
spec:
  podSelector: { matchLabels: { app.kubernetes.io/component: gateway } }
  policyTypes: [Ingress, Egress]
  ingress:
    - from: [{ namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: monitoring } } }]
      ports: [{ port: 9102 }]
  egress:
    - to: [{ namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: kafka } } }]
      ports: [{ port: 9093 }]
```

策略一旦选中 Pod 就只放行它列出的流量：实际使用要把网关的业务入口和后端一并写上。

With `gateway.events.kafka` on, the sidecar serves `/metrics` on `gateway.events.kafka.metricsPort` (9102 by default), plain and unauthenticated, outside the Service. The PodMonitor of `gateway.metrics.podMonitor.enabled` scrapes it too.

| Metric | Labels | Meaning |
|---|---|---|
| `mxwaf_eventship_received_total` | none | Datagrams received from the module |
| `mxwaf_eventship_delivered_total` | none | Events Kafka acknowledged |
| `mxwaf_eventship_dropped_total` | `reason` (`invalid`, `buffer-full`, `failed`) | Events not delivered |
| `mxwaf_eventship_topic_purges_total` | none | Times the topic was cleared from the Kafka client as recreated; what was buffered is lost |
| `mxwaf_eventship_buffered` | none | Events waiting for Kafka. Not falling means no broker can be reached |
| `mxwaf_eventship_store_delivered_total` | none | Events the event store took |
| `mxwaf_eventship_store_dropped_total` | `reason` (`buffer-full`, `failed`) | Events that did not reach the event store |
| `mxwaf_eventship_store_buffered` | none | Events waiting for the event store |
| `mxwaf_eventship_store_skipped_total` | none | Ordinary events not sent to the event store, not a loss: allowed with nothing found (a `980xxx` report is not a finding), and `uninspected` as the configuration says |
| `mxwaf_eventstore_ordinary_total` | none | Ordinary events the store received and did not keep; not a loss, and the sidecar normally does not send them |
| `mxwaf_eventstore_received_total` | none | Events the store received (`mxwaf-eventstore`, `-metrics-listen`); batches sent back do not count |
| `mxwaf_eventstore_written_total` | `kind` (`blocked`, `passed`) | Events written to the database. `blocked` is blocked, flagged, or answered by the module with a status |
| `mxwaf_eventstore_dropped_total` | `reason` (`invalid`, `time`, `too-large`, `capacity`, `size-unknown`, `gateway-rate`, `total-rate`, `database`, `stopping`), `kind` (`blocked`, `passed`; `unknown` for what could not be read) | Events the store lost |
| `mxwaf_eventstore_refused_batches_total` | `reason` (`queue-full`, `busy`) | Batches sent back for the sender to retry |
| `mxwaf_eventstore_queued` | none | Events waiting for the database |
| `mxwaf_eventstore_bytes` | none | Size of the events, indexes included and WAL not, as last measured |
| `mxwaf_eventstore_full` | none | 1 while the size limit is reached and all new events are dropped |
| `mxwaf_eventstore_passes_stopped` | none | 1 while passed events are stopped and only blocked ones written |
| `mxwaf_eventstore_size_unknown` | none | 1 while the size has not been measurable for about a minute and passed events are dropped |
| `mxwaf_eventstore_database_connected` | none | 1 if the database answered when last asked; 0 before it is reached |
| `mxwaf_eventstore_last_measured_timestamp_seconds`, `mxwaf_eventstore_last_maintained_timestamp_seconds` | none | When the size was last measured, and partitions last maintained |

For Kafka: received = delivered + dropped + still buffered. With the event store alone this does not apply (`mxwaf_eventship_delivered_total` stays 0 and `mxwaf_eventship_buffered` is not registered): read `mxwaf_eventship_store_*`. What the module dropped on its side is not in these: read `envoy_dynamicmodulescustom_mxwaf_events_dropped` with them.

The NetworkPolicy example above lets Kafka and the scraper through (use your own ports and namespaces; an egress policy also needs DNS and xDS). Once a policy selects a Pod, only what it lists is allowed: a real one must list the gateway's own traffic and backends too.

## 2. 控制面 / Control plane

控制面的指标端点由 `--metrics-bind-address` 打开，默认关闭；Helm 里是 `controlplane.metrics.enabled`（端口 8443）。它走 HTTPS，用 xDS 服务端证书（证书与私钥须在同一目录，续期后自动换用），只回应 API server 认可、且有权 `GET /metrics` 的 bearer 令牌（TokenReview 加 SubjectAccessReview；鉴权用的这两项权限只在开指标时授予控制面）。只走 TLS 1.3 与 HTTP/1.1；Authorization 头超过 8 KiB 的直接拒绝，认证之前整体限速（每秒 5 个、突发 20、同时最多 8 个），认证用的 API 客户端单独限速，随机令牌刷不垮控制面自己对 API server 的调用。合法的采集几乎都命中缓存（认证 1 分钟，允许 5 分钟），撤掉权限后最多约 5 分钟仍能读。在本地 Kubernetes 集群上实测：无令牌 401、无权限的令牌 403、有权限的令牌 200、超长令牌 401、TLS 1.2 客户端与不校验 CA 的客户端都连不上。格式不对的令牌回 500：API server 对它报错，controller-runtime 把认证出错一律当 500，结果仍是拒绝，每次记一条错误日志（受上面的限速约束）。采集端要：用绑定了 `<release>-controlplane-metrics-reader` 的服务账号令牌（这个角色是集群级的 `GET /metrics`，同样能读 API server 与其他组件的指标；已有这条权限的主体不绑也能读）；信任 xDS 的 CA，并把 `server_name` 设成 xDS 证书里的主机名（默认 `<release>-controlplane.<命名空间>.svc`，设了 `xds.controlplaneHost` 时是那个名字），按 Pod 或 Endpoints 发现时必须设，不要关证书校验。开了 `networkPolicy`、并且网络插件执行 NetworkPolicy 时，只有 `controlplane.metrics.scraperNamespace` 命名空间里的 Pod 连得上这个端口。

除了 controller-runtime 自带的协调与工作队列指标，还有：

| 指标 | 标签 | 含义 |
|---|---|---|
| `mxwaf_controlplane_ui_loaded` | 无 | 配了 `--ui-dir` 时才有：1 表示界面已读入，0 表示页面回 503，其余功能不受影响 |
| `mxwaf_xds_connected_proxies` | `gateway` | 连着的代理流，按证书里的网关名 |
| `mxwaf_xds_rejected_total` | `gateway`、`type` | 代理拒收的配置（NACK）；代理继续用旧配置 |
| `mxwaf_challenge_key_rotation_steps_total` | `step` | 挑战密钥轮换走过的步骤（created、staged、switched、retired） |
| `mxwaf_challenge_key_rotation_failures_total` | | 检查挑战密钥 Secret 失败的次数；密钥保持原样 |
| `mxwaf_challenge_key_rotation_last_success_timestamp_seconds` | | 最近一次检查挑战密钥 Secret 没出问题的时间；停住不走说明轮换卡住 |
| `mxwaf_xds_refused_requests_total` | 无 | 因证书没有网关名、或与所要的网关不符而被拒的流与请求 |
| `mxwaf_xds_publishes_total` | `gateway`、`result`（`published`、`refused`） | 交给 xDS 服务的快照，生效或在那里被拒 |
| `mxwaf_config_refused_total` | `gateway`（`命名空间/名字`） | 构建不出来的网关配置；代理继续用旧配置 |
| `mxwaf_controlplane_quota_used` | `kind`、`object_namespace` | 一个命名空间（`object_namespace` 为空时是整个控制面）占处理配额的量，生效与否都算：对象数（`routes` 是 HTTPRoute、GRPCRoute、TLSRoute、TCPRoute 四类合计）；`access_entries_total` 是全部网关持有的访问规则条数 |
| `mxwaf_controlplane_quota_limit` | `kind`、`object_namespace` | 该配额的上限；不限时没有这条序列 |
| `mxwaf_controlplane_quota_over` | `kind`、`object_namespace` | 被配额排除、不生效的对象数（状态写 `OverQuota`）；`access_entries_total` 是因各网关访问规则预算关掉（503）的路由数；不能服务的 Gateway 不计 |
| `mxwaf_controlplane_ipgroup_entries` | 无 | 缓存里全部 IP 组的条目数，生效与否都算；一个占满的命名空间 65536 条，对象约 4.6 MiB |
| `mxwaf_controlplane_cached_access_objects` | `kind`（`IPGroup`、`AccessPolicy`） | 缓存里的 IP 组与访问策略个数，生效与否都占内存 |
| `mxwaf_controlplane_definition_checks_skipped_total` | `reason`（`memory`） | 没跑的接口定义检查：容器内存上限减去控制面常驻与正在跑的检查后不够 128 MiB；该定义暂不检查，用到它的路由先不带上下文层 |
| `mxwaf_controlplane_defaults_errors_total` | `what`（`missing`、`read`、`parse`、`recreated`） | 安装级默认值读不到的次数：ConfigMap 不在（重跑 helm upgrade 会建回空的）、读取失败、内容无效；`recreated` 是被建回成空的、原来的设置丢了（审计日志里有）。读不到时沿用上次读到的值；从没读到过时所有网关都不更新（网关状态 `PlatformDefaults` 写明） |
| `mxwaf_controlplane_uninspected_routes` | `gateway` | 没有可用 WAF 配置、不检查放行的路由；用户设的 `Off` 不算 |
| `mxwaf_controlplane_degraded_routes` | `gateway` | 有策略没生效的路由，配回拒绝的设置可能已失效 |
| `mxwaf_controlplane_context_skipped_routes` | `gateway` | 控制面看到定义不可用而跳过上下文层的路由；只有代理读不到的不算，那种看模块的 `context-unavailable` |
| `mxwaf_controlplane_quota_evicted_routes` | `gateway`、`route_namespace` | 超过自己命名空间配额而让出的路由 |
| `mxwaf_controlplane_total_evicted_routes` | `gateway`、`route_namespace` | 配额内仍超网关总量而让出的路由；这可能是别的命名空间造成的 |
| `mxwaf_controlplane_rejected_routes` | `gateway` | 因 `context.onFailure: Reject` 回 503 的路由；模块在这些路由上关闭，没有模块计数 |
| `mxwaf_controlplane_events_enabled` | 无 | 1 开了决策事件，0 放行只有计数 |
| `mxwaf_waiting_room_hold_errors_total` | `what`（`read`、`write`、`conflict`、`size`、`parse`） | 读写「哪些路由已有等候室」的记录失败，这时用控制面内存里的快照顶上，不摘房间；`conflict` 是写入时记录已被改过（多半是自己上一次写入缓存还没跟上），会重试，不记日志，偶尔出现不是故障；ConfigMap 不存在只在变成不存在时记一次 `read` |

`gateway` 标签只取已认证证书、控制面自己的快照或本类 Gateway 对象的名字；删掉的网关，路由状态类指标（`mxwaf_controlplane_*_routes`）当场清理，其余序列留到控制面重启。

The control plane's metrics endpoint is opened with `--metrics-bind-address` and is off by default; in Helm it is `controlplane.metrics.enabled` (port 8443). It is served over HTTPS with the xDS server certificate (certificate and key in one directory; a renewed one is picked up), and only to a bearer token the API server accepts and that may `GET /metrics` (TokenReview and SubjectAccessReview; the control plane is given those two permissions only while metrics are on). It speaks TLS 1.3 and HTTP/1.1 only; an Authorization header over 8 KiB is refused outright, requests are rate-limited before authentication (5 a second, bursts of 20, at most 8 at once), and authentication uses an API client limited on its own, so random tokens cannot exhaust the control plane's own budget with the API server. Genuine scrapes almost always hit the caches (authentication one minute, allowed decisions five), so a revoked permission may still read for about five minutes. Tested on a local Kubernetes cluster: no token 401, a token without the permission 403, one with it 200, an oversized one 401; a TLS 1.2 client and a client not checking the CA cannot connect. A malformed token answers 500: the API server reports an error for it and controller-runtime answers every authentication error with 500; it is still refused, and logged once per request (under the rate limit above). A scraper needs a service account token bound to `<release>-controlplane-metrics-reader` (that role is the cluster-wide `GET /metrics`, which also reads the API server's and other components' metrics; a subject that already holds it can read without the binding), and must trust the xDS CA with `server_name` set to the host name in the xDS certificate (by default `<release>-controlplane.<namespace>.svc`, or `xds.controlplaneHost` when set), which discovery by pod or endpoints requires; do not turn certificate checks off. With `networkPolicy` enabled, and a network plugin that enforces NetworkPolicy, only pods in the `controlplane.metrics.scraperNamespace` namespace reach the port.

Besides controller-runtime's own reconciliation and work queue metrics:

| Metric | Labels | Meaning |
|---|---|---|
| `mxwaf_controlplane_ui_loaded` | none | Only with `--ui-dir`: 1 when the UI was read, 0 when its pages answer 503; nothing else is affected |
| `mxwaf_xds_connected_proxies` | `gateway` | Proxy streams open, by the gateway their certificate names |
| `mxwaf_xds_rejected_total` | `gateway`, `type` | Configuration a proxy refused (NACK); the proxy keeps its previous one |
| `mxwaf_challenge_key_rotation_steps_total` | `step` | Steps of the challenge key rotation taken (created, staged, switched, retired) |
| `mxwaf_challenge_key_rotation_failures_total` | | Failed checks of the challenge key Secret; the keys are left as they are |
| `mxwaf_challenge_key_rotation_last_success_timestamp_seconds` | | When the challenge key Secret was last checked without a problem; falling behind shows a stuck rotation |
| `mxwaf_xds_refused_requests_total` | none | Streams and requests refused because the certificate names no gateway, or not the one asked for |
| `mxwaf_xds_publishes_total` | `gateway`, `result` (`published`, `refused`) | Snapshots handed to the xDS server, put into effect or refused there |
| `mxwaf_config_refused_total` | `gateway` (`namespace/name`) | Gateway configurations that could not be built; the proxies keep the previous one |
| `mxwaf_controlplane_quota_used` | `kind`, `object_namespace` | What a namespace (with `object_namespace` empty, the whole control plane) holds of a processing quota, in effect or not: objects (`routes` HTTPRoutes, GRPCRoutes, TLSRoutes and TCPRoutes together), or for `access_entries_total` the access-list entries all gateways hold |
| `mxwaf_controlplane_quota_limit` | `kind`, `object_namespace` | The quota's limit; absent while it has none |
| `mxwaf_controlplane_quota_over` | `kind`, `object_namespace` | Objects the quota leaves out, not in effect (their status says `OverQuota`); for `access_entries_total`, routes closed (503) for their gateways' budgets; a Gateway that cannot be served is not counted |
| `mxwaf_controlplane_ipgroup_entries` | none | Entries of all IP groups the cache holds, in effect or not; a namespace at every bound holds 65,536, about 4.6 MiB of objects |
| `mxwaf_controlplane_cached_access_objects` | `kind` (`IPGroup`, `AccessPolicy`) | IP groups and access policies the cache holds; in effect or not, they take memory |
| `mxwaf_controlplane_definition_checks_skipped_total` | `reason` (`memory`) | Interface definition checks not run: the container's limit less what the control plane has in use (Go's live heap and non-heap memory) and the checks running left under 128 MiB; the definition is not checked yet, and routes naming it go without the context layer |
| `mxwaf_controlplane_defaults_errors_total` | `what` (`missing`, `read`, `parse`, `recreated`) | Times the installation's defaults could not be read: the ConfigMap gone (helm upgrade makes it again, empty), a failed read, content not valid; `recreated` is the ConfigMap made again empty over settings, which are lost (the audit log has them). What was read last stays; before any was read, no Gateway is updated (their `PlatformDefaults` condition says so) |
| `mxwaf_controlplane_uninspected_routes` | `gateway` | Routes served uninspected for want of a usable WAF configuration; `Off` set on purpose is not among them |
| `mxwaf_controlplane_degraded_routes` | `gateway` | Routes with a policy not applied; settings refusing what cannot be judged may be gone |
| `mxwaf_controlplane_context_skipped_routes` | `gateway` | Routes skipping the context layer because the control plane sees their definition unavailable; one only a proxy cannot read is not among them, see the module's `context-unavailable` |
| `mxwaf_controlplane_quota_evicted_routes` | `gateway`, `route_namespace` | Routes that gave way to their own namespace's quota |
| `mxwaf_controlplane_total_evicted_routes` | `gateway`, `route_namespace` | Routes that gave way to the gateway's total with namespaces within quota; this can come of other namespaces |
| `mxwaf_controlplane_rejected_routes` | `gateway` | Routes answering 503 under `context.onFailure: Reject`; the module is off on them and counts nothing |
| `mxwaf_controlplane_events_enabled` | none | 1 with decision events on, 0 when passes are counts only |
| `mxwaf_waiting_room_hold_errors_total` | `what` (`read`, `write`, `conflict`, `size`, `parse`) | Failures to read or write the record of which routes hold a waiting room; the control plane's own snapshot stands in and no room is taken away. `conflict` is a write over a record changed since (mostly this replica's own last write, not yet in the cache): tried again and not logged, and now and then is no fault. A missing ConfigMap counts one `read`, when it goes missing |

The `gateway` label only takes names from authenticated certificates, the control plane's own snapshots or Gateway objects of this class; for a deleted gateway the route state metrics (`mxwaf_controlplane_*_routes`) go at once, other series stay until the control plane restarts.

### 告警通知 / Alert notifications

| 指标 / Metric | 说明 / Meaning |
|---|---|
| `mxwaf_alerting_sent_total{channel_type,result}` | 发送尝试：sent、retrying（失败，会重试）、failed（放弃）。/ Tries at sending: sent, retrying (failed, to be tried again), failed (given up). |
| `mxwaf_alerting_dropped_total{channel_type,reason}` | 没发出就丢掉的消息：queue-full（渠道队列满，丢最旧的）。/ Messages dropped unsent: queue-full (the channel's queue was full, the oldest dropped). |
| `mxwaf_alerting_firing{category}` | 正在告警的条数，只在 leader 上非 0。/ Alerts firing, non-zero on the leader only. |
| `mxwaf_alerting_source_errors_total{category}` | 看某类失败的次数，这一类的告警保持原状。/ Looks at a category that failed; its alerts stay as they were. |
| `mxwaf_alerting_config_errors_total` | 读设置失败的次数，沿用上次读到的。/ Readings of the settings that failed; the last ones read stay. |
