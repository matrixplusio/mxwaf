# 告警通知 / Alert notifications

每一节先中文、后英文，内容一致。**已实现，单元测试覆盖；未在真实的钉钉、飞书、企业微信或邮件服务上验证**（只对自建的 HTTPS 接收端测过）。钉钉**未实现**：它的签名还没有对照官方文档核实，配置钉钉渠道会被拒绝（422）。

Each section is written in Chinese first, then English, with the same content. **Built and covered by unit tests; not verified against real DingTalk, Feishu, WeCom or mail services** (only against an HTTPS receiver of our own). DingTalk is **not built**: its signing has not yet been checked against its documentation, and a DingTalk channel is refused (422).

---

## 1. 是什么 / What it is

控制面自己看几类情况，出了问题就通知全局管理员配好的渠道：Webhook、飞书或 Lark 机器人、企业微信群机器人、邮件。只有 leader 副本发送。不新增依赖：HTTP、签名、SMTP 都用 Go 标准库。

另一条路是 chart 里的 Prometheus 规则（`alerts.enabled`）加上自己的 Alertmanager。两条路只开一条，都开会收到重复通知。内置通知器不执行 PromQL，它在进程里按同样的指标与时长判定其中最要紧的几条（第 3 节）。Alertmanager 没有钉钉、飞书的原生接收端，`wechat_configs` 对接的是企业微信的应用消息，不是群机器人。

The control plane looks at a few things itself, and when something is wrong tells the channels global administrators set: a webhook, a Feishu or Lark robot, a WeCom group robot, email. Only the leader replica sends. No dependency is added: HTTP, signing and SMTP use Go's standard library.

The other way is the chart's Prometheus rules (`alerts.enabled`) with an Alertmanager of your own. Use one or the other: with both you are told everything twice. The built-in notifier runs no PromQL; it judges the most important of those rules in the process, from the same metrics and for the same durations (section 3). Alertmanager has no DingTalk or Feishu receiver of its own, and its `wechat_configs` is WeCom's application messages, not a group robot.

## 2. 开启与部署 / Turning it on

- Helm `alerting.enabled`（默认关）。chart 总会建一个空 ConfigMap 和一个空 Secret（`<release>-controlplane-alerting`），卸载时保留；关着时什么都不发（测试发送也拒绝），但设置页照样能保存设置，可以先配好再开。
- `alerting.allowedHosts`：告警**只能**发往这些主机名（`host` 或 `*.domain`，不是 443 时带端口；邮件服务器写 `:465` 或 `:587`），不收地址。空则哪里都发不了。例：`open.feishu.cn`、`open.larksuite.com`、`qyapi.weixin.qq.com`。
- `alerting.allowedCIDRs`：私网告警网关所在的网段，默认空。回环、链路本地（含云元数据地址）、组播、未指定地址永远不放行，写了也拒绝启动。
- `alerting.proxy`：Webhook 走的 HTTPS 代理（`http(s)://host:port`）；不读环境变量里的代理。邮件不走代理。
- `alerting.consoleURL`：消息里附的控制台链接（https）。
- `alerting.caConfigMap`：本命名空间里一个 ConfigMap 的名字，其 `ca.crt` 是私有证书的告警网关的 CA，与系统根证书一起信任。**它对所有告警目标生效**，不只对自建网关：不要填做 TLS 解密的出口代理的 CA，否则代理能看到企业微信的 key、飞书的 token 与 SMTP 口令。
- 攻击突增与事件丢弃两类要读事件存储，需要管理接口与事件存储都开着；没有时设置页标明这两类不可用。

- Helm `alerting.enabled` (off by default). The chart always makes an empty ConfigMap and an empty Secret (`<release>-controlplane-alerting`), kept on uninstall; while it is off nothing is sent (tests are refused too), but the settings page still saves the settings, so they can be made before turning it on.
- `alerting.allowedHosts`: the **only** host names alerts may go to (`host` or `*.domain`, with the port when not 443; a mail server with `:465` or `:587`), never addresses. Empty allows none. E.g. `open.feishu.cn`, `open.larksuite.com`, `qyapi.weixin.qq.com`.
- `alerting.allowedCIDRs`: private ranges an alert gateway of your own is in, empty by default. Loopback, link-local (cloud metadata among it), multicast and the unspecified address are never allowed; a range taking them in stops the control plane at start.
- `alerting.proxy`: an HTTPS proxy for webhooks (`http(s)://host:port`); the environment's proxy variables are not read. Mail does not go through it.
- `alerting.consoleURL`: the console's address (https), linked from messages.
- `alerting.caConfigMap`: a ConfigMap of this namespace whose `ca.crt` is the CA of an alert gateway with a private certificate, trusted besides the system's roots. **It is trusted for every destination**, not only that gateway: do not give it the CA of an egress proxy that decrypts TLS, or the proxy sees WeCom keys, Feishu tokens and SMTP passwords.
- Attacks rising and events lost are read from the event store, and need both the management API and the event store; without them the settings page says these two cannot be looked at.

## 3. 看什么 / What is looked at

| 类别 / Category | 条件 / Condition | 时长 / For | 严重度 / Severity | 对应规则或指标 / Rule or metric |
|---|---|---|---|---|
| 网关异常 / Gateway trouble | 本控制面的 Gateway 没有 `Programmed=True`（没有地址、没有就绪的代理等） / a Gateway of this control plane not `Programmed=True` (no address, no ready proxy, …) | 2 分钟 / 2 min | 严重 / critical | Gateway 状态 / status |
| | 有路由不检查放行、少了策略要求的设置、按设置回 503 / routes served uninspected, on less than their policies ask, answering 503 as set | 5 分钟 / 5 min | 严重 / critical | `MxwafRoutesUninspected`、`MxwafRoutesDegraded`、`MxwafRoutesRefused` |
| | 5 分钟内代理拒收配置（NACK） / a proxy refused the configuration (NACK) within 5 min | — | 警告 / warning | `mxwaf_xds_rejected_total` |
| | 5 分钟内配置构建失败 / the configuration failed to build within 5 min | — | 严重 / critical | `mxwaf_config_refused_total` |
| 证书将到期 / Certificate expiry | 监听器引用的 TLS Secret、控制面自己的 xDS 与管理接口证书：剩余 ≤ 14 天警告，≤ 3 天或已过期严重（可调） / listener TLS Secrets, the control plane's own xDS and API certificates: ≤ 14 days left a warning, ≤ 3 or expired critical (adjustable) | — | 见左 / as said | 无 / none |
| 事件丢弃 / Events lost | 事件存储已满、将满、大小未知、连不上数据库、没有副本；网关边车丢了事件，每个网关一条（`/settings/event-output` 的代码） / the event store full, near full, its size unknown, not reaching its database, no replica; a sidecar dropped events, one alert a gateway (the codes of `/settings/event-output`) | 10 分钟 / 10 min | 见代码 / by code | `MxwafEventStoreFull` 等 / and others |
| 攻击突增 / Attacks rising | 最近 5 分钟拦截 ≥ 300 次，且 ≥ 前一小时每 5 分钟平均的 3 倍；全局与每个命名空间（最多看 200 个） / blocked in the last 5 min ≥ 300 and ≥ 3 times the hour before's 5-minute average; overall and per namespace (200 at most) | — | 警告 / warning | 无 / none |

- 「边车 10 分钟没上报」（`ship-silent`）**不告警**：边车只在有事件时发送，空闲的安装会整夜误报。
- 证书每 10 分钟读一次；攻击每分钟问一次事件存储；其余每 15 秒看一次。
- 看某一类时出错，这一类的告警**保持原状**，既不触发也不算恢复。
- 多副本时 NACK 计数只是 leader 那个副本的连接（指标是按副本的）。

- "No sidecar reported in 10 minutes" (`ship-silent`) is **not** alerted on: a sidecar sends only when it has events, so a quiet installation would alert all night.
- Certificates are read every 10 minutes; the event store is asked about attacks every minute; the rest is looked at every 15 seconds.
- When looking at a category fails, its alerts **stay as they were**, neither fired nor resolved.
- With several replicas, NACKs are counted on the leader's own streams only (the metric is per replica).

## 4. 去哪儿：出站的安全 / Where alerts go, safely

这是控制面唯一主动连向集群外、又不是 Kubernetes API 的地方，所以每次连接都经过同一道检查（`alerting.Guard`）：

- **谁能配**：只有管理全部命名空间的账号能改设置（会话 + CSRF，每次写入记审计）；令牌调用方回 403。**能去哪儿由安装方定**：`allowedHosts` 之外的主机一律拒绝，写入时拒（422）、发送时再查一次。
- **只许 https**；URL 不许带用户名口令、不许有 `#`；主机必须是小写主机名，不收地址。
- **检查实际连接的地址**（`net.Dialer.Control`）：解析出来的每个地址在连接那一刻判断，所以先解析成公网、后解析成内网的 DNS 重绑定也挡得住。拒绝回环、RFC 1918 私网、CGNAT `100.64/10`、链路本地（含 `169.254.169.254`）、阿里云与 Oracle 云在链路本地之外的元数据地址、`fd00:ec2::254`、ULA、组播、保留与文档网段、IPv4 映射/兼容的 IPv6、6to4、Teredo，NAT64 按里面的 IPv4 判。
- **不跟随重定向**：3xx 记为失败。整次请求 10 秒超时，应答只读前 64 KiB。证书照常校验，没有跳过的开关。TLS ≥ 1.2。
- **主机名按绝对域名解析**（拨号时补末尾点号），不走 Pod 的搜索域：否则 `open.feishu.cn` 会先被查成 `open.feishu.cn.svc.cluster.local`，拥有名为 `cn` 的命名空间的租户能截走。AuthPolicy 的 JWKS 与 OIDC 端点同样按绝对域名解析。
- **邮件**：465 一开始就 TLS；587 必须 STARTTLS，服务器不提供就不发，不会明文发；口令只在 TLS 之后发送；服务器的应答合计只读 64 KiB，超出即断开。收件人、发件人只收裸地址（`user@domain`），拒绝换行、逗号、尖括号，所以写不进别的邮件头。主题按 RFC 2047 编码，正文 UTF-8 纯文本 base64。
- 用了代理时，检查作用在代理的地址上（它也必须是公网或在 `allowedCIDRs` 里），目标主机仍按名字查白名单；目标最终解析到哪里由代理决定。

This is the control plane's only connection out of the cluster that is not the Kubernetes API, so every one goes through one check (`alerting.Guard`):

- **Who sets it**: only accounts administering every namespace change the settings (session and CSRF, every write audited); token callers get 403. **Where alerts may go is the installer's**: a host not in `allowedHosts` is refused, when written (422) and again when sending.
- **https only**; no user name or password in the URL, no `#`; the host must be a lower-case name, never an address.
- **The address connected to is checked** (`net.Dialer.Control`): each address a name resolves to is judged as it is connected to, so DNS rebinding (a public address when looked at, a private one a moment later) is caught too. Refused: loopback, RFC 1918 private ranges, CGNAT `100.64/10`, link-local (`169.254.169.254` among it), Alibaba's and Oracle's metadata addresses outside link-local, `fd00:ec2::254`, ULA, multicast, reserved and documentation ranges, IPv4-mapped and -compatible IPv6, 6to4, Teredo; NAT64 is judged by the IPv4 address in it.
- **No redirect is followed**: a 3xx is a failure. A request has 10 seconds in all, and only the first 64 KiB of an answer are read. Certificates are checked as usual, with no switch to skip it. TLS 1.2 or later.
- **Host names are looked up fully qualified** (a trailing dot when dialling), past the pod's search domains: otherwise `open.feishu.cn` would first be asked as `open.feishu.cn.svc.cluster.local`, which a tenant owning a namespace named `cn` could answer. AuthPolicies' JWKS and OIDC endpoints are looked up the same way.
- **Mail**: TLS from the start on 465; STARTTLS required on 587, and a server not offering it is not sent to, never in the clear; the password is sent only once TLS is up; at most 64 KiB of what the server says is read in all, past which the connection is dropped. Senders and recipients are bare addresses (`user@domain`) with no line break, comma or angle bracket, so none can make another header. The subject is RFC 2047 encoded, the body plain UTF-8 text in base64.
- Through a proxy, the check applies to the proxy's address (which must be public or in `allowedCIDRs` too), and the target host is still checked by name against the list; what the target resolves to is the proxy's business.

## 5. 密钥 / Secrets

- Webhook URL（常带令牌；企业微信的 key 就在查询串里）、签名密钥、SMTP 口令一律放 Secret `<release>-controlplane-alerting`，键为 `<渠道>.<字段>`（`url`、`signingKey`、`password`）。ConfigMap 只放渠道类型、名字、开关、规则。不新增 CRD。
- 管理接口**只写不读**：读回只说「已设置 / 未设置」和设置时间（记在 Secret 的注解里），URL 只显示 scheme 与主机。审计只记改了哪些键，不记值。发送记录与日志里的错误不含 URL。
- RBAC：控制面对这个 Secret 和 ConfigMap 只能按名字 update/patch，不能建；读权限沿用控制面原有的全集群 Secret 只读（读 TLS Secret 用），所以按名 Role 约束的是写，不是读。
- 写入顺序：先 ConfigMap 再 Secret，各按自己读到的版本。Secret 在中途被别人改了时回 409，说明设置已存、密钥没存；渠道在密钥到位前什么都不发。删掉的渠道，其密钥随写入删除；新出现的渠道、换了类型的渠道，只保留这次写入设的密钥，不会继承同一标识以前的 URL 或密钥。每个密钥记下写入时渠道的类型（Secret 注解），类型对不上的一律不用，所以只写成一半之后也不会用旧类型的 URL 发。

- Webhook URLs (often holding a token; a WeCom robot's key is its query), signing keys and SMTP passwords are in the Secret `<release>-controlplane-alerting`, keyed `<channel>.<field>` (`url`, `signingKey`, `password`). The ConfigMap holds the channels' types, names, switches and the rules. No CRD is added.
- The management API **writes them and never reads them back**: it says only whether each is set and when (kept in an annotation of the Secret), and a URL as its scheme and host. The audit names the keys changed, never a value. Errors in the history and the logs hold no URL.
- RBAC: the control plane may update and patch this Secret and this ConfigMap by name, and create neither; its reading is the cluster-wide read of Secrets it already had (for TLS Secrets), so the Role by name bounds writing, not reading.
- Writes go to the ConfigMap, then the Secret, each at the version read. When the Secret changed meanwhile, the answer is 409, saying the settings were stored and the secrets were not; a channel sends nothing until its secrets are there. A channel removed takes its secrets with it; a channel new to the settings, or of another type than it was, keeps only the secrets this write sets, never an earlier URL or key under the same id. Each secret records the type of the channel it was set for (an annotation of the Secret), and one recorded for another type is never used, so even after a write half done no old type's URL is sent to.

## 6. 合并、限速、重试 / Grouping, rate and retries

- 按类别合并，学 Alertmanager：新告警等 30 秒再发，期间的合成一条；之后同类有变化最多每 5 分钟发一次；一直没恢复的每 4 小时重发；恢复发一条「已恢复」。
- 一条消息超过 20 条告警时发摘要：平台的（控制面证书、控制面命名空间的网关、事件存储、全局攻击）逐条列在最前，最多 10 条；租户的按种类合成一行（如「12 个租户网关未就绪」），不会把平台的挤出去。平台的超过 10 条时写明另有多少条。
- 每个渠道每分钟最多 10 条（钉钉、企业微信 20、飞书 100 且每秒 5，留了余量）；排队最多 100 条，满了丢最旧的并计数。
- 网络错误、5xx、429、平台的限流码（飞书 11232）重试 3 次（10 秒、1 分钟、5 分钟，加 20% 以内的抖动）；4xx、签名错、白名单外不重试。企业微信发送接口的错误码官方页没有列，非 0 一律算失败、不重试。
- 消息文本：中英双语，每条写严重度、范围、摘要、指标名、开始时间。不带客户端地址、不带请求内容。

- Alerts are grouped by category, as Alertmanager does: a new one waits 30 seconds, and what comes meanwhile goes with it; after that a category is sent at most every 5 minutes while it changes; what does not recover is sent again every 4 hours; recovery is sent once.
- A message of more than 20 alerts is a digest: the platform's (the control plane's certificates, its namespace's gateways, the event store, attacks overall) listed first one by one, at most 10; the tenants' folded into one line a kind ("12 tenant gateways not Programmed"), never pushing the platform's out. Past 10 of the platform's, the digest says how many more there are.
- Each channel is sent at most 10 messages a minute (DingTalk and WeCom allow 20, Feishu 100 and 5 a second: room is left); at most 100 wait, and past that the oldest is dropped and counted.
- Network errors, 5xx, 429 and the platform's rate-limit code (Feishu's 11232) are tried again 3 times (10 s, 1 min, 5 min, with up to 20% jitter); 4xx, a bad signature or a host off the list are not. WeCom's send interface lists no error codes on its page, so anything but 0 is a failure, not tried again.
- A message is Chinese and English text: each alert's severity, scope, summary, metric and start time. No client address and no request content.

## 7. 渠道的报文 / What each channel is sent

- **Webhook**：POST JSON `{"version":"1","source":"mxwaf","category","status":"firing|resolved|test","test","digest","time","firing","resolved","omitted","alerts":[{"category","scope","severity","status","summary","metric","since","resolvedAt"}],"text","console"}`。设了签名密钥时带 `X-Mxwaf-Timestamp`（Unix 秒）与 `X-Mxwaf-Signature: v1=<hex>`，值为以密钥为 key、对「时间戳 + `.` + 正文」的 HMAC-SHA256；接收方应校验并拒绝过旧的时间戳。2xx 为成功。
- **飞书 / Lark**（`open.feishu.cn` / `open.larksuite.com` 的 `/open-apis/bot/v2/hook/<token>`）：`msg_type: text`。开了签名校验时正文顶层带 `timestamp`（秒，字符串）与 `sign`：以「时间戳 + `\n` + 密钥」为 HMAC-SHA256 的 key、对空消息签名，再 Base64。文本截到 18 KiB（正文上限 20 KB），`<`、`>` 换成全角，免得被当成 `<at>` 提及。`code: 0` 为成功。
- **企业微信群机器人**（`qyapi.weixin.qq.com/cgi-bin/webhook/send?key=…`）：`msgtype: text`，内容按字节截到 2048，不切断 UTF-8 字符。没有签名，key 就是凭据。`errcode: 0` 为成功。
- **邮件**：见第 4 节。

- **Webhook**: POST JSON `{"version":"1","source":"mxwaf","category","status":"firing|resolved|test","test","digest","time","firing","resolved","omitted","alerts":[{"category","scope","severity","status","summary","metric","since","resolvedAt"}],"text","console"}`. With a signing key it carries `X-Mxwaf-Timestamp` (Unix seconds) and `X-Mxwaf-Signature: v1=<hex>`, the HMAC-SHA256, keyed with the signing key, of the timestamp, a `.` and the body; a receiver should check it and refuse old timestamps. 2xx is success.
- **Feishu / Lark** (`/open-apis/bot/v2/hook/<token>` on `open.feishu.cn` / `open.larksuite.com`): `msg_type: text`. With signature checking on, the body's top level carries `timestamp` (seconds, a string) and `sign`: "timestamp + `\n` + secret" as the HMAC-SHA256 key over an empty message, in base64. The text is cut to 18 KiB (the body may be 20 KB), `<` and `>` replaced with their full-width forms so that none is taken for an `<at>` mention. `code: 0` is success.
- **WeCom group robot** (`qyapi.weixin.qq.com/cgi-bin/webhook/send?key=…`): `msgtype: text`, the content cut to 2048 bytes without splitting a UTF-8 character. No signing: the key is the credential. `errcode: 0` is success.
- **Email**: see section 4.

## 8. 管理接口 / Management API

| | |
|---|---|
| `GET /settings/alerting` | 设置、各密钥是否已设置、URL 的主机、版本、白名单、可用的类型与不可用的类别。读：同审计日志，admin 角色的账号与有集群级 update 权限的令牌；只读账号不能读（收件人与 SMTP 用户名是个人信息）。/ The settings, whether each secret is set, URLs' hosts, versions, the allow-list, the types sent and the categories not looked at. Read as the audit log is: accounts of the admin role, and tokens that may update cluster-wide; read-only accounts may not (recipients and SMTP user names are personal data). |
| `PUT /settings/alerting` | 全部设置 + 要改的密钥（空串清除）+ 两个版本。全局管理员账号。/ All the settings, the secrets to change (empty clears), both versions. Global administrator accounts. |
| `POST /settings/alerting/test` | `{"channel":"…"}`：给一个已保存的渠道发测试消息，每个渠道 10 秒一次，记审计；`alerting.enabled` 关着时回 409。全局管理员账号。/ A test message to one stored channel, once every 10 seconds a channel, audited; 409 while `alerting.enabled` is off. Global administrator accounts. |
| `GET /settings/alerting/history` | 本副本最近 200 次发送（内存，重启清空），`sending` 说明本副本是不是发送的那个。读权限同上。/ This replica's last 200 deliveries (in memory, gone at a restart); `sending` says whether this replica is the one sending. Read as above. |

## 9. 指标 / Metrics

`mxwaf_alerting_sent_total{channel_type,result}`（sent、retrying、failed）、`mxwaf_alerting_dropped_total{channel_type,reason}`（queue-full）、`mxwaf_alerting_firing{category}`（只在 leader 上非 0）、`mxwaf_alerting_source_errors_total{category}`、`mxwaf_alerting_config_errors_total`。

## 10. 局限 / Limitations

- 只有平台级通知：租户不能配自己的渠道，也看不到告警记录。
- 状态在 leader 的内存里：切主后新 leader 从头判定，可能对仍在告警的重发一次、漏掉切主期间的「已恢复」；发送记录在重启后清空。
- 合并与限速下被丢掉的条数只计数、写进摘要，不会全部送达。
- 网关侧 `would-block` 的事件丢失只在网关指标里，内置通知器看不到（Prometheus 规则 `MxwafEventsLost` 看得到）。
- 钉钉未实现。没有短信、电话、PagerDuty；没有定时静默，只有渠道与规则开关。

- Platform-wide only: tenants cannot set channels of their own, nor see the alerts.
- State is in the leader's memory: after a change of leader the new one judges from scratch, and may send again what is still firing and miss a recovery during the change; the history is gone at a restart.
- What grouping and rate limits drop is only counted and said in digests; not everything reaches the channel.
- Events lost on the gateway's side (`would-block`) are only in the gateway's metrics, which the notifier does not see (the Prometheus rule `MxwafEventsLost` does).
- DingTalk is not built. No SMS, phone or PagerDuty; no scheduled silences, only the channels' and rules' switches.
