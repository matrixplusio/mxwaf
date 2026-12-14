# 人机验证 / The challenge

每一节先中文、后英文，内容一致。没有实际验证过的内容标为「未验证」。状态：挑战服务与控制面部分（挑战路由、Helm）已实现，默认关；模块校验令牌已实现，与挑战服务的联调未验证；模块一侧见 [behavior.md](behavior.md) 第 7 节。

Each section is written in Chinese first, then English, with the same content. Anything that has not actually been verified is marked "unverified". Status: the challenge service and the control plane's part (the routes, Helm) are built, off by default; the module checks passes, and testing the two together is unverified; the module's side is in section 7 of [behavior.md](behavior.md).

---

## 1. 它做什么 / What it does

行为层判定某个来源「要先验证」时，客户端要付出一次计算成本，换一个短期的通行令牌，之后的请求带着它即可通过行为层的这一要求。它只证明「这个客户端在有效期内做过一次工作量证明」，不是身份，也**不放过规则与语义层的拦截**。

不接第三方验证码服务（数据外传、可用性依赖、许可证）。不做图片识别类的挑战，所以不依赖视觉；但不执行 JavaScript 的浏览器无法通过，这类路由不应配验证动作。设备认证（Play Integrity、App Attest）以后再做。

When the behaviour layer decides that a source must prove itself first, the client spends a little computation for a short-lived pass, and requests carrying it satisfy that requirement. A pass proves only that this client did one proof of work within its lifetime; it is not an identity and **does not get past the rules or the semantic layer**.

No third-party challenge service is used (data leaving the deployment, an availability dependency, licences). There are no image puzzles, so nothing depends on sight; a browser that does not run JavaScript cannot pass, so such routes should not use the challenge action. Device attestation (Play Integrity, App Attest) is for later.

---

## 2. 组件 / Parts

| 组件 / Part | 谁做 / Owner | 说明 / Notes |
|---|---|---|
| 判定何时要求验证、校验令牌 / Deciding when to challenge, checking passes | WAF 模块 / WAF module | behavior.md 第 7 节 / section 7 |
| 挑战服务 `mxwaf-challenge` / The challenge service | 控制面仓库 / Control plane repository | 签发挑战、校验答案、签发令牌、提供挑战页；无状态，可多副本 / Issues challenges, checks answers, issues passes, serves the page; stateless, any number of replicas |
| `/.mxwaf/challenge/*` 路由 / Routes | 控制面 / Control plane | 网关有路由能要求令牌时，在每个虚拟主机上自动生成 / Generated on every virtual host of a gateway with a route that can demand a pass |
| 签名密钥 / Signing keys | 控制面 / Control plane | 生成、轮换，存 Secret，挂成文件 / Made, rotated, kept in a Secret mounted as a file |

---

## 3. 流程 / Flow

1. 模块要求验证：浏览器导航（GET/HEAD）收到 302 到 `/.mxwaf/challenge?r=<原 path+query>`；其它请求收到 429 与 `Mxwaf-Challenge: /.mxwaf/challenge/new`（behavior.md 第 7 节）。
2. 浏览器打开挑战页（静态页，同源脚本）。原生客户端直接走第 3 步。
3. `GET /.mxwaf/challenge/new` → `{"challenge": "...", "difficulty": 18, "expires": <秒>}`。挑战是签名的：随机 128 位、签发时间、宿主名、客户端网络、难度。
4. 客户端找一个 `nonce`，使 `SHA-256(challenge || ":" || nonce)` 的前 `difficulty` 位为 0。浏览器在 Web Worker 里用 Web Crypto；原生客户端用平台库。
5. `POST /.mxwaf/challenge/verify`，JSON `{"challenge": "...", "nonce": "..."}`。服务校验签名、未过期（2 分钟）、宿主名与客户端网络与本次请求一致、答案正确、同一副本内没用过。
6. 通过后签发令牌：浏览器得到 Cookie（HTTPS 下 `__Host-mxwaf-pass`，HTTP 下 `mxwaf-pass`；都是 `HttpOnly`、`SameSite=Lax`、`Path=/`，HTTPS 下加 `Secure`）并被重定向回原地址；原生客户端在 JSON 里拿到令牌，之后放在 `Mxwaf-Pass` 请求头里。

1. The module asks for a challenge: a browser navigation (GET/HEAD) gets a 302 to `/.mxwaf/challenge?r=<original path and query>`; any other request gets a 429 with `Mxwaf-Challenge: /.mxwaf/challenge/new` (behavior.md, section 7).
2. A browser opens the challenge page (a static page with same-origin scripts). A native client goes straight to step 3.
3. `GET /.mxwaf/challenge/new` → `{"challenge": "...", "difficulty": 18, "expires": <seconds>}`. The challenge is signed: 128 random bits, the time of issue, the host name, the client network and the difficulty.
4. The client finds a `nonce` such that `SHA-256(challenge || ":" || nonce)` starts with `difficulty` zero bits: browsers in a Web Worker with Web Crypto, native clients with the platform's library.
5. `POST /.mxwaf/challenge/verify` with JSON `{"challenge": "...", "nonce": "..."}`. The service checks the signature, that it has not expired (2 minutes), that the host name and client network match this request, that the answer is right, and that this replica has not seen it used.
6. It then issues a pass: a browser gets a cookie (`__Host-mxwaf-pass` over HTTPS, `mxwaf-pass` over HTTP; `HttpOnly`, `SameSite=Lax`, `Path=/`, and `Secure` over HTTPS) and is redirected back; a native client gets the pass in JSON and sends it in the `Mxwaf-Pass` request header from then on.

---

## 4. 令牌 / The pass

`v1.<kid>.<base64url(payload)>.<base64url(mac)>`，整个不超过 512 字节。

- payload 是 base64url 编码的 JSON，恰好五个字段：`{"v":1,"iat":<秒>,"exp":<秒>,"host":"<宿主名>","net":"<网络>/<前缀长度>"}`。多字段、少字段、重复字段、类型不对都拒收。
- `host`：小写、去掉端口。`net`：客户端地址按 IPv4 /24、IPv6 /48 归组；IPv4 映射的 IPv6 地址与 NAT64（`64:ff9b::/96`）地址先还原成 IPv4。
- `mac` = HMAC-SHA256(key[kid], `"v1." + kid + "." + base64url(payload)`)。模块先验 MAC（常量时间比较）再解析 payload。
- 有效期：挑战服务签 30 分钟；模块拒收 `exp − iat` 超过 `challenge_max_lifetime`（默认 3600 秒）的令牌；时钟偏差：`exp` 过后允许 30 秒，`iat` 比模块时间超前 30 秒以上拒收。
- 绑定到宿主名与客户端网络：换宿主名或换网络（包括运营商 NAT 换了出口）令牌失效，要重新验证。

选 HMAC 而不是签名算法：每个受保护的请求都要校验，HMAC 约 1 微秒、Ed25519 约 50 微秒（数字来自公开基准，本项目未测，未验证）。代价是网关持有的密钥也能签令牌；网关被攻破时，这已不是主要问题。

`v1.<kid>.<base64url(payload)>.<base64url(mac)>`, at most 512 bytes in all.

- The payload is base64url-encoded JSON with exactly five fields: `{"v":1,"iat":<seconds>,"exp":<seconds>,"host":"<host name>","net":"<network>/<prefix length>"}`. More, fewer, repeated or mistyped fields are refused.
- `host` is in lower case without a port. `net` groups the client address by IPv4 /24 and IPv6 /48; IPv4-mapped and NAT64 (`64:ff9b::/96`) addresses are taken as IPv4 first.
- `mac` = HMAC-SHA256(key[kid], `"v1." + kid + "." + base64url(payload)`). The module checks the MAC (in constant time) before it parses the payload.
- Lifetime: the service issues 30 minutes; the module refuses a pass whose `exp − iat` exceeds `challenge_max_lifetime` (3600 seconds by default). Clock skew: 30 seconds after `exp` are allowed, and an `iat` more than 30 seconds ahead of the module's clock is refused.
- A pass is bound to the host name and client network: another host name or another network (a carrier NAT changing its exit included) needs a new challenge.

HMAC rather than a signature: every protected request checks a pass, and HMAC takes about 1 µs against about 50 µs for Ed25519 (figures from public benchmarks, not measured here; unverified). The cost is that a gateway's key can also issue passes; once a gateway is compromised, that is no longer the main concern.

---

## 5. 密钥 / Keys

- 32 字节，来自密码学安全的随机源；同时有效两把（当前一把与上一把），按 `kid` 选用；文件每行 `kid base64url(32 字节)`，最多两行。挑战服务用第一行签发；校验挑战时两把都认，所以轮换不会打断正在进行的验证。
- **默认由控制面创建并轮换**（`challenge.rotation.enabled`，默认开，每 24 小时；`--challenge-key-secret`、`--challenge-key-rotation`，不短于 2 小时）。只有 leader 做，分三步：新钥加为第二行 → 5 分钟后（够 kubelet 同步挂载的 Secret、读的一方重读）换到第一行开始签发 → 再过 1 小时 5 分钟（模块接受的令牌最长寿命加时钟偏差）删掉旧钥。进度记在 Secret 的注解里，副本换了 leader 也能接着走；更新带 resourceVersion，冲突就等下一次检查；写入前先按读的一方的规则自检。Secret 由 Helm 建成**空的**（不带数据、卸载时保留），控制面填进第一把钥再轮换：清单里没有密钥，Helm 和 GitOps 工具都不会把旧钥写回去；控制面也就只要读、改这一个 Secret 的权限，**不要创建 Secret 的权限**（有了它，拿到控制面身份的人就能建出 ServiceAccount 令牌 Secret 再读出来，得到不会过期的令牌）。Secret 不存在时控制面只报错，不去建。里面的内容不是合法的密钥文件、或注解对不上时，控制面不动它，记错误日志并计入 `mxwaf_challenge_key_rotation_failures_total`；`mxwaf_challenge_key_rotation_last_success_timestamp_seconds` 停住不走就说明轮换卡住了，恢复办法是把 Secret 清成空的（删掉数据和两个注解），控制面会重新填一把钥（已签的令牌随之失效，用户重新验证）。注解里还记着控制面所写文件的 SHA-256：不是这里生成的、或之后被换过的合法密钥文件（手工放的、helm rollback 写回的），都按接管处理，立即开始轮换，因为里面的钥可能有别人知道：一行的最多再签发约 5 分钟、再被接受约 65 分钟；两行的第二把在约 65 分钟后删除，第一把紧接着被换掉，最多签发约 70 分钟、再被接受约 65 分钟。这个指纹防的是误改和回滚，防不了能写这个 Secret 的人（他可以连注解一起改），那种情况密钥本来就算泄露了。记录的时间比现在晚 10 分钟以上时按错误处理，不会让轮换悄悄停住。数据被清空时（不管注解是什么）重新填一把钥。
- 余量：旧钥在切换后 65 分钟删除；令牌最长 60 分钟、模块允许 30 秒时钟偏差，剩下约 4.5 分钟要同时盖住 leader 的时钟偏快和切换传到每个签发副本的时间。kubelet 卡住或 leader 时钟快得多时，旧钥签的令牌会提前被拒，用户重新验证（只会多拦）。一轮实际约 25 小时 10 分钟（从删掉旧钥起算 24 小时）。5 分钟的传播时间只对 kubelet 挂载的文件成立，网关侧分发方式定了以后要重新核实。
- 升级与回滚跨过开/关轮换时，密钥会被替换一次，已签的令牌失效、用户重新验证：开轮换的版本清单里没有密钥，Helm 会删掉旧版本写进去的数据，控制面随即填一把新钥；`helm rollback` 到不带轮换的版本会把那个版本的旧钥写回去（它也一直留在 Helm 的版本历史里），之后不再轮换；再升级回带轮换的版本时，控制面靠指纹认出这是外来的钥并立即轮换掉。所以回滚到不带轮换的版本后，应当手工轮换一次。
- 关掉轮换时：`challenge.keySecret` 指向自己建的 Secret，或留空由 Helm 在安装时生成一次、跨升级保留。用 `helm template` 渲染的部署方式（例如 Argo CD）读不到已有的 Secret，每次渲染都会换一把，所以这类部署要么开轮换，要么自己建 Secret。手工轮换照上面的三步做。
- Secret 以文件挂进挑战服务的容器，也挂进 chart 自己部署的网关（同一命名空间）；控制面何时把它写进模块配置见 [behavior.md](behavior.md) 第 12 节。其它命名空间里另行部署的网关挂不到它，分发方式另定。

- 32 bytes from a cryptographically secure source; two are valid at a time (the current one and the one before), chosen by `kid`; one `kid base64url(32 bytes)` per line, at most two lines. The service issues with the first line and accepts challenges under either, so a rotation does not break a challenge in progress.
- **By default the control plane creates and rotates them** (`challenge.rotation.enabled`, on by default, every 24 hours; `--challenge-key-secret`, `--challenge-key-rotation`, at least 2 hours). The leader alone does it, in three steps: the new key is added as the second line → 5 minutes later (enough for the kubelet to sync the mounted Secret and its readers to reread it) it moves to the first line and signs → 1 hour 5 minutes later (the longest pass the module accepts, plus clock skew) the old key is removed. Progress is kept in the Secret's annotations, so a new leader carries on; updates carry the resourceVersion, and a conflict waits for the next check; what is written is first checked as its readers check it. Helm creates the Secret **empty** (no data, kept on uninstall) and the control plane puts the first key in and rotates it: with no key in the manifests, neither Helm nor a GitOps tool ever writes an old one back, and the control plane needs only to read and change that one Secret, **not to create Secrets** (with that, whoever had its identity could create a service account token Secret and read it, a token that never expires). A missing Secret is reported, never created. A Secret that does not hold a valid key file, or whose annotations do not fit, is left alone, logged as an error and counted in `mxwaf_challenge_key_rotation_failures_total`; `mxwaf_challenge_key_rotation_last_success_timestamp_seconds` falling behind shows a stuck rotation, recovered by emptying the Secret (removing its data and both annotations), which the control plane fills with a new key (passes already issued stop working and users solve a challenge again). The annotations also hold the SHA-256 of the key file the control plane wrote: a valid key file not made here, or changed since (put in by hand, written back by a helm rollback), is taken over and a rotation starts at once, since someone else may know its keys: with one line it signs for about 5 more minutes and is accepted for about 65 more; with two, the second is removed after about 65 minutes and the first replaced right after, signing for about 70 minutes at most and accepted for about 65 more. The digest guards against mistakes and rollbacks, not against whoever can write the Secret (who can change the annotations too), in which case the keys are leaked anyway. A recorded time more than 10 minutes ahead is an error rather than a rotation that silently waits. A Secret whose data was emptied (whatever its annotations) gets a new key.
- Margins: the old key is removed 65 minutes after the switch; passes live at most 60 minutes and the module allows 30 seconds of clock skew, leaving about 4.5 minutes to cover both a leader whose clock runs ahead and the switch reaching every issuing replica. With a stuck kubelet or a leader's clock far ahead, passes signed with the old key are refused early and users solve a challenge again (more refused, never more let through). A round takes about 25 hours 10 minutes (24 hours from the old key's removal). The 5 minutes of propagation hold for files the kubelet mounts; once the gateways' distribution is decided they must be checked again.
- Upgrades and rollbacks between releases with and without rotation replace the keys once, and passes issued stop working (users solve a challenge again): a release with rotation has no key in its manifests, so Helm removes the data an earlier release wrote and the control plane fills in a new key; `helm rollback` to a release without rotation writes that release's old key back (which also stays in Helm's release history), and nothing rotates it; upgrading to rotation again, the control plane recognises the key as foreign by its digest and rotates it away at once. After rolling back to a release without rotation, rotate the key by hand once.
- With rotation off: `challenge.keySecret` names a Secret of one's own, or, empty, Helm makes one at install and keeps it across upgrades. Deployments rendered with `helm template` (Argo CD, for example) cannot see the existing Secret and would get a new key on every render, so they either keep rotation on or create the Secret themselves. Rotating by hand follows the three steps above.
- The Secret is mounted as a file into the challenge service's container, and into the gateway the chart deploys (same namespace); when the control plane names it in the module's configuration is in section 12 of [behavior.md](behavior.md). Gateways deployed elsewhere, in other namespaces, cannot mount it; how to distribute it to them is still to be decided.

---

## 6. 路由 / Routes

`/.mxwaf/` 是保留前缀：控制面在每个虚拟主机上生成指向挑战服务的 `/.mxwaf/challenge/*` 路由，排在该主机所有路由之前；只在网关有验证密钥、且至少一条开着模块的路由打开了行为层时生成（看不懂的配置按「能」算），否则没有路由会要求令牌，路由与集群都不生成。后端自己的 `/.mxwaf/` 路径会被占用。这些路由照样过 WAF 规则检查，但不触发行为层的验证要求（否则会循环）；也不带访问名单：配了 IP 允许名单的宿主名，名单外的人也能打开挑战页，但拿到的令牌过不了真实路由上的名单。

`/.mxwaf/` is a reserved prefix: the control plane generates `/.mxwaf/challenge/*` routes to the challenge service on every virtual host, ahead of all of that host's routes; only where the gateway has challenge keys and at least one route with the module on has the behaviour layer on (a configuration that cannot be read counts as one that does), since otherwise no route demands a pass, and neither the routes nor the cluster are generated. A backend's own `/.mxwaf/` paths are taken over. The routes still go through the WAF rules but never raise the behaviour layer's challenge (it would loop). Nor do they carry the access lists: on a host with an allow list, others can open the challenge page too, but the pass they get does not take them past the list on the real routes.

---

## 7. 安全 / Security

- **重放**：挑战 2 分钟过期，同一副本内只能用一次；多副本时最多每个副本各用一次，成本仍是一次工作量证明，接受。已用记录每副本最多 10 万条，满了丢最早的一条而不是拒收新答案（否则填满它就能把所有真实用户挡在外面）；被丢的那条在过期前可以再用一次，与跨副本重放同等。比当前配置难度低的挑战拒收。令牌在有效期内可以反复用（它是通行证），靠宿主名、客户端网络与有效期限制。
- **不信任客户端**：难度、过期时间、绑定都来自签名内的数据；客户端提交的只有 `nonce`。
- **开放重定向**：`r` 只接受以单个 `/` 开头的相对路径（不接受 `//`、`/\`、协议、控制字符），超过 2048 字节的丢弃，回到 `/`。
- **XSS**：挑战页是静态文件；`r` 只在服务端校验后写进 `data-` 属性（HTML 编码）；`Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`。
- **CSRF**：`verify` 只接受 `POST` 与 `application/json`，并检查 `Sec-Fetch-Site`（有时须为 `same-origin`）或 `Origin`（有时须与宿主名一致）；它只签发通行 Cookie，不改动任何状态。
- **资源**：每个副本分别限速：按客户端网络，`new` 每秒 10 次、突发 40，`verify` 每秒 5 次、突发 20；同一网络里再按单个地址每秒 2 次、突发 8（先查地址，被拒的请求不占网络的份额）。限速表每张最多 5 万条，满了丢最久没用的一条，不扫描、不拒绝新网络。页面收到 429 按 `Retry-After` 退避重试，100 秒内没完成就提示刷新。难度 8–24（Helm 渲染时就校验）；校验是一次 SHA-256 加一次 HMAC，成本固定；请求体不超过 1 KiB；宿主名超过 200 字节的请求拒收（否则挑战与令牌超出 512 字节）；令牌有效期最长 1 小时（模块默认上限）。
- **工作量证明的分量**：难度 18 约 2^18 次 SHA-256，原生代码不到 0.1 秒；一张令牌覆盖整个 /24（IPv6 /48）、有效 30 分钟。所以它对写好的机器人几乎没有成本，作用主要是挡掉不执行脚本的客户端，并让大规模刷令牌有可见的算力成本。
- **地址**：控制面在挑战服务的路由上加请求头 `x-mxwaf-client-address`，值为 Envoy 处理完可信跳数后的下游地址（`%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%`），覆盖客户端自己带的同名头；这与模块读的下游地址同一来源。挑战服务只信这个头，不读 `X-Forwarded-For`，所以只应经网关访问。**网关与服务之间是双向 TLS**（`challenge.tls.enabled`，默认开）：网关出示自己的 xDS 客户端证书，服务只认 xDS CA 签发、带 client auth 用途的证书；服务的证书也由 xDS CA 签发，只带 server auth 用途，网关只认写着服务主机名的那张（信任来自网关 bootstrap 旁边一份只含 CA、不带任何名字的文件 `xds-trust.json`，名字匹配写在挑战集群自己的配置里：和控制面的名字放在一起，两者就能互相冒充）。两边都只认 EKU 里明写 client auth 的证书：Go 默认把没有 EKU、或 EKU 为 any 的证书也当客户端证书，这里显式收紧，所以 server auth 证书、没写用途的证书都冒充不了网关（控制面的 xDS 和挑战服务都有测试）；挑战服务启动和重载时还检查自己的证书：EKU 必须恰好是 server auth、不是 CA、名字里不能有通配符，自备的 `challenge.tls.secret` 不合格就起不来。名字匹配用整串锚定的正则而不是 exact（名字先转小写）：exact 匹配会把证书里的通配符展开，`*.mxwaf.svc` 一张证书就能同时冒充控制面和挑战服务。正则长度不是问题：131 个字符的主机名在 Envoy 1.39.4 上 `--mode validate` 通过。挑战服务还要求自己的证书恰好只带自己的名字（`--server-name`），Helm 不允许控制面主机名与挑战服务同名。在 Envoy 1.39.4 上实测过：网关经 mTLS 正常、不带证书直连被拒、服务换成写着控制面名字的证书时网关拒连（503）。证书续期两边都自动接上（网关靠监视目录，服务每 10 秒检查一次）。网络策略仍在，作为第二道。关掉 TLS 时只剩网络策略：它按 pod 标签放行网关，标签由建 pod 的人自己写，能建 pod 的人就能直连服务、自报任意地址。健康检查在单独的明文端口 8081（`/healthz` 存活、`/readyz` 有钥才就绪），另有 `/metrics`，只有计数（页面外观文件每次变化的读取结果 `mxwaf_challenge_appearance_reloads_total{result}`），不答别的路径；网络策略下由 `challenge.metrics.from` 列出的抓取方才能访问这个端口，与事件存储同一做法。页面外观从挂载的 ConfigMap 每 10 秒按内容整份重读（kubelet 换符号链接更新，不看时间或 inode），每次变化与失败都写日志。
- **日志**：不记令牌、挑战原文与 `nonce`，只记 `kid`、结果与客户端网络。
- **转发的头**：挑战路由去掉 `Cookie`、`Authorization`、`Proxy-Authorization` 再转给服务（WAF 照样看得到），服务用不到站点的凭据，集群内又是明文。在 Envoy 1.39.4 上实测过：带这三个头的请求，服务收到时已经没有了。
- **页面脚本**：SHA-256 用页面自带的实现，不用 `crypto.subtle`（它只在 HTTPS 下有，HTTP 站点会永远算不出）；与服务端的结果用 2000 条随机输入比对过，并经 Envoy 实测：页面脚本算出的答案，服务验证通过。
- **通行 Cookie 名按 `X-Forwarded-Proto` 选**：入口前的负载均衡卸载了 TLS 却不写这个头时，HTTPS 站点拿到的是不带 `Secure` 的 `mxwaf-pass`；只影响客户端自己，且有网络绑定，接受。
- **保留路径**：租户自己写的 `/.mxwaf/challenge` 路由会被挑战路由盖住，路由状态里现在没有提示。

- **Replay**: a challenge expires after 2 minutes and is accepted once per replica; with several replicas it may be used once on each, which still costs one proof of work each time and is accepted. The record of used challenges holds at most 100,000 per replica; when full, the oldest is forgotten rather than new answers refused (otherwise filling it would lock every real client out); the forgotten one may be used once more before it expires, as on another replica. A challenge easier than the configured difficulty is refused. A pass may be used repeatedly within its lifetime (it is a pass), bounded by the host name, the client network and the lifetime.
- **The client is not trusted**: the difficulty, the expiry and the binding come from signed data; the client submits only the `nonce`.
- **Open redirects**: `r` is accepted only as a relative path starting with a single `/` (not `//`, `/\`, a scheme or control characters), and anything over 2048 bytes is dropped for `/`.
- **XSS**: the page is a static file; `r` reaches it only after the server checked it, HTML-encoded in a `data-` attribute; `Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`.
- **CSRF**: `verify` takes only `POST` with `application/json` and checks `Sec-Fetch-Site` (`same-origin` when present) or `Origin` (the host's own when present); it only issues the pass cookie and changes no state.
- **Resources**: limits are per replica: per client network, `new` 10 a second with bursts of 40 and `verify` 5 a second with bursts of 20; within a network, per address, 2 a second with bursts of 8 (the address is checked first, so a request refused there takes nothing from the network's share). Each limiter table holds at most 50,000 entries and forgets the one used longest ago when full, without scanning and without refusing new networks. The page backs off on 429 as `Retry-After` says, and asks for a reload when not done within 100 seconds. Difficulty is 8 to 24 (checked when Helm renders); a check is one SHA-256 and one HMAC, a fixed cost; bodies are at most 1 KiB; host names over 200 bytes are refused (the challenge and pass would exceed 512 bytes); a pass lives at most 1 hour (the module's default limit).
- **What the proof of work weighs**: difficulty 18 is about 2^18 SHA-256 operations, under 0.1 s in native code; one pass covers a whole /24 (IPv6 /48) for 30 minutes. So it costs a purpose-built bot next to nothing; it mainly keeps out clients that run no script and gives mass pass harvesting a visible cost in computation.
- **Addresses**: the control plane adds the request header `x-mxwaf-client-address` on the challenge service's routes, set to the downstream address after Envoy's trusted-hop handling (`%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%`) and overwriting one the client sent; it is the same source as the downstream address the module reads. The service trusts only that header and never `X-Forwarded-For`, so it must be reached only through the gateway. **Gateway and service talk mutual TLS** (`challenge.tls.enabled`, on by default): the gateway presents its xDS client certificate and the service accepts only certificates from the xDS CA with the client-auth usage; the service's certificate is from the xDS CA too, with the server-auth usage only, and the gateway accepts only one naming the service (trust comes from a file beside the gateway's bootstrap, `xds-trust.json`, holding the CA without any name; the name is matched in the challenge cluster itself: put together with the control plane's, either could pass for the other). Both sides accept only certificates whose extended key usage says client auth: Go by default also takes one without extended key usages, or with "any", for a client certificate, which is tightened here, so neither a server-auth certificate nor one issued without usages can pass for a gateway (tested for the control plane's xDS and the challenge service); the challenge service also checks its own certificate when it starts and reloads: server auth as the only extended key usage, not a CA, no wildcard name, so a home-made `challenge.tls.secret` that falls short does not start. Names are matched by an anchored regular expression rather than exactly (lower-cased first): an exact match expands a wildcard in the certificate, and one `*.mxwaf.svc` certificate could pass for the control plane and the challenge service alike. The expression's size is no issue: a 131-character host name passes `--mode validate` on Envoy 1.39.4. The challenge service also requires its certificate to carry its own name and nothing else (`--server-name`), and Helm refuses a control-plane host name equal to the challenge service's. tested on Envoy 1.39.4: through mTLS the gateway gets through, a direct connection without a certificate is refused, and a service holding a certificate with the control plane's name is refused by the gateway (503). Renewed certificates are taken up on both sides (the gateway by a watched directory, the service checking every 10 seconds). The network policy stays as a second line. With TLS off, the network policy alone remains: it lets gateway pods in by their labels, which whoever creates a pod writes, so anyone able to create pods can reach the service and claim any address. Health checks have a plain port of their own, 8081 (`/healthz` live, `/readyz` ready once there are keys), with `/metrics` beside them, counts only (what each change of the page settings file came to, `mxwaf_challenge_appearance_reloads_total{result}`), and answering no other path; under the network policy only the scrapers `challenge.metrics.from` lists reach that port, as for the event store. The page settings are read again whole every 10 seconds from the mounted ConfigMap, by their content (the kubelet updates it by swapping a symlink; no time or inode decides), and each change and each failure is logged.
- **Logs**: no passes, challenges or nonces; only the `kid`, the outcome and the client network.
- **Forwarded headers**: the challenge routes remove `Cookie`, `Authorization` and `Proxy-Authorization` before the service (the WAF still sees them): it needs none of the site's credentials, and the hop inside the cluster is plain HTTP. Tested on Envoy 1.39.4: a request carrying all three reaches the service without them.
- **Page script**: SHA-256 is the page's own implementation, not `crypto.subtle` (which exists over HTTPS only, so an HTTP site would never get an answer); checked against the service's on 2,000 random inputs, and through Envoy: an answer found by the page script is accepted by the service.
- **The pass cookie's name follows `X-Forwarded-Proto`**: behind a load balancer that ends TLS without setting it, an HTTPS site gets `mxwaf-pass` without `Secure`; this affects only the client itself, which the network binding limits, and is accepted.
- **Reserved path**: a tenant's own `/.mxwaf/challenge` routes are taken over by the challenge routes, with nothing said in route status yet.

---

## 8. 未定与未验证 / Open and unverified

- 难度 18 在常见设备上的耗时未测（未验证）；1.0 每条路由一个固定值，随风险分升高以后再做。
- 原生客户端 1.0 只有协议文档与参考实现，没有 SDK。
- 跨源的 XHR 读不到模块发出的 429（没有 CORS 头）；跨源 API 走原生客户端或同源。
- 升级会收紧两处，都是只多拒不多放：控制面只认 EKU 里明写 clientAuth 的网关证书，手工签、没写 EKU（或为 any）的要重签；控制面的服务端证书用通配符名字时，网关重启后不再接受。
- 升级：`xds-trust.json` 由网关启动时的 init 容器（新镜像）写出；网关 pod 用新镜像重启之前，开了 TLS 的挑战路由回 503（只会多拦；推断网关会拒收挑战集群、其余配置照常，未实测）。镜像标签不变时 `helm upgrade` 不会重建网关 pod，要手动重启一次。用 `mxwaf-render -challenge-tls` 生成的静态 bootstrap 不写这两个文件，要自己放到 `-challenge-tls-dir`，缺了 Envoy 起不来（推断，未实测）。
- 行为层上线后，挑战路由要显式不带行为配置（现在 `WAFSpec` 还没有行为字段，「不带」是自然成立的），届时加回归测试。

- The time difficulty 18 takes on common devices has not been measured (unverified); 1.0 has one fixed value per route, and raising it with a risk score comes later.
- Native clients have a protocol description and a reference implementation in 1.0, not an SDK.
- A cross-origin XHR cannot read the module's 429 (it has no CORS headers); cross-origin APIs go through native clients or the same origin.
- Upgrading tightens two things, refusing more and letting through nothing more: the control plane accepts gateway certificates only with clientAuth in their extended key usage, so hand-made ones without usages (or with "any") must be reissued; a control-plane server certificate with a wildcard name is no longer accepted by gateways once they restart.
- Upgrading: `xds-trust.json` is written by the gateway's init container (new image) when it starts; until gateway pods restart on the new image, challenge routes with TLS answer 503 (more refused, never more let through; presumably the gateway refuses the challenge cluster and keeps the rest, not tested). With an unchanged image tag `helm upgrade` does not recreate gateway pods; restart them once. A static bootstrap from `mxwaf-render -challenge-tls` does not write the two files; they must be put in `-challenge-tls-dir`, and without them Envoy does not start (presumed, not tested).
- Once the behaviour layer has policy fields, the challenge routes must leave them out explicitly (today `WAFSpec` has none, so they are left out by nature), with a regression test then.
