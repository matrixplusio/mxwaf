# 管理界面的账号与会话 / Accounts and sessions for the web UI

每一节先中文、后英文，内容一致。没有实际验证过的内容标为「未验证」。

Each section is written in Chinese first, then English, with the same content. Anything that has not actually been verified is marked "unverified".

---

## 1. 为什么 / Why

界面原来要人粘贴 Kubernetes 令牌：没有账号、没有登出、没有过期，令牌在页面内存里，界面页面不登录也能打开。本文定下正式的登录：账号密码、服务端会话、按账号授权。管理接口原有的 Bearer 令牌路径不变，留给命令行和自动化。

The UI used to ask for a pasted Kubernetes token: no accounts, no sign-out, no expiry, the token held in the page, and the pages opened without signing in. This page sets out a proper sign-in: accounts with passwords, server-side sessions, authorisation per account. The API's bearer-token path stays as it was, for the command line and automation.

## 2. 账号 / Accounts

- 存在 PostgreSQL（事件存储那个实例）的 `mxwaf_ui` 模式里，由同名角色拥有；控制面用这个角色连接，读不到事件，事件存储的角色也读不到账号。**开界面就必须有 PostgreSQL**：Helm 校验失败，控制面在给了 `--ui-dir` 而没有账号库的连接串、或连接串与首个管理员口令不合格时拒绝启动。库暂时连不上（比如比控制面晚起来）时控制面照常调和、下发配置，后台重试，期间登录和会话都回 503，谁也进不来。
- 字段：名字（小写字母、数字、`-`、`_`、`.`，1–63）、角色（`admin` 管理员 / `viewer` 只读）、可访问的命名空间（列表，或「全部」）、停用、必须改密。
- 密码：argon2id（m=19 MiB、t=2、p=1，盐 16 字节），PHC 字符串存储；同时最多 4 个哈希在算，挡住用登录请求耗内存。长度 12–1024 字节。校验时参数有上限，库里的异常参数不会让进程耗尽内存。账号不存在时也算一次哈希，响应时间不暴露账号是否存在。
- 首个管理员：账号表为空时，控制面读 `--ui-admin-password-file`（Helm 生成一次、存在 Secret 里、升级保留）建 `admin`，全部命名空间，**首次登录必须改密**。表不为空时这个文件不再使用。
- **账号库的完整性等于全集群两种策略的写权限**：能改账号库的人（`mxwaf_ui` 角色或数据库超级用户）就能给自己建管理员，再经界面改任何命名空间的策略。所以账号建过以后，控制面在自己命名空间的 ConfigMap `<release>-controlplane-ui-state` 上记一个注解（控制面只能读和改这一个 ConfigMap，事件库的角色碰不到它）；之后若发现账号表空了，不再重建 `admin`，记错误日志、指标 `mxwaf_controlplane_ui_accounts_emptied` 置 1、告警 `MxwafUIAccountsEmptied`，谁也登录不了，直到有权限的人查明原因、删掉注解、重启控制面。这个标记**只防一件事**：账号表被清空后用初始口令重建管理员。它防不住有库写权限的人直接改账号行（给自己加管理员、改角色）；标记所在的 ConfigMap 被删、或被 GitOps 以整体替换方式同步时，标记也会丢。行签名防篡改留到下一版。

- Kept in PostgreSQL (the event store's instance), in the `mxwaf_ui` schema owned by the role of that name; the control plane connects as that role, which cannot read events, and the event store's roles cannot read accounts. **The UI needs PostgreSQL**: the chart fails to render, and the control plane refuses to start when given `--ui-dir` without the account database's connection string, or with one, or a first administrator's password, that does not qualify. While the database cannot be reached (it may come up after the control plane), the control plane reconciles and serves configuration as usual and tries again in the background; meanwhile sign-in and sessions answer 503, and nobody gets in.
- Fields: name (lower-case letters, digits, `-`, `_`, `.`, 1–63), role (`admin` or `viewer`, read-only), the namespaces it may see (a list, or all), disabled, must change password.
- Passwords: argon2id (m=19 MiB, t=2, p=1, 16-byte salt), stored as a PHC string; at most 4 hashes run at once, so sign-in requests cannot be used to eat memory. 12 to 1024 bytes long. The parameters read back are bounded, so an odd row cannot exhaust the process. A name with no account still costs one hash, so timing does not say whether an account exists.
- The first administrator: while the account table is empty, the control plane reads `--ui-admin-password-file` (generated once by the chart, kept in a Secret across upgrades) and creates `admin`, all namespaces, **with a password change required on first sign-in**. Once the table has rows the file is not used.
- **The account database's integrity is the write permission on both policies across the cluster**: whoever can change it (the `mxwaf_ui` role or the database's superuser) can make an administrator and, through the UI, change policies in any namespace. So once accounts are made, the control plane records it in an annotation on the ConfigMap `<release>-controlplane-ui-state` in its namespace (the only ConfigMap it may read and change, out of reach of the event store's roles); an account table found empty after that gets no new `admin`: an error is logged, the metric `mxwaf_controlplane_ui_accounts_emptied` is 1 and the alert `MxwafUIAccountsEmptied` fires, and nobody signs in until someone allowed to looks into it, removes the annotation and restarts the control plane. This mark **guards against one thing only**: an emptied account table getting its administrator again with the initial password. It does not stop someone with write access to the database from changing account rows (adding an administrator, changing a role); and the mark is lost when its ConfigMap is deleted, or replaced whole by a GitOps sync. Signing the rows against tampering is left to the next version.

## 3. 会话 / Sessions

- 登录成功发 32 字节随机会话号，放在 Cookie `__Host-mxwaf_session`（`Secure`、`HttpOnly`、`SameSite=Strict`、`Path=/`）。库里只存它的 SHA-256。
- 空闲 30 分钟、绝对 12 小时过期；每个账号最多 20 个会话，多了删最旧的。登出删当前会话；改密、重置密码、停用、改角色或命名空间时删这个账号的全部会话。
- 同时带 `Authorization` 头的请求只按 Bearer 处理，Cookie 不看。
- `GET /api/v1/session` 在没有有效会话时回 200 `{"account":null}`，不回 401，免得登录页的这次询问在浏览器里记成失败请求；不是会话的号照样计入来源限流、清掉 Cookie。其他接口没有会话仍是 401。

- A successful sign-in issues a 32-byte random session id in the cookie `__Host-mxwaf_session` (`Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`). The database holds only its SHA-256.
- Sessions end after 30 idle minutes or 12 hours in all; an account holds at most 20, the oldest going first. Signing out ends the session; a password change or reset, disabling, or a change of role or namespaces ends all of the account's sessions.
- A request with an `Authorization` header is taken as a bearer request only; its cookies are not looked at.
- `GET /api/v1/session` without a live session answers 200 `{"account":null}`, not 401, so that the sign-in page's question is not logged as a failed request by the browser; an id that is not a session still counts against the source and the cookie is cleared. Every other path answers 401 without a session.

## 4. CSRF

- 会话请求里，`GET`、`HEAD` 以外的方法都要带 `X-MXWAF-CSRF`：值是用会话号作密钥对固定串算的 HMAC-SHA256，登录和 `GET /api/v1/session` 返回它，常量时间比较。别的站点读不到 Cookie，也就算不出它。
- 补充：带 `Origin` 时必须与请求的主机一致；带 `Sec-Fetch-Site` 时必须是 `same-origin`。登录请求必须是 `application/json`，跨站表单发不出来。

- In a session, every method other than `GET` and `HEAD` must carry `X-MXWAF-CSRF`: an HMAC-SHA256 of a fixed string keyed by the session id, returned by sign-in and by `GET /api/v1/session`, compared in constant time. Another site cannot read the cookie, so it cannot work this out.
- In addition: an `Origin`, when sent, must be the request's own host, and a `Sec-Fetch-Site`, when sent, must be `same-origin`. Sign-in takes `application/json` only, which a cross-site form cannot send.

## 5. 授权 / Authorisation

- 账号请求不走 SubjectAccessReview，由控制面按账号判断：`viewer` 只有 `get`、`list`、`watch`；`admin` 还能 `create`、`patch`、`delete`；都只在自己的命名空间里，「全部」才能看集群范围的列表。只认管理接口用到的资源（Gateway、HTTPRoute、两种策略和网关事件），其他一律拒绝。 网关的事件（`gateways/events`）含这个网关服务的所有命名空间的路由，只给「全部」命名空间的账号。
- **账号的写操作用控制面自己的服务账号发出**：账号没有 Kubernetes 令牌。Helm 只在开了界面时给控制面加两种策略的 `create`、`patch`、`delete`，别的资源不给。控制面本来就决定每个网关收到什么 WAF 配置，所以这不扩大被攻破时的影响面，但 Kubernetes 审计日志里写入者是控制面，谁写的要看管理接口的审计记录。
- 必须改密的账号只能看自己、改密、登出，其余接口返回 403。
- 账号管理（`/api/v1/accounts`）只给命名空间为「全部」的 `admin`。不能停用、降级或删除最后一个可用的全局管理员。

- Account requests do not go to SubjectAccessReview; the control plane decides by the account: `viewer` has `get`, `list` and `watch`; `admin` also `create`, `patch` and `delete`; both only in their own namespaces, and only "all" sees cluster-wide lists. Only the resources the API uses (Gateways, HTTPRoutes, the two policies and gateway events) are known; anything else is refused. A gateway's events (`gateways/events`) are those of the routes of every namespace it serves, and are for accounts of all namespaces only.
- **An account's writes are made with the control plane's own service account**: accounts have no Kubernetes token. The chart gives the control plane `create`, `patch` and `delete` on the two policies, and nothing more, only when the UI is enabled. The control plane already decides what WAF configuration every gateway receives, so this does not widen what a compromise reaches, but the Kubernetes audit log names the control plane as the writer: who wrote is in the API's own audit record.
- An account that must change its password can only read itself, change the password and sign out; everything else answers 403.
- Account management (`/api/v1/accounts`) is for `admin` accounts with all namespaces. The last enabled global administrator cannot be disabled, demoted or deleted.

## 6. 登录限流与审计 / Sign-in limits and audit

- 失败登录按来源限流（每分钟约 10 次）；来源是对端地址，IPv6 按 /64 算。**锁的是「某来源对某账号」**：同一来源对同一账号失败 10 次，这个来源对这个账号锁 15 分钟，锁期间正确密码也拒、计数不清零；别的来源不受影响，所以谁也锁不住管理员。每次尝试在核对密码之前先原子地占一次计数，并发的尝试各算一次；成功时在同一事务里再查一次锁。账号级只做逐步延迟：同一账号不论来源连续失败 5 次起，每次登录先等待（250 毫秒起翻倍，最多 5 秒），不拒绝；这个延迟对同时发出的尝试不起作用，只拖慢一个接一个的猜测。锁定时长固定 15 分钟，反复被锁也不加长。失败到一定次数后还要先过人机验证（第 6a 节）。改密时当前密码输错同样计数、同样会锁。

来源默认是连接的对端地址。经 Ingress 或反向代理访问时，所有人的对端都是代理，共用一个来源：任何人连错 10 次就把所有人锁在外面。所以要用 `--api-trusted-proxies`（Helm `controlplane.api.trustedProxies`）列出代理的地址段：对端在其中时，只取 `X-Forwarded-For` 最右边一项作来源，也就是这个代理看到的客户端，不再往左读（多级代理要配跳数，留到下一版）；这一项带端口或方括号时去掉再读，仍读不出就用对端并记限速日志；对端不在其中时这个头一律不看。**只填代理自己的地址，不要填 Pod 网段或含客户端的网段**：网段里的每个地址都能伪造来源。0.0.0.0/0、::/0 和写成 IPv6 的 IPv4 网段不接受。登录、两种按来源的限流和审计里的来源都用它。默认为空，不信任何代理。

登录和改密各有 10 秒上限；同时等着算哈希的请求超过 32 个时直接回 429；所有来源合计每秒最多 20 次登录（突发 40）。登录用自己的连接池（2 个连接），和查会话的连接池（4 个）分开，登录洪水不会让已登录的会话和 Bearer 调用排队。
- **带外解锁**：管理员被锁或忘了密码时，用 Kubernetes 自己的权限从界面之外进来：`kubectl exec deploy/<release>-controlplane -- mxwaf-controlplane accounts unlock <名字>`，或 `accounts reset-password <名字>`（新密码从标准输入读，或用 `-password-file` 从文件读，下次登录必须改）。谁能这样做由 `pods/exec` 的 RBAC 决定，Kubernetes 的审计日志记录是谁执行的。集群不允许 exec 时，用同一镜像和同样的挂载起一个一次性 Pod 或 Job 运行同一命令，密码放在挂进去的 Secret 里。
- 审计记录：登录成功与失败、登出、改密、账号的创建、修改、删除，以及账号的每一次写操作。记录里没有密码、会话号和 CSRF 值；不存在的账号名不记原文（防止把误填进用户名框的密码写进日志）。

- Failed sign-ins are limited per source (about 10 a minute); the source is the peer address, an IPv6 one taken as its /64. **What is locked is a source for an account**: 10 failures from one source for one account lock that source out of that account for 15 minutes, the right password included and the count kept meanwhile; other sources are not affected, so nobody can lock the administrator out. Each try takes its count atomically before the password is checked, so tries at once each count, and a success checks the lock again in the same transaction. For the account as a whole there is only a growing delay: after 5 failures in a row from anywhere each sign-in first waits (from 250 ms, doubling, at most 5 s); it is never refused. That delay does nothing against tries sent at once; it only slows guesses made one after another. A lock lasts 15 minutes, no longer when it comes again. After a few failures a challenge comes first (section 6a). A wrong current password when changing it counts, and locks, the same way.

The source is the connection's peer by default. Through an Ingress or a reverse proxy everyone's peer is the proxy, and all share one source: ten wrong passwords from anyone lock everyone out. So `--api-trusted-proxies` (Helm `controlplane.api.trustedProxies`) lists the proxies' address ranges: when the peer is in them, only the last entry of `X-Forwarded-For` is the source, the client as that proxy saw it, and nothing further left is read (several proxies in a row need a hop count, left to the next version); an entry with a port or brackets is read without them, and one that still does not parse leaves the peer and is logged at a bounded rate; from a peer not in them the header is not looked at. **List the proxies' own addresses only, never the pod network or a range with clients in it**: every address in it can forge a source. 0.0.0.0/0, ::/0 and IPv4 ranges written as IPv6 are refused. Sign-in, both limits by source and the audit's source all use it. It is empty by default, believing no proxy.

A sign-in or password change takes at most 10 seconds; past 32 requests waiting for a hash the answer is 429 at once; all sources together get at most 20 sign-ins a second (bursts of 40). Sign-in has its own connection pool (2 connections), apart from the one sessions are checked with (4), so a flood of sign-ins does not make live sessions and bearer calls wait.
- **Out-of-band unlock**: an administrator locked out or without the password is let back in from outside the UI with Kubernetes' own permissions: `kubectl exec deploy/<release>-controlplane -- mxwaf-controlplane accounts unlock <name>`, or `accounts reset-password <name>` (the new password on standard input, or from a file with `-password-file`, to be changed at the next sign-in). Who may do this is the RBAC of `pods/exec`, and the Kubernetes audit log records who did. Where exec is not allowed, a one-off Pod or Job from the same image with the same mounts runs the same command, the password in a mounted Secret.
- Audit records: sign-in success and failure, sign-out, password changes, accounts created, changed and deleted, and every write made by an account. No record holds a password, a session id or a CSRF value; a name with no account is not recorded as typed (it may be a password entered in the wrong box).

## 6a. 失败后的人机验证 / Challenge after failures

同一来源（不分账号）或同一账号（不分来源）最近失败满 3 次后，登录必须先带上一道已解的工作量证明题，服务端才去核对密码。

- **怎么问**：没带或带错时回 428，`type` 为 `challenge-required`，正文给出题目和难度（前导零比特数）。题目和访客侧的人机验证是同一算法（`SHA-256(题目 + ":" + nonce)` 的前导零比特），登录页用同一份 worker 脚本在 Web Worker 里解，解完自动带着题目和答案重发；页面上显示「正在进行安全验证」。
- **难度**：第 3 次失败起 16 比特，每多一次加 1，最多 22 比特。浏览器里平均从不到一秒到几秒。
- **绑定**：题目用控制面自己的密钥签名，和访客的人机验证密钥分开，访客解的题不能用来登录，反过来也不行。题目绑定用途（登录或改密）、账号名（不是合法账号名的写成 `-`，不把可能是口令的内容放进去）和来源（IPv4 单个地址，IPv6 的 /64），2 分钟内有效，只能用一次：解过的题号记在账号库里直到过期，任何副本都认得。答案低于当前难度（期间失败又增加了）也不收，重新出题。
- **顺序与计数**：先按来源和全局限速；然后在看任何东西之前，原子地给这次尝试记一次数：名字一份（`login_names`，以名字在账号库自有盐下的 HMAC 为键，不论这个名字有没有账号，也不存名字原文），来源一份（`login_sources`），取较大的那个决定要不要题；要题而没带有效答案的，把这次计数退回再回 428；最后才排队算口令哈希。同时到达的尝试各拿到自己的数，所以任何时刻核对过的口令数不超过 3 加已通过的题数。被存储以忙碌等理由在核对口令前挡回的，也退回计数。有账号和没账号的名字计数方式一样，同样的历史得到同样的状态码，不能借此判断账号是否存在。登录成功时，名字的数清零，来源只退回这一次（成功不算失败，但用自己的账号登录也清不掉之前猜别人的数）；两种计数都在最后一次尝试一天后忘掉，每个副本每分钟清理一次过期的；表的增长受全局登录限速约束（每秒 20 次）。`accounts unlock` 清掉这个名字和所有来源的数，管理员重置口令清掉这个名字的。
- **密钥**：存在账号库的 `login_keys` 表，24 小时换一把新的，只保留最新两把（旧的那把用于跨换钥时刻的题）。只有控制面读得到这张表；能写这张表的人本来就能直接改账号。读不到密钥时登录回 503，提示用 `mxwaf-controlplane accounts unlock <名字>` 清掉失败计数；不放行。
- **改密**：改密时当前口令输错照旧计入失败；满 3 次后改密同样要先解题。
- **审计**：记「要求、通过、答错、重放」，不记题目和答案。
- **局限**：文件模式（单个只读账号、本机回环）不出题。

After 3 recent failures from one source (any account) or for one account (any source), a sign-in carries a solved proof-of-work challenge before the password is looked at.

- **How it is asked**: without one, or with a wrong one, the answer is 428 of `type` `challenge-required`, with the challenge and its difficulty (leading zero bits). It is the visitors' algorithm (leading zero bits of `SHA-256(challenge + ":" + nonce)`), and the sign-in page solves it in a Web Worker with the same worker script, then sends the sign-in again with the challenge and the answer; meanwhile the page says it is running a security check.
- **Difficulty**: 16 bits at the third failure, one more for each after it, at most 22. In a browser that is under a second to a few seconds on average.
- **Binding**: challenges are signed with the control plane's own key, never the visitors' challenge key, so a visitor's solved challenge does not sign anyone in, nor the reverse. One is bound to its purpose (sign-in or password change), the account name (`-` for a name no account can have, so that what may be a password is not put in it) and the source (an IPv4 address, an IPv6 /64), lasts 2 minutes and is good once: solved ids are kept in the account database until they expire, so every replica knows them. An answer easier than the difficulty now (failures went up meanwhile) is refused and a new challenge given.
- **Order and count**: the limits per source and overall first; then, before anything is looked at, the try is counted atomically: once for the name (`login_names`, keyed by the name's HMAC under a salt of the account database's own, whether or not the name has an account, and never the name as typed), once for the source (`login_sources`); the larger decides whether a challenge is due. One due and not answered gives its count back and answers 428; only then the wait for a password hash. Tries arriving together each get their own number, so at no time have more passwords been looked at than 3 plus the challenges passed. A try the store turns away before its password (busy and the like) gives its count back too. A name with an account and one without are counted alike, so the same history gets the same answers and does not tell which names exist. A sign-in clears the name's count and gives the source back that one try (a success is no failure, but signing into one's own account does not clear what was guessed at another's); both counts are forgotten a day after their last try, each replica sweeping the expired ones once a minute, and the tables grow no faster than the overall sign-in limit (20 a second). `accounts unlock` clears the name's count and every source's; an administrator's password reset clears the name's.
- **Keys**: in the account database's `login_keys`, a new one every 24 hours, the newest two kept (the older for challenges across the change). Only the control plane reads that table; whoever can write it can already change accounts. When the keys cannot be read, sign-in answers 503, pointing at `mxwaf-controlplane accounts unlock <name>` to clear the failures; nobody is let through.
- **Password changes**: a wrong current password counts as before, and after 3 failures a change needs a solved challenge too.
- **Audit**: required, passed, invalid and replayed are recorded; the challenge and answer are not.
- **Limits**: file mode (one read-only account on loopback) asks none.

## 6b. 口令规则 / Password rules

新口令（改密、管理员新建或重置、首个管理员）要 12 到 1024 字节的合法 UTF-8，并且按下面这些自定的模式规则判断不是弱口令。规则是本项目自己写的，没有引入任何公开的口令列表：

- 不含账号名（3 个字符以上时）和产品名 `mxwaf`，大小写不论，也不论用数字符号替换字母（`0`→o、`@`→a 等）。
- 不同字符少于 5 个的不收（`aaaaaaaaaaaa`、`abababababab`）。
- 去掉首尾的数字符号后，剩下的字母（按替换读回和按原样各看一次）是一个常见词（password、admin、welcome、qwerty 等几十个，写在 `accounts/password.go`）、它的重复、字母或键盘连续（abcdef、qazwsx）的，不收：`P@ssw0rd!2024`、`Admin123456!`、`1qaz2wsx3edc` 都不收。
- 只有数字符号时，数字是连续（123456789012）或重复的不收。

这些规则挡的是一眼能猜的口令，不是强度评估；长的、随意的短语照样收。

首个管理员的口令来自 Secret（Helm 生成的，或 `adminSecret` 指定的），只查长度和编码：不合上面规则的照样用来建账号并写一条警告，反正首次登录必须改，改的时候规则才生效，不会因此起不来。Helm 生成时去掉了字母 m，`admin`、`mxwaf` 都不会出现在里面。

A new password (a change, an administrator's create or reset, the first administrator's) is 12 to 1024 bytes of valid UTF-8 and passes these pattern rules, written for this project rather than taken from a published password list:

- It does not contain the account's name (of 3 characters or more) or the product's, `mxwaf`, in any case and with digits and symbols standing in for letters (`0` for o, `@` for a and so on).
- Fewer than 5 distinct characters is refused (`aaaaaaaaaaaa`, `abababababab`).
- With digits and symbols at either end dropped, the letters left (read back from stand-ins and as typed) must not be a common word (password, admin, welcome, qwerty and some dozens more, in `accounts/password.go`), a repeat of one, or an alphabet or keyboard run (abcdef, qazwsx): `P@ssw0rd!2024`, `Admin123456!` and `1qaz2wsx3edc` are refused.
- Digits and symbols only are refused when the digits run (123456789012) or repeat.

The rules stop passwords guessed at a glance; they do not grade strength, and a long, random phrase passes.

The first administrator's password comes from a Secret (Helm's generated one, or the one `adminSecret` names) and is checked for length and encoding only: one the rules would refuse still makes the account, with a warning, since it must be changed at the first sign-in, where the rules apply, and the control plane does not fail to start over it. Helm generates it without the letter m, so neither `admin` nor `mxwaf` can turn up in it.

## 7. 界面页面 / The pages

- 构建出两个入口：`login.html` 与 `index.html`。没有有效会话时，页面路径只返回登录页，静态文件只给登录页引用的那几个，外加登录页脚本里点名的解题 worker（只认 `assets/login-pow.worker-<哈希>.js` 这个名字），其余 404；有会话才给完整界面。
- 开发服务器默认也要登录；示例数据要显式设 `VITE_MXWAF_DEMO=1` 才打开，生产构建里没有。

- The build has two entries, `login.html` and `index.html`. Without a valid session a page path answers the sign-in page, and of the static files only those it references, plus the challenge worker its scripts name (by that name only, `assets/login-pow.worker-<hash>.js`); the rest answer 404. A session gets the whole UI.
- The development server asks for a sign-in too; sample data needs `VITE_MXWAF_DEMO=1` set explicitly, and is absent from a production build.

## 8. 文件模式 / File mode

文件模式没有数据库，只在本机回环地址上服务，只读。它只有一个账号 `operator`，密码就是原来的静态令牌，会话在内存里、重启即失效，Cookie 因为是明文 HTTP 不带 `Secure`、不用 `__Host-` 前缀。

File mode has no database, serves on a loopback address only, and is read-only. It has one account, `operator`, whose password is the static token as before; sessions live in memory and end with the process, and the cookie, over plain HTTP, has no `Secure` flag and no `__Host-` prefix.

## 9. 没做的 / Not done

- **OIDC 没接。** 要接时作为第二种登录方式：issuer、client_id、redirect_uri 精确匹配，state、nonce、PKCE，aud、exp 校验，算法白名单拒绝 `none`，组到角色与命名空间的映射在 Helm values 里配。依赖（go-oidc、go-jose）要先核对。
- 多因素认证（TOTP）、账号自助找回密码、多副本下按账号锁定之外的全局限流。

- **OIDC is not connected.** When it is, it comes as a second way in: issuer, client_id and redirect_uri matched exactly, state, nonce and PKCE, aud and exp checked, an algorithm allow-list refusing `none`, and groups mapped to roles and namespaces in the Helm values. Its dependencies (go-oidc, go-jose) are to be checked first.
- Multi-factor sign-in (TOTP), password recovery, rate limits across replicas beyond the per-account lock.
