# MXWAF 主机版安装 / Installing the host edition

每一节先中文、后英文，内容一致。设计见 [docs/design/host.md](../../docs/design/host.md)。

Each section is in Chinese first, then English, with the same content. The design is in [docs/design/host.md](../../docs/design/host.md).

---

## 1. 支持的系统 / Supported systems

已实测：Rocky Linux 9（arm64 与 x86_64，系统自带 PostgreSQL 13）。Ubuntu 22.04 及以上程序按 glibc 2.34 构建、应能运行，**未实测**；安装脚本只会在 dnf 系统上安装 PostgreSQL，其他系统要用 `--no-postgres` 并自备数据库。

Tested: Rocky Linux 9 (arm64 and x86_64, with its own PostgreSQL 13). Ubuntu 22.04 or later should run, the programs being built for glibc 2.34, but is **not tested**; the installer sets up PostgreSQL only on dnf systems, so elsewhere use `--no-postgres` with a database of your own.

## 2. 安装 / Installing

```sh
tar xzf mxwaf-<版本>-linux-amd64.tar.gz
cd mxwaf-<版本>-linux-amd64
sudo ./packaging/host/install.sh
```

安装脚本做的事，可重复执行，已有的配置、口令、证书与数据库不会被覆盖：

1. 建用户 `mxwaf`（控制面、事件存储）与 `mxwaf-gw`（网关、事件转发），都不能登录。已有同名账号时，只有系统账号、不能登录、组里没有别的成员才沿用，否则停下；卸载 `--purge` 只删安装脚本自己建的账号。
2. 程序放到 `/opt/mxwaf/<版本>/`，`/opt/mxwaf/current` 指向它。
3. 主机设置写进 `/etc/sysconfig/mxwaf`：网关名、管理界面地址、网关内存上限（默认主机内存的 60%），以及本版本规则集的摘要。
4. 用 `mxwaf-pki init` 签发内部证书（见第 5 节）。
5. 在 `/etc/mxwaf/` 生成：示例配置 `mxwaf.json`、首个管理员口令 `admin-password`、接口令牌 `api-token`、两步验证密钥的加密钥匙 `totp.key`，都是 0600。示例只在 80 端口回一句固定文字，不转发到任何后端：装完即启动，不会把本机只对回环开放的服务暴露出去。站点在管理界面「站点与路由」里加。
6. 用系统软件源安装 PostgreSQL。如果本机的 PostgreSQL 是这次新建的，只开本机 unix 套接字、口令用 SCRAM；如果已经在用，访问规则不动，只打印需要加的一行。随后建库 `mxwaf` 与三个角色（写事件、读事件、界面账号），口令随机生成（不进 PostgreSQL 日志），连接串存在 `/etc/mxwaf/db/*.dsn`（0600）。库只许这三个角色连接，`public` 模式只有写事件的角色能建对象。
7. 装上 systemd 单元，按控制面 → 事件存储 → 事件转发 → 网关的顺序启动；再开每天换发内部证书的定时器 `mxwaf-pki-renew.timer`。

What the installer does. It may be run again: configuration, passwords, certificates and the database are kept when they exist.

1. Makes the users `mxwaf` (control plane, event store) and `mxwaf-gw` (gateway, event shipper), neither able to log in. An account of the same name is used only if it is a system account that cannot log in, alone in its group; otherwise the installer stops. `--purge` removes only the accounts the installer made.
2. Puts the programs in `/opt/mxwaf/<version>/`, with `/opt/mxwaf/current` pointing at them.
3. Writes the host settings to `/etc/sysconfig/mxwaf`: the gateway's name, the console's address, the gateway's memory limit (60% of the host's memory by default), and the digests of this version's rule set.
4. Issues the internal certificates with `mxwaf-pki init` (section 5).
5. Makes, in `/etc/mxwaf/`: a sample configuration `mxwaf.json`, the first administrator's password `admin-password`, and an API token `api-token`, and the key two-step verification secrets are sealed with, `totp.key`, all mode 0600. The sample answers a fixed line on port 80 and forwards to nothing, so starting at once exposes no service this host keeps on loopback. Sites are added under Sites and routes in the console.
6. Installs PostgreSQL from the system's repositories. A cluster made now listens on the local unix socket only, with SCRAM passwords; one already in use keeps its access rules, and the line to add is printed. It then makes the database `mxwaf` and three roles (writing events, reading them, the console's accounts), with random passwords kept out of PostgreSQL's log; the connection strings are in `/etc/mxwaf/db/*.dsn` (0600). Only those roles may connect, and only the event writer may make objects in schema `public`.
7. Installs the systemd units and starts them: control plane, event store, event shipper, gateway; then the daily renewal of internal certificates, `mxwaf-pki-renew.timer`.

选项 / Options:

| 选项 / option | 含义 / meaning |
|---|---|
| `--gateway NAME` | 本机运行的网关，即 `mxwaf.json` 里的名字，默认 `main` / the gateway this host runs, as named in `mxwaf.json`; `main` by default |
| `--console ADDRESS` | 管理界面监听地址，只能是本机回环地址，默认 `127.0.0.1:9443` / the console's address, a loopback one only; `127.0.0.1:9443` by default |
| `--console-hosts H` | 经本机网关访问管理界面时用的域名或地址，逗号分隔，不带端口、不能用通配；默认空，只能从本机访问（见第 3 节）/ names or addresses the console is reached by through this host's gateway, comma-separated, without port or wildcard; empty by default, this host only (section 3) |
| `--no-postgres` | 不装 PostgreSQL；启动前自己写好 `/etc/mxwaf/db/{store,reader,ui}.dsn` / no PostgreSQL; write `/etc/mxwaf/db/{store,reader,ui}.dsn` before starting |
| `--no-start` | 只安装与配置，不启动 / install and configure, start nothing |

## 3. 首次登录与远程访问 / First sign-in and remote access

管理界面只监听本机回环地址。口令在 `/etc/mxwaf/admin-password`，首次登录后必须修改。从别的机器访问有两种做法：

1. SSH 转发：`ssh -L 9443:127.0.0.1:9443 <主机>`，再打开 `https://127.0.0.1:9443`。
2. 经本机网关：网关上加一条路由转到 `127.0.0.1:9443`，管理界面因此也受 WAF 与访问名单保护。

经网关访问的步骤：

```sh
sudo ./packaging/host/install.sh --console-hosts waf.example.com
```

它把名字写进 `/etc/sysconfig/mxwaf` 的 `MXWAF_CONSOLE_HOSTS`，并让控制面只信任本机网关（`127.0.0.1/32`）给的来源地址。不在名单里的 Host 头会被拒绝。然后在配置里加路由。下面是 `mxwaf.json` 的一部分：网关的 `allowLoopbackBackends` 打开，HTTPS 监听器上加一条只放行管理网段的路由，到后端用 HTTPS 并用内部 CA 校验：

```json
{
  "name": "main",
  "allowLoopbackBackends": true,
  "listeners": [
    {
      "name": "https",
      "port": 443,
      "tls": {"certificates": [{"certFile": "/etc/mxwaf/certs/waf.crt", "keyFile": "/etc/mxwaf/certs/waf.key"}]},
      "routes": [
        {
          "name": "console",
          "hostnames": ["waf.example.com"],
          "pathPrefix": "/",
          "access": {"allow": ["10.0.0.0/24"]},
          "waf": {"mode": "Observe"},
          "backend": {
            "name": "console",
            "endpoints": [{"host": "127.0.0.1", "port": 9443}],
            "tls": {"serverName": "localhost", "caFile": "/etc/mxwaf-pki/server-ca.crt"}
          }
        }
      ]
    }
  ]
}
```

- `allowLoopbackBackends` 对整个网关生效：打开后，任何路由都能转到本机回环地址上的服务。所以除这条外，不要再加指向 `127.0.0.1` 的后端。
- 这条路由可以用两种方法加：在主机上直接改 `/etc/mxwaf/mxwaf.json`；或者在管理界面「站点与路由 → 证书」里，先把 `/etc/mxwaf-pki/server-ca.crt` 当作 CA 上传，再在路由里选用它。管理界面写回的文件路径只能是上传目录里的文件，或当前配置里本来就有的路径。
- 控制台证书的 SAN 含 `localhost` 与 `127.0.0.1`，所以 `serverName` 填 `localhost`。
- 这条路由的 WAF 用观察模式（只记录、不拦）。管理界面本来就要提交 HTML 错误页、口令、告警的密钥字段这类内容，规则集会把其中一部分当成攻击：实测拦截模式下告警设置每次保存都被拦，自定义 HTML 页面被拦，约 2% 的随机强口令被拦。管理界面靠访问名单、登录、CSRF、来源限流与两步验证保护。

The console listens on a loopback address only. The password is in `/etc/mxwaf/admin-password`, and must be changed at first sign-in. From elsewhere there are two ways:

1. SSH forwarding: `ssh -L 9443:127.0.0.1:9443 <host>`, then open `https://127.0.0.1:9443`.
2. Through this host's gateway: a route on the gateway to `127.0.0.1:9443`, which puts the console behind the WAF and an access list too.

For the second, run the installer with `--console-hosts waf.example.com`. It writes the names to `MXWAF_CONSOLE_HOSTS` in `/etc/sysconfig/mxwaf`, and has the control plane believe the source address given by this host's gateway (`127.0.0.1/32`) only. A Host header not on the list is refused. Then add the route, as in the part of `mxwaf.json` above: the gateway's `allowLoopbackBackends` on, and on the HTTPS listener a route that lets in only the administrators' network and reaches the backend over HTTPS, checked against the internal CA.

- `allowLoopbackBackends` holds for the whole gateway: once on, any route may reach services on this host's loopback addresses. Add no other backend at `127.0.0.1`.
- The route is added in one of two ways: edit `/etc/mxwaf/mxwaf.json` on the host; or, in the console under Sites and routes → Certificates, upload `/etc/mxwaf-pki/server-ca.crt` as a CA first and pick it in the route. Files the console writes back may name only files in the upload directory, or paths the configuration in effect already has.
- The console's certificate has `localhost` and `127.0.0.1` among its names, so `serverName` is `localhost`.
- The route's WAF observes (records, does not block). The console takes HTML error pages, passwords and the alerting's secret fields by design, and the rule set reads some of them as attacks: measured on a blocking route, every save of the alerting settings was refused, so were custom HTML pages, and about 2% of random strong passwords. The console is protected by the access list, sign-in, CSRF, per-source limits and two-step verification.

## 3c. HTTP 跳 HTTPS / Redirecting HTTP to HTTPS

在 HTTP 监听器上给同一个域名加一条跳转路由，访问 `http://` 时回 301 到 `https://`，主机名、路径和查询串不变：

```json
{"name": "shop-http", "hostnames": ["shop.example.com"], "pathPrefix": "/", "redirect": {}}
```

- `redirect` 只有三个键，都可以省：`scheme`（只能是 `https`，默认）、`port`（0 即 443；HTTPS 不在 443 时写它的端口）、`status`（301，默认；或 302、303、307、308）。
- 只能加在不带 TLS 的监听器上；TLS 监听器上的跳转整份拒收（会跳回自己）。
- 没有改主机名或路径的键：目标是这条路由自己的域名；路由没写域名或写 `*` 时沿用请求的 Host（网关先校验过 Host，格式不对的回 400）。不会把访客送到别的网站。
- 跳转路由不能带 `backend`、`backends` 或 `directResponse`；它不转发，WAF 与访问名单对它不起作用。
- 新加一条跳转路由不算放宽；把已有的转发路由改成跳转算放宽，保存时要写原因。
- 前面有负载均衡终结 HTTPS、再用明文转到网关时，不要加这条跳转：HTTPS 访问到网关也是明文，会一直跳回自己。这种部署在负载均衡上做跳转。

On a listener without TLS, a redirecting route for the same names answers `http://` with a 301 to `https://`, host, path and query kept (example above). `redirect` has three keys, all optional: `scheme` (`https`, the default and the only one), `port` (0 for 443; the HTTPS port when it is not 443) and `status` (301 by default, or 302, 303, 307, 308). A redirect on a TLS listener is refused, as it would send requests to itself. No key changes the host or the path: the target is the route's own name, or the request's Host for a route without names or with `*` (checked by the gateway first: a malformed Host gets 400), never another site. A redirecting route takes no `backend`, `backends` or `directResponse`; it forwards nothing, so its WAF and access lists guard nothing. Adding one is not a relaxation; turning a forwarding route into one is, and asks for a reason. Behind a load balancer that ends HTTPS and forwards plain HTTP to the gateway, do not add one: HTTPS visits reach the gateway as plain HTTP too and would be redirected forever. Redirect on the load balancer instead.

## 3a. 告警通知 / Alert notifications

告警在管理界面「设置 → 告警通知」里配置（Webhook、邮件、飞书、企业微信；钉钉未实现），设置存在 `/etc/mxwaf/alerting.json`（0600，第一次保存时生成）。能不能发、发到哪里由主机设置决定，管理界面放不宽：

| 变量 / variable | 含义 / meaning |
|---|---|
| `MXWAF_ALERTING` | `true` 才真的发送，默认 `false` / `true` to send at all; `false` by default |
| `MXWAF_ALERTING_HOSTS` | 允许的目的主机：`host[:port]` 或 `*.domain[:port]`，逗号分隔，不写端口为 443，邮件服务器写端口；空 = 哪里都不发 / allowed destinations: `host[:port]` or `*.domain[:port]`, comma-separated, port 443 when none, mail servers with their port; empty sends nowhere |
| `MXWAF_ALERTING_CIDRS` | 目的地可以解析到的私有网段（自建的告警网关）；公网地址不用写 / private ranges a destination may resolve to (an alert gateway of your own); public addresses need none |

改 `/etc/sysconfig/mxwaf` 后 `sudo systemctl restart mxwaf-controlplane`。代理、私有 CA 与告警里的控制台链接用 `MXWAF_CONTROLPLANE_EXTRA` 传 `-alerting-proxy`、`-alerting-ca-file`、`-alerting-console-url`。

Alerts are set up in the console under Settings → Alert notifications (webhook, mail, Feishu/Lark, WeCom; DingTalk is not implemented), and kept in `/etc/mxwaf/alerting.json` (0600, made at the first save). Whether they are sent at all, and where to, is the host's to say, and the console cannot widen it: see the table. After editing `/etc/sysconfig/mxwaf`, restart `mxwaf-controlplane`. A proxy, a private CA and the console link in messages go through `MXWAF_CONTROLPLANE_EXTRA` as `-alerting-proxy`, `-alerting-ca-file` and `-alerting-console-url`.

## 3d. 访问日志 / Access log

每个 HTTP 请求都记一行到 `/var/lib/mxwaf/access-log/access-YYYYMMDDHH.jsonl`：时间、请求 ID、主机、路径、查询串（默认按参数名脱敏，token、password、secret、code 一类的值换成 `***`）、状态码、客户端地址与国家、User-Agent、Referer、TLS 版本与 JA3、上游耗时与失败原因等。不记请求体、响应体与 Cookie 的值。「设置 → 访问日志」里可把查询串改为全记或不记，可额外记最多 16 个请求头（Authorization、Cookie、令牌类的头只记有没有、多长）；记得更多要写原因，记审计；设置存在 `/etc/mxwaf/access-log.json`，读不出时不记请求头也不记查询串。改请求头或打开 JA3 会重建网关的监听器，已有长连接（WebSocket、gRPC 流）会断，宜在低峰改。默认留 7 天，总量上限 4 GiB 只为防磁盘写满，且实际不超过所在文件系统剩余空间加日志已占的一半，在「设置 → 数据保留」里改或关掉（改短、调低、关掉要写原因），那里也显示实际留了多少小时、是否被上限挤掉。管理员在界面里按请求 ID、时间、主机、路径、状态码、客户端地址查，被 WAF 拦截或记录的请求带上处理结果；可导出最多 90 天为 NDJSON 或 CSV（gzip，压缩前超过 1 GiB 拒绝）；每次查询与导出都记审计。写满上限后从最旧的文件删起，新请求照常记。目录由 systemd 单元的 `-access-log-dir /var/lib/mxwaf/access-log` 指定，用不了时访问日志不开（控制面照常运行，日志里记一条 Error，后台不显示访问日志）。目录要属 mxwaf、权限 0700，不能是符号链接；单独挂载时挂好后执行 `chown mxwaf:mxwaf` 与 `chmod 0700`。

Every HTTP request is a line in `/var/lib/mxwaf/access-log/access-YYYYMMDDHH.jsonl`: time, request ID, host, path, query string (by default redacted by parameter name: values of token, password, secret, code and the like become `***`), status, client address and country, User-Agent, Referer, TLS version and JA3, upstream time and failure reason, and more. Bodies and cookie values are never kept. Under Settings → Access log the query string can be kept whole or left out, and up to 16 more request headers kept (Authorization, Cookie and token headers by presence and length only); keeping more asks for a reason and is audited; the settings are in `/etc/mxwaf/access-log.json`, and while it does not read neither headers nor the query string are kept. Changing the headers or turning JA3 on rebuilds the gateways' listeners and closes long connections (WebSocket, gRPC streams): change them at a quiet time. Kept 7 days by default, with a 4 GiB cap only to protect the disk, in effect never more than half of the file system's free space plus what the log holds, changed or turned off under Settings → Data retention (shortening, lowering or turning off asks for a reason), which also shows how far back the log goes and whether the cap limits it. Administrators search it in the console by request ID, time, host, path, status and client address, requests the WAF blocked or flagged carrying its decision, and export up to 90 days as NDJSON or CSV (gzip; over 1 GiB before compression is refused); every search and export is audited. At its cap the oldest files are deleted and new requests are still written. The directory is given by the systemd unit (`-access-log-dir /var/lib/mxwaf/access-log`); if it cannot be used, the access log stays off (the control plane runs on, logs an error, and the console shows no access log). It must belong to mxwaf, mode 0700, and not be a symbolic link; mounted on its own, `chown mxwaf:mxwaf` and `chmod 0700` it once mounted.

## 3b. 登录安全与两步验证 / Sign-in rules and two-step verification

登录规则在管理界面「设置 → 账号」里改：会话空闲与绝对超时、每个账号的会话数、连续失败几次锁定与锁多久、每个来源每分钟登录次数、口令最短长度、是否要求所有账号开两步验证。设置存在 `/etc/mxwaf/login-security.json`（0600，第一次保存时生成），10 秒内生效、不用重启。只有全局管理员能改；放宽（比如把超时调长、把锁定次数调多）要写原因，每次保存都记审计，最近 20 次可以查看与恢复。文件内容不合法，逐字段取内置默认值与最后一次读到的值里更严的那个，界面会提示；文件读不了（权限不是 0600、属主不是 mxwaf、外层 JSON 坏了），控制面照常下发配置，启动后从没读到过时登录与设口令回 503、按要求两步验证处理（其他照常），读到过一次后再读不了就按更严者继续，日志记 Error 并发告警通知（配了告警时）。改好文件 10 秒内恢复。

两步验证用手机上的验证器 App（TOTP，6 位、30 秒）。每个账号自己在「账号设置」里开启，开启时给 10 个一次性恢复码。密钥用 `/etc/mxwaf/totp.key` 加密后存进数据库：

- 这个文件丢了，开过两步验证的账号就登录不了（口令也不行），只能重置；没开的账号照常用口令登录。升级不会动它；`uninstall.sh --purge` 会删掉它。备份 `/etc/mxwaf/` 时一起备份。
- 换钥匙要重启控制面，所有账号的两步验证都要重新开。

命令行（都要用 mxwaf 用户跑）：

```sh
# 某个账号的手机丢了：清掉它的两步验证，它的会话全部结束，下次用口令登录后重新开
sudo -u mxwaf /opt/mxwaf/current/bin/mxwaf-controlplane-file accounts reset-totp NAME
# 打开了「要求所有账号开两步验证」又丢了钥匙，谁都登不进来：关掉这一项
sudo -u mxwaf /opt/mxwaf/current/bin/mxwaf-controlplane-file login-security require-totp-off
```

Sign-in rules are changed in the console under Settings → Accounts: idle and absolute session timeouts, sessions per account, how many failures in a row lock an account and for how long, sign-ins per source per minute, the shortest password, and whether every account must use two-step verification. They are kept in `/etc/mxwaf/login-security.json` (0600, made at the first save) and take effect within 10 seconds, without a restart. Only global administrators change them; a change that loosens anything (a longer timeout, more failures before a lock) needs a reason, every save is audited, and the last 20 can be looked at and restored. If its contents are not valid, each field is the stricter of the built-in default and the last value read, and the console says so; if the file cannot be read (not mode 0600, not owned by mxwaf, its outer JSON broken), the control plane goes on serving its configuration: signing in and setting passwords answer 503 while it has never been read since start, two-step verification taken as required (the rest is served), and after one reading the stricter rules carry on; it is logged at Error level and alerted on (when alerts are set up). Put right, it is taken up within 10 seconds.

Two-step verification uses an authenticator app (TOTP, 6 digits, 30 seconds). Each account turns it on for itself under Account settings and is given 10 one-time recovery codes. The secrets are kept in the database sealed with `/etc/mxwaf/totp.key`:

- Lose that file and accounts using two-step verification cannot sign in, not with their password either, until reset; the others sign in with their password as before. Upgrades leave it alone; `uninstall.sh --purge` deletes it. Back it up with the rest of `/etc/mxwaf/`.
- A new key takes a restart of the control plane, and every account sets two-step verification up again.

The commands above (run as the mxwaf user) reset one account's two-step verification, ending its sessions, and turn off "every account must use two-step verification" when the key is lost and nobody can sign in.

## 4. 文件与权限 / Files and permissions

| 路径 / path | 属主 / owner | 内容 / content |
|---|---|---|
| `/opt/mxwaf/<版本>/` | root | 程序、规则集、界面 / programs, rule set, console |
| `/etc/sysconfig/mxwaf` | root, 0644 | 主机设置 / host settings |
| `/etc/mxwaf/` | mxwaf, 0700 | 配置、上传的证书、连接串、口令 / configuration, uploaded certificates, connection strings, passwords |
| `/var/lib/mxwaf/` | mxwaf, 0700 | 配置历史与状态 / configuration history and state |
| `/var/lib/mxwaf/access-log/` | mxwaf, 0700；文件 0600 / files 0600 | 访问日志，按小时一个文件 / the access log, a file an hour |
| `/etc/mxwaf-pki/ca/` | root, 0700 | 内部 CA 的私钥 / the internal CAs' keys |
| `/etc/mxwaf-pki/{server,client}-ca.crt` | root, 0644 | 两个 CA 的证书（公开）/ the two CAs' certificates (public) |
| `/etc/mxwaf-pki/{xds,eventstore,console}/` | root:mxwaf, 0750；文件 0640 / files 0640 | 控制面、事件存储、管理界面的证书 / certificates of the control plane, event store and console |
| `/etc/mxwaf-pki/gateway/` | root:mxwaf-gw, 0750；文件 0640 / files 0640 | 网关的客户端证书 / the gateway's client certificate |

证书目录归 root，服务只靠组权限读：服务改不了、换不掉里面的任何东西，root 换发时也就不会顺着服务放的链接写到别处。

Certificate directories are root's and the services read them by group: a service can neither change nor replace anything there, so root, renewing, never follows a link a service put in its way.

网关进程读不到 `/etc/mxwaf/`：站点证书与配置经 xDS 送到它的内存里。网关以 `CAP_NET_BIND_SERVICE` 监听 1024 以下端口，不以 root 运行。

The gateway cannot read `/etc/mxwaf/`: site certificates and configuration reach its memory over xDS. It listens below 1024 with `CAP_NET_BIND_SERVICE`, not as root.

## 5. 内部证书 / Internal certificates

控制面、事件存储与网关之间是双向 TLS，证书由本机的两个 CA 签发：服务端 CA 只签各服务的证书，网关 CA 只签网关的客户端证书（证书的 CN 就是网关名，控制面据此决定给它哪份配置）。证书有效期一年。

```sh
sudo /usr/local/sbin/mxwaf-pki status   # 各证书到期时间；30 天内到期时退出码为 1
sudo /usr/local/sbin/mxwaf-pki renew    # 换发 30 天内到期的；--force 全部换发
```

换发时整个目录原子替换，各服务自己发现并换用，不用重启。定时器 `mxwaf-pki-renew.timer` 每天跑一次 `renew`；证书过期后网关重启就拿不到配置，所以别关它。用 sudo 时要写全路径 `/usr/local/sbin/mxwaf-pki`：Rocky Linux 的 sudo 不搜 `/usr/local/sbin`。

`status` 里 `server CA SHA-256` 那一行（标准输出的最后一行）是服务端 CA 的指纹，也可以单独看：`openssl x509 -noout -fingerprint -sha256 -in /etc/mxwaf-pki/server-ca.crt`。浏览器打开管理界面时核对签发者指纹与它一致，或把 `/etc/mxwaf-pki/server-ca.crt` 导入为受信 CA：本机别的用户可能趁控制面重启时占住同一端口冒充登录页。

CA 有效期十年，`renew` 不换 CA。CA 快到期或私钥可能泄露时，整体重建（各服务会短暂断开）：

```sh
sudo systemctl stop mxwaf-gateway mxwaf-events mxwaf-eventstore mxwaf-controlplane
sudo mv /etc/mxwaf-pki /etc/mxwaf-pki.old
sudo /usr/local/sbin/mxwaf-pki init
sudo systemctl start mxwaf-controlplane mxwaf-eventstore mxwaf-events mxwaf-gateway
```

没有吊销机制：叶子证书泄露时用 `renew --force` 全部换发；网关证书泄露时同时重建 CA（旧证书在过期前仍被信任）。

Mutual TLS joins the control plane, the event store and the gateway, with certificates from two local CAs: the server CA issues the services' certificates only, the gateway CA the gateway's client certificate only (its common name is the gateway's name, by which the control plane decides what configuration it gets). Certificates last a year. `mxwaf-pki status` lists their expiry, exiting 1 when one is within 30 days; `mxwaf-pki renew` issues again those within 30 days, all with `--force`. A renewal replaces the directory in one step; the services notice and take it up without a restart. The timer `mxwaf-pki-renew.timer` runs `renew` daily; leave it on, since a gateway restarted with an expired certificate gets no configuration. Under sudo write the full path, /usr/local/sbin/mxwaf-pki: sudo on Rocky Linux does not search /usr/local/sbin.

The `server CA SHA-256` line of `status` (the last on standard output) is the server CA's fingerprint; on its own: `openssl x509 -noout -fingerprint -sha256 -in /etc/mxwaf-pki/server-ca.crt`. When opening the console, check that the issuer's fingerprint matches, or import `/etc/mxwaf-pki/server-ca.crt` as a trusted CA: another local user could take the same port while the control plane restarts and pose as its sign-in page.

The CAs last ten years and `renew` does not replace them. When one nears its end, or its key may have leaked, rebuild everything (the services are cut off briefly): stop the four services, move `/etc/mxwaf-pki` aside, run `mxwaf-pki init`, and start them again, as above. There is no revocation: when a leaf key leaks, `renew --force` replaces every certificate; when the gateway's leaks, rebuild the CAs as well, since the old certificate is trusted until it expires.

## 6. 升级与回退 / Upgrading and going back

升级：解开新版本的安装包，运行其中的 `install.sh`。它把程序放到新的 `/opt/mxwaf/<新版本>/`，切换 `current`，按顺序重启服务，配置与数据不动。

回退：运行旧版本目录里的安装脚本。它把 `current` 指回旧版本、按旧版本重算规则集摘要，再按顺序重启：

```sh
sudo /opt/mxwaf/<旧版本>/packaging/host/install.sh
```

不要只改 `current` 的指向：`/etc/sysconfig/mxwaf` 里的规则集摘要是按安装时的版本算的，规则集不同时网关会拒绝加载。

0.1.0-host 早于 `redirect` 的版本不认识这个键，会拒收整份配置：回退到这样的版本前，先删掉配置里的跳转路由。

没有访问日志的版本不认识 `/etc/mxwaf/retention.json` 里的 `accessLogHours`、`accessLogMaxMiB`、`accessLogOff`，会把整份保留设置当作读不出（不按时间删事件）：回退前，在界面里把访问日志的保留设置恢复默认，或从文件里删掉这几个键。

旧版本的安装脚本只保留它认识的设置。回退前，先把 `MXWAF_*_EXTRA` 里旧版本没有的参数删掉，否则旧程序起不来。回退后再升级时，核对 `/etc/sysconfig/mxwaf` 里新版本才有的几行（例如 `MXWAF_ALERTING`、`MXWAF_ALERTING_HOSTS`、`MXWAF_ALERTING_CIDRS`），被丢掉的会回到默认值（告警关闭），要重新填。

Upgrading: unpack the new package and run its `install.sh`; it puts the programs in a new `/opt/mxwaf/<version>/`, switches `current`, restarts the services in order, and leaves configuration and data alone. Going back: run the installer kept in the old version's directory, which points `current` back, works out that version's rule digests and restarts in order. Do not only move `current`: the rule digests in `/etc/sysconfig/mxwaf` are those of the version installed, and a gateway refuses rules that differ. A version older than `redirect` refuses a file with that key: remove the redirecting routes before going back to one. A version without the access log does not know `accessLogHours`, `accessLogMaxMiB` or `accessLogOff` in `/etc/mxwaf/retention.json` and takes the whole retention file as unreadable (deleting no events by age): before going back, set the access log's retention back to its defaults in the console, or remove those keys from the file. An older installer keeps only the settings it knows: before going back, remove from `MXWAF_*_EXTRA` any flag the old version lacks, or its programs will not start; after upgrading again, check the lines only the newer version has (such as `MXWAF_ALERTING`, `MXWAF_ALERTING_HOSTS`, `MXWAF_ALERTING_CIDRS`), since those dropped are back at their defaults (alerts off).

## 7. 卸载 / Uninstalling

```sh
sudo /opt/mxwaf/current/packaging/host/uninstall.sh            # 停服务、删程序，保留配置与数据
sudo /opt/mxwaf/current/packaging/host/uninstall.sh --purge    # 连配置、证书、数据库与用户一起删，不可恢复
```

`uninstall.sh` stops the services and removes the programs, keeping configuration and data. With `--purge` it also deletes the configuration, the certificates, the database and the users the installer made; that cannot be undone, and it asks first. PostgreSQL itself stays installed; if it is not running, the database is not dropped, and the script says so.

## 8. 排查 / Troubleshooting

```sh
systemctl status mxwaf-controlplane mxwaf-eventstore mxwaf-events mxwaf-gateway
journalctl -u mxwaf-controlplane -e
```

配置文件写错时，控制面拒收并在日志里说明原因，网关继续使用上一份能用的配置。

A configuration file with a mistake is refused, with the reason in the control plane's log; the gateway keeps the last configuration that worked.
