<p align="center">
  <img src="ui/public/mxwaf-icon-192.png" alt="MXWAF" width="96" height="96">
</p>

<h1 align="center">MXWAF</h1>

<p align="center">
  <strong>云原生 WAF 网关：入口网关与 Web 应用防火墙合一</strong><br>
  <strong>A cloud-native WAF gateway: ingress gateway and web application firewall in one</strong>
</p>

<p align="center">
  <a href="https://github.com/matrixplusio/mxwaf/actions/workflows/ci.yml"><img src="https://github.com/matrixplusio/mxwaf/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue" alt="License: AGPL-3.0"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-0.1%20preview-orange" alt="Version: 0.1 preview"></a>
  <img src="https://img.shields.io/badge/Gateway%20API-v1-326ce5?logo=kubernetes&logoColor=white" alt="Gateway API v1">
  <img src="https://img.shields.io/badge/engine-Rust-b7410e?logo=rust&logoColor=white" alt="Engine: Rust">
  <img src="https://img.shields.io/badge/control%20plane-Go-00add8?logo=go&logoColor=white" alt="Control plane: Go">
</p>

<p align="center">
  <a href="docs/quickstart.md">快速开始 / Quick start</a> ·
  <a href="docs/design/architecture.md">架构 / Architecture</a> ·
  <a href="docs/known-limits.md">已知限制 / Known limits</a> ·
  <a href="CONTRIBUTING.md">参与贡献 / Contributing</a> ·
  <a href="SECURITY.md">安全 / Security</a>
</p>

MXWAF 把入口网关和 Web 应用防火墙做成一个组件：在 Kubernetes 上用 Gateway API 把流量路由到后端服务，并在同一条数据路径上检测、拦截攻击。数据面是上游原版 Envoy，WAF 引擎用 Rust 编写、以动态模块跑在 Envoy 进程里；控制面用 Go 编写，带一个管理界面。

MXWAF builds the ingress gateway and the web application firewall into one component: on Kubernetes it routes traffic to backend services with the Gateway API, and inspects and blocks attacks on the same data path. The data plane is upstream Envoy; the WAF engine is written in Rust and runs inside the Envoy process as a dynamic module; the control plane is written in Go and comes with a web console.

<p align="center">
  <img src="docs/images/console-attack.png" alt="攻击防护页 / Attack protection page" width="900">
  <br><sub>攻击防护页（示例数据）/ The attack protection page (sample data)</sub>
</p>

> [!WARNING]
> **0.1 是预览版，不推荐用作生产环境的防护。** 它能处理真实流量，但检测有已知的空白，内存有可被未认证请求触发的上限，见 [docs/known-limits.md](docs/known-limits.md)。适合评估、测试环境，以及在生产流量旁以观察模式试用。
>
> **0.1 is a preview and is not recommended for protecting production.** It handles real traffic, but detection has known gaps and memory has a limit that unauthenticated requests can reach; see [docs/known-limits.md](docs/known-limits.md). It is meant for evaluation, test environments, and trying out beside production traffic in observe mode.

## 为什么是 MXWAF / Why MXWAF

**网关与 WAF 是同一个组件。** 不用在入口网关前后再串一层 WAF，路由、TLS、认证与攻击检测在同一个代理里完成，配置也是同一套 Gateway API 资源和策略。

**The gateway and the WAF are one component.** No separate WAF layer in front of or behind the ingress gateway: routing, TLS, authentication and attack detection happen in one proxy, configured with one set of Gateway API resources and policies.

**先观察，再拦截。** 出厂默认是观察模式：检查并记录，不拦截。先在观察模式下看事件、按路由排除误报（`mxwaf-tune` 可以从事件日志给出建议，界面里也能对单个事件一键排除），确认后再逐个路由改成拦截。

**Observe first, then block.** The factory default is observe mode: requests are inspected and recorded, not blocked. Watch the events in observe mode, exclude false positives route by route (`mxwaf-tune` suggests exclusions from the event log, and the console can exclude a single event in one step), and only then switch routes to blocking one at a time.

**判断不了就放行，并留下记录。** 读不懂的请求体、超过检查上限的部分、压缩内容、引擎故障，默认放行而不拒绝，每一次都有事件和计数，可以回看和统计。需要更严的路由可以逐项配回拒绝；规则或语义层在拦截模式下明确命中时照常拦截。

**What cannot be judged passes, and leaves a record.** Bodies that cannot be read, what lies past the inspection limit, compressed content and engine failures pass by default rather than being refused, each time with an event and a count to look back on. Routes that need to be stricter can set each of these back to refusing; clear findings of the rules or the semantic layer in block mode still block.

## 功能 / Features

### 网关 / Gateway

- **Gateway API**：HTTPRoute、GRPCRoute、TLSRoute、TCPRoute、BackendTLSPolicy、ReferenceGrant；每建一个 Gateway，控制面就为它起一套代理。/ HTTPRoute, GRPCRoute, TLSRoute, TCPRoute, BackendTLSPolicy and ReferenceGrant; the control plane starts a proxy for every Gateway.
- **路由**：重定向（含 HTTP 跳 HTTPS）、改请求与响应头、URL 改写、按权重分流、流量镜像、固定响应。/ **Routing**: redirects (HTTP to HTTPS included), request and response header changes, URL rewrites, weighted splits, mirroring, direct responses.
- **协议**：HTTP/1.1、HTTP/2、gRPC、gRPC-Web、WebSocket、TLS 终结与透传、TCP。/ **Protocols**: HTTP/1.1, HTTP/2, gRPC, gRPC-Web, WebSocket, TLS termination and passthrough, TCP.
- **后端**：负载均衡算法、熔断、异常剔除、健康检查、会话保持、到后端的 TLS。/ **Backends**: load-balancing algorithms, circuit breaking, outlier detection, health checks, session persistence, TLS to backends.
- **认证**：客户端证书（mTLS）、JWT、外部认证（ext_authz）、OIDC 登录。/ **Authentication**: client certificates (mTLS), JWT, external authorization (ext_authz), OIDC sign-in.
- **可观测**：访问日志、OpenTelemetry 追踪、Prometheus 指标；响应压缩、CORS、PROXY 协议与可信代理。/ **Observability**: access logs, OpenTelemetry tracing, Prometheus metrics; response compression, CORS, the PROXY protocol and trusted proxies.

### WAF 检测 / WAF detection

- **规则**：兼容 ModSecurity 规则语法（以 libmodsecurity v3 与 Coraza 的行为为准），OWASP 核心规则集回归全部通过；可按路由排除规则与位置。/ **Rules**: compatible with the ModSecurity rule language (following libmodsecurity v3 and Coraza), passing the OWASP Core Rule Set regression tests; rules and locations can be excluded per route.
- **语义层**：分析 SQL 注入、XSS、命令注入、路径穿越与文件包含、模板注入。/ **Semantic layer**: analyses SQL injection, XSS, command injection, path traversal and file inclusion, and template injection.
- **上下文层**：按 OpenAPI 定义校验请求。/ **Context layer**: checks requests against OpenAPI definitions.
- **行为层**：按来源的频率限制、封禁、人机验证（工作量证明，浏览器自动完成）；等候室。/ **Behaviour layer**: per-source rate limits, bans, human verification (proof of work, solved by the browser); a waiting room.
- **访问控制**：IP 允许与拒绝名单、可复用的 IP 组。/ **Access control**: IP allow and deny lists, reusable IP groups.

### 运维与界面 / Operations and console

- **管理界面**：应用、网关、攻击事件、规则、名单、频率限制、人机验证与设置；账号密码登录（服务端会话、HttpOnly Cookie、CSRF），命令行与自动化用 Kubernetes 令牌。/ **Web console**: applications, gateways, attack events, rules, lists, rate limits, human verification and settings; account sign-in (server-side session, HttpOnly cookie, CSRF), with Kubernetes tokens for the command line and automation.
- **事件**：写到标准输出、Kafka，或内置的事件存储（PostgreSQL，只存安全事件，默认保留 7 天）。/ **Events**: to standard output, to Kafka, or to the bundled event store (PostgreSQL, security events only, kept 7 days by default).
- **告警**：Webhook、邮件、飞书、企业微信。/ **Alerts**: webhooks, email, Feishu, WeCom.
- **多租户**：按命名空间授权、配额与用量、审计日志。/ **Multi-tenancy**: authorization by namespace, quotas and usage, an audit log.
- **Linux 主机版**：不用 Kubernetes，二进制加 systemd，配置文件由管理界面读写（站点、路由、证书、名单、跳转、监听器参数），带访问日志（查询、按请求 ID 关联 WAF 事件、导出）、流量统计与地区库、两步验证与 API 令牌。/ **Linux host edition**: no Kubernetes, binaries and systemd, with the configuration file read and written by the console (sites, routes, certificates, lists, redirects, listener parameters), an access log (search, WAF events joined by request ID, export), traffic statistics with a region database, two-step verification and API tokens.

0.1 不包含：外部处理（ext_proc）适配、GraphQL 解析。部分页面标「未实现」。主机版只在 Rocky Linux 9 上实测过，其他系统见 [packaging/host/README.md](packaging/host/README.md)。

Not in 0.1: the external processing (ext_proc) adapter and GraphQL parsing. Some pages are marked "not implemented". The host edition is tested on Rocky Linux 9 only; for other systems see [packaging/host/README.md](packaging/host/README.md).

## 截图 / Screenshots

截图用的是界面自带的示例数据，地址都是文档专用地址。

The screenshots use the console's built-in sample data; addresses are documentation addresses.

<table>
  <tr>
    <td width="50%"><img src="docs/images/console-apps.png" alt="应用 / Applications"><br><sub>应用：每个应用的防护模式、请求与拦截 / Applications: protection mode, requests and blocks per application</sub></td>
    <td width="50%"><img src="docs/images/console-screen.png" alt="大屏 / Wall screen"><br><sub>大屏：攻击来源与实时攻击 / Wall screen: attack sources and live attacks</sub></td>
  </tr>
</table>

## 架构 / Architecture

<p align="center">
  <img src="docs/images/architecture.svg" alt="MXWAF 架构 / MXWAF architecture" width="880">
</p>

详见 [docs/design/architecture.md](docs/design/architecture.md)。

See [docs/design/architecture.md](docs/design/architecture.md) for the details.

## 快速开始 / Quick start

完整步骤见 [docs/quickstart.md](docs/quickstart.md)，下面是梗概。前置条件：Kubernetes 1.30 以上，已装 Gateway API 标准 CRD，以及 cert-manager（必需，用来给每个网关签 xDS 客户端证书）。

The full steps are in [docs/quickstart.md](docs/quickstart.md); this is the outline. You need Kubernetes 1.30 or later with the standard Gateway API CRDs, and cert-manager (required: it issues each gateway's xDS client certificate).

**1. 构建镜像 / Build the images.** 0.1 不发布预构建镜像。/ 0.1 ships no prebuilt images.

```sh
REGISTRY=registry.example.com/mxwaf
VERSION=$(cat VERSION)
scripts/fetch-crs.sh
docker build -f deploy/Dockerfile --target gateway \
  --build-context crs=third_party/coreruleset \
  --build-arg VERSION="$VERSION" -t "$REGISTRY/mxwaf-gateway:$VERSION" .
docker build -f controlplane/Dockerfile --build-context repo=. \
  --build-arg VERSION="$VERSION" -t "$REGISTRY/mxwaf-controlplane:$VERSION" controlplane
```

**2. 安装 / Install.** 先按 quickstart 第 2 节准备 xDS 证书，再装 chart。/ Prepare the xDS certificates (section 2 of the quick start), then install the chart.

```sh
helm install mxwaf deploy/helm/mxwaf -n mxwaf -f values.local.yaml
```

**3. 建 Gateway 与路由 / Create a Gateway and a route.**

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: { name: edge, namespace: infra }
spec:
  gatewayClassName: mxwaf
  listeners:
    - { name: http, port: 80, protocol: HTTP, allowedRoutes: { namespaces: { from: All } } }
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: shop, namespace: shop }
spec:
  parentRefs: [{ name: edge, namespace: infra }]
  hostnames: ["shop.example.com"]
  rules:
    - backendRefs: [{ name: web, port: 80 }]
```

**4. 看过事件后再打开拦截 / Turn blocking on once the events look right.**

```yaml
apiVersion: mxwaf.matrixplus.io/v1alpha1
kind: WAFPolicy
metadata: { name: system, namespace: infra }
spec:
  targetRef: { group: gateway.networking.k8s.io, kind: Gateway, name: edge }
  mode: Block
```

### Linux 主机 / On a Linux host

主机版没有预构建的包，用 `scripts/package-host.sh` 出包，在目标机上运行安装脚本；首个管理员口令在 `/etc/mxwaf/admin-password`，管理界面默认只在本机 `https://127.0.0.1:9444`。完整步骤见 [packaging/host/README.md](packaging/host/README.md)。

There are no prebuilt host packages: build one with `scripts/package-host.sh` and run the installer on the target host; the first administrator's password is in `/etc/mxwaf/admin-password`, and the console listens on `https://127.0.0.1:9444` on the host by default. The full steps are in [packaging/host/README.md](packaging/host/README.md).

```sh
sudo ./packaging/host/install.sh
```

## 文档 / Documentation

| 文档 / Document | 内容 / Contents |
|---|---|
| [docs/quickstart.md](docs/quickstart.md) | 安装与第一条路由 / Install and the first route |
| [docs/known-limits.md](docs/known-limits.md) | 已知限制与缓解 / Known limits and mitigations |
| [docs/operations.md](docs/operations.md) | 运维、备份与恢复 / Operations, backup and restore |
| [docs/upgrading.md](docs/upgrading.md) | 升级说明 / Upgrading |
| [docs/metrics.md](docs/metrics.md) | 指标 / Metrics |
| [docs/release.md](docs/release.md) | 发布与验签 / Releases and signature checks |
| [packaging/host/README.md](packaging/host/README.md) | 主机版安装 / Installing the host edition |
| [docs/design/](docs/design/) | 各部分的设计 / Design of each part |

## 路线图 / Roadmap

以下在规划中，还没有排期。/ Planned, not yet scheduled.

- 语义引擎逐类接手检测，出厂默认不再依赖规则集 / The semantic engine taking over detection class by class, so the factory default no longer relies on the rule set
- 按国家或地区放行与拦截 / Allowing and blocking by country or region
- 业务站点的更多认证方式（如 Basic）/ More sign-in methods for protected sites (Basic, for example)
- 报表 / Reports
- 钉钉告警 / DingTalk alerts
- 日志推送 / Log shipping
- 管理接口的 MCP 服务端 / An MCP server for the management API
- 主机版多机集群 / Clusters of hosts for the host edition
- 控制台 SSO 登录 / SSO sign-in to the console
- 外部处理（ext_proc）适配与 GraphQL 解析 / The external processing (ext_proc) adapter and GraphQL parsing

## 参与贡献 / Contributing

欢迎提议题和合并请求。动手之前请先读 [CONTRIBUTING.md](CONTRIBUTING.md)：分支与提交、合并前的检查、编码与依赖规范都在里面。问题与建议请提 [GitHub Issues](https://github.com/matrixplusio/mxwaf/issues)。**安全漏洞请不要公开提**，按 [SECURITY.md](SECURITY.md) 私下报告。

Issues and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first: branches and commits, the checks before merging, and the coding and dependency conventions are there. Questions and suggestions go to [GitHub Issues](https://github.com/matrixplusio/mxwaf/issues). **Please do not report vulnerabilities in public**; report them privately as described in [SECURITY.md](SECURITY.md).

### 构建与测试 / Build and test

需要 Rust（版本由 `rust-toolchain.toml` 钉住）、Go、Node.js 与 Helm。测试语料（OWASP 核心规则集）不入库，先取回再跑测试。根目录的 `make test` 检查引擎、chart 与界面，控制面在 `controlplane/` 下另有自己的 `make test`。界面的依赖安装时不运行安装脚本（`npm ci --ignore-scripts`）。

Rust (at the version pinned in `rust-toolchain.toml`), Go, Node.js and Helm are required. The test corpus (the OWASP Core Rule Set) is not committed; fetch it before running the tests. `make test` at the root checks the engine, the chart and the UI; the control plane has its own `make test` under `controlplane/`. The UI's dependencies are installed without running install scripts (`npm ci --ignore-scripts`).

```sh
scripts/fetch-crs.sh
make test
(cd controlplane && make test)
```

### 贡献者 / Contributors

<a href="https://github.com/matrixplusio/mxwaf/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=matrixplusio/mxwaf" alt="贡献者 / Contributors">
</a>

## 许可证 / License

AGPL-3.0，见 [LICENSE](LICENSE)。第三方代码的声明见 `NOTICE-*`。

AGPL-3.0; see [LICENSE](LICENSE). Notices for third-party code are in `NOTICE-*`.
