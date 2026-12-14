# MXWAF

**高性能 WAF 网关 / High-performance WAF gateway**

MXWAF 把入口网关和 Web 应用防火墙合成一个组件：既负责把流量路由到后端服务，也在同一条数据路径上检测并拦截攻击。目标是同时适用于 Kubernetes 和传统（非容器）环境。

MXWAF combines an ingress gateway and a web application firewall in a single component: it routes traffic to backend services and inspects and blocks attacks on the same data path. It targets both Kubernetes and traditional (non-container) environments.

## 状态 / Status

**0.1 是预览版，不推荐用作生产环境的防护。** 它能处理真实流量，但检测有已知的空白、内存有可被未认证请求触发的上限，见 [docs/known-limits.md](docs/known-limits.md)。适合评估、测试环境，以及在生产流量旁以观察模式试用。

**0.1 is a preview and is not recommended for protecting production.** It handles real traffic, but detection has known gaps and memory has a limit that unauthenticated requests can reach; see [docs/known-limits.md](docs/known-limits.md). It is meant for evaluation, test environments, and trying out beside production traffic in observe mode.

**先观察，再拦截。** 出厂默认是观察模式：检查并记录，不拦截。规则集在通用流量上会有误报，先在观察模式下看事件、按路由排除误报（`mxwaf-tune` 可以从事件日志给出建议），确认后再逐个路由改成拦截。

**Observe first, then block.** The factory default is observe mode: requests are inspected and recorded, not blocked. The rule set has false positives on general traffic; watch the events in observe mode, exclude false positives route by route (`mxwaf-tune` suggests exclusions from the event log), and only then switch routes to blocking one at a time.

**判断不了就放行，并留下记录。** 读不懂的请求体、超过检查上限的部分、压缩内容、引擎故障，默认放行而不拒绝，每一次都有事件和计数，可以回看和统计。需要更严的路由可以逐项配回拒绝。规则或语义层在拦截模式下明确命中时照常拦截。

**What cannot be judged passes, and leaves a record.** Bodies that cannot be read, what lies past the inspection limit, compressed content and engine failures pass by default rather than being refused, each time with an event and a count to look back on. Routes that need to be stricter can set each of these back to refusing. Clear findings of the rules or the semantic layer in block mode still block.

## 有什么 / What is there

| 部件 / Component | 说明 / Description |
|---|---|
| 数据面 / Data plane | 上游原版 Envoy，WAF 引擎以动态模块加载，不修改 Envoy 代码。 / Upstream Envoy with the WAF engine loaded as a dynamic module; no patches to Envoy itself. |
| WAF 引擎 / WAF engine | Rust 实现，在代理进程内运行；兼容 ModSecurity 规则语法（以 libmodsecurity v3 与 Coraza 的行为为准），OWASP 核心规则集回归全部通过；语义层分析 SQL 注入、XSS、命令注入、路径穿越与文件包含、模板注入；按 OpenAPI 定义校验请求的上下文层。 / Written in Rust, run inside the proxy process; compatible with the ModSecurity rule language (following libmodsecurity v3 and Coraza), passing the OWASP Core Rule Set regression tests; a semantic layer for SQL injection, XSS, command injection, path traversal and file inclusion, and template injection; a context layer checking requests against OpenAPI definitions. |
| 控制面 / Control plane | Go 实现；Kubernetes 上用 Gateway API（HTTPRoute、GRPCRoute、TLSRoute、TCPRoute、BackendTLSPolicy）与策略 CRD（WAFPolicy、AccessPolicy、AuthPolicy、BackendPolicy）；非容器（文件配置）环境在 0.1 为实验性、未验证，勿用于生产；xDS 双向 TLS。 / Written in Go; Gateway API (HTTPRoute, GRPCRoute, TLSRoute, TCPRoute, BackendTLSPolicy) and policy CRDs (WAFPolicy, AccessPolicy, AuthPolicy, BackendPolicy) on Kubernetes; the non-container (file-based) configuration is experimental and unverified in 0.1, not for production; xDS over mutual TLS. |
| 事件 / Events | 每个判断都可以写事件：标准输出、Kafka，或内置的事件存储（PostgreSQL，只存安全事件，默认保留 7 天）。 / Decisions can be written as events: to standard output, to Kafka, or to the bundled event store (PostgreSQL, security events only, kept 7 days by default). |
| 界面 / Web UI | 由控制面的管理接口提供，用账号密码登录（服务端会话、HttpOnly Cookie、CSRF）；命令行与自动化仍用 Kubernetes 令牌（`Authorization: Bearer`）调管理接口。策略、路由、事件查询。OIDC 登录尚未接入（见 `docs/known-limits.md`）。部分页面标「未实现」。 / Served by the control plane's management API, signed into with an account and password (server-side session, HttpOnly cookie, CSRF); the command line and automation still call the API with Kubernetes tokens (`Authorization: Bearer`). Policies, routes and event queries. OIDC sign-in is not yet connected (see `docs/known-limits.md`). Some pages are marked "not implemented". |

0.1 不包含：外部处理（ext_proc）适配、GraphQL 解析、人机验证与界面的联调。

Not in 0.1: the external processing (ext_proc) adapter, GraphQL parsing, and the human verification wired through the UI.

架构见 [docs/design/architecture.md](docs/design/architecture.md)。

See [docs/design/architecture.md](docs/design/architecture.md) for the architecture.

## 开始 / Getting started

- 安装：[docs/quickstart.md](docs/quickstart.md)（Helm）。
- 已知限制：[docs/known-limits.md](docs/known-limits.md)。
- 指标：[docs/metrics.md](docs/metrics.md)。
- 发布与验签：[docs/release.md](docs/release.md)。

- Install: [docs/quickstart.md](docs/quickstart.md) (Helm).
- Known limits: [docs/known-limits.md](docs/known-limits.md).
- Metrics: [docs/metrics.md](docs/metrics.md).
- Releases and signature checks: [docs/release.md](docs/release.md).

## 构建与测试 / Build and test

需要 Rust（版本由 `rust-toolchain.toml` 钉住）、Go、Node.js 与 Helm；测试语料（OWASP 核心规则集）不入库，先取回再跑测试。根目录的 `make test` 检查引擎、chart 与界面，控制面在 `controlplane/` 下另有自己的 `make test`。界面的依赖安装时不运行安装脚本（`npm ci --ignore-scripts`）。

Rust (at the version pinned in `rust-toolchain.toml`), Go, Node.js and Helm are required. The test corpus (the OWASP Core Rule Set) is not committed; fetch it before running the tests. `make test` at the root checks the engine, the chart and the UI; the control plane has its own `make test` under `controlplane/`. The UI's dependencies are installed without running install scripts (`npm ci --ignore-scripts`).

```sh
scripts/fetch-crs.sh
make test
(cd controlplane && make test)
```

## 许可证 / License

AGPL-3.0，见 [LICENSE](LICENSE)。第三方代码的声明见 `NOTICE-*`。

AGPL-3.0; see [LICENSE](LICENSE). Notices for third-party code are in `NOTICE-*`.
