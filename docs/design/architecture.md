# MXWAF 架构设计 / Architecture Design

**状态 / Status**：已评审通过；2026-10-13 按「云原生下一代 WAF」的定位修订 / Reviewed and accepted; revised on 2026-10-13 for the "cloud-native next-generation WAF" positioning
**日期 / Date**：2026-10-13

每一节先中文、后英文，两者内容一致。标注「未验证」的条目是尚未通过实测或源码确认的假设，不能当作结论引用。

Each section is written in Chinese first, then English, with the same content. Items marked "unverified" are assumptions not yet confirmed by measurement or source review and must not be cited as conclusions.

---

## 1. 目标与非目标 / Goals and non-goals

**目标**

- 入口网关与 WAF 合一：一个组件既路由流量，又在同一条数据路径上检测并拦截攻击。
- 下一代检测：不只靠规则。规则、语义、上下文、行为四类检测各自给出信号，由决策层综合裁决，每个裁决都能说明是哪些信号造成的（第 4a 节）。
- 可验证：每一项能力都对应公开的、别人可以复跑的测试与结果（第 10 节）。
- 同一套软件适用于 Kubernetes 和传统（非容器）环境。
- 不依赖任何云厂商负载均衡器的专有能力，任何能跑容器或进程的地方都能部署。
- 新接入的服务默认受保护；豁免必须显式声明并可审计。
- 配置以自带界面为主；在 Kubernetes 上配置同时是标准的集群资源，想用命令行或 Git 管理的人可以直接用，但不是必需。
- 性能：关闭 WAF 时转发性能与同类 Envoy 网关持平；开启 WAF 后的延迟增量有明确上限（数值在首次基准测试后确定）。

**非目标（第一期不做）**

- 服务之间的流量治理（服务网格）。
- HTTP/3、流量镜像、故障注入。
- 自行训练的机器学习评分（核心完成后再评估）。
- 页面动态加密。

**Goals**

- Gateway and WAF in one: a single component routes traffic and inspects and blocks attacks on the same data path.
- Next-generation detection: not rules alone. Rule-based, semantic, contextual and behavioural detection each produce signals, a decision layer combines them into a verdict, and every verdict can name the signals behind it (section 4a).
- Verifiable: every capability is backed by a public test and result that anyone can re-run (section 10).
- The same software serves Kubernetes and traditional (non-container) environments.
- No dependency on any cloud vendor's proprietary load-balancer features; deployable anywhere a container or process can run.
- Newly onboarded services are protected by default; exemptions must be declared explicitly and are auditable.
- Configuration is done mainly through the built-in UI; on Kubernetes it is at the same time ordinary cluster resources, so those who prefer the command line or Git can use them directly, but nobody has to.
- Performance: with the WAF off, forwarding performance on par with comparable Envoy-based gateways; with the WAF on, a defined upper bound on added latency (figures to be set after the first benchmark).

**Non-goals (not in phase one)**

- Service-to-service traffic management (service mesh).
- HTTP/3, traffic mirroring, fault injection.
- A machine-learning score trained in-house (to be reconsidered once the core is done).
- Dynamic page encryption.

---

## 2. 总体架构 / Overall architecture

```
                 +-------------------- control plane (Go) --------------------+
 UI / API  --->  |  Gateway API + policy CRDs  |  file config (non-k8s)       |
                 |  validate -> translate -> xDS                              |
                 +------------------------------+-----------------------------+
                                                |
                                                v
 L4 load balancer --> data plane: upstream Envoy + in-process WAF module (Rust) --> backends
                                                |
                                                +--> access / security events --> log sinks (Kafka first)
```

| 部件 | 语言 | 职责 |
|---|---|---|
| 数据面 | 上游 Envoy（不修改其代码） | 连接管理、TLS、HTTP 解析、路由、限速、转发 |
| WAF 模块 | Rust | 作为 Envoy 原生模块（dynamic module）在代理进程内运行，执行规则并给出裁决 |
| 规则引擎 | Rust（独立库） | 解析并执行 ModSecurity 规则语法；不依赖 Envoy，可单独测试、单独嵌入 |
| 控制面 | Go | 读取声明式配置，校验后翻译成 Envoy 配置并下发 |
| 外部处理适配 | Rust | 同一个规则引擎以 ext_proc 服务的形式提供，给无法加载模块的托管负载均衡器使用 |
| 管理界面 | TypeScript（React + Next.js） | 查看事件、管理策略与规则、切换观测 / 拦截 |

| Component | Language | Responsibility |
|---|---|---|
| Data plane | Upstream Envoy (unpatched) | Connection handling, TLS, HTTP parsing, routing, rate limiting, forwarding |
| WAF module | Rust | Runs inside the proxy process as an Envoy dynamic module; evaluates rules and returns a verdict |
| Rule engine | Rust (standalone library) | Parses and evaluates the ModSecurity rule language; independent of Envoy so it can be tested and embedded on its own |
| Control plane | Go | Reads declarative configuration, validates it, translates it into Envoy configuration and pushes it |
| External processing adapter | Rust | The same rule engine exposed as an ext_proc service for managed load balancers that cannot load modules |
| Management UI | TypeScript (React + Next.js) | View events, manage policies and rules, switch between observe and block |

---

## 3. 关键决策与理由 / Key decisions and rationale

| 决策 | 理由 |
|---|---|
| 数据面用 Envoy，不自写代理 | 自己实现 HTTP 解析容易产生与后端不一致的解析差异（请求走私），而这正是绕过 WAF 的常见手法；成熟代理在协议覆盖和性能上也无法在短期内追平 |
| WAF 跑在代理进程内，而不是外部服务 | 省掉每个请求一次网络往返；Envoy 文档称原生模块可以不拷贝地访问请求头与请求体 |
| 模块用 Rust 而不是 C++ | 模块与 Envoy 同进程、同地址空间，没有隔离；规则引擎持续解析攻击者构造的输入，内存安全错误会直接变成漏洞或进程崩溃 |
| 规则引擎自研，兼容 ModSecurity 规则语法 | 可以直接使用 OWASP 核心规则集；现有纯 Rust 实现经源码评估不适合作为生产依赖（见第 9 节） |
| 规则引擎做成不依赖 Envoy 的独立库 | 进程内模块、ext_proc 服务、离线测试三种用法共用一份代码 |
| 控制面自研，不基于现有网关项目分叉 | 避免长期维护分叉；策略模型（第 6 节）是本项目的核心差异 |

| Decision | Rationale |
|---|---|
| Envoy as the data plane; no home-grown proxy | A custom HTTP parser tends to disagree with backends on how a request is framed (request smuggling), which is a common way to bypass a WAF; a mature proxy also cannot be matched on protocol coverage and performance in the short term |
| The WAF runs inside the proxy process, not as an external service | Removes one network round trip per request; Envoy's documentation states that dynamic modules can access headers and bodies without copying |
| The module is written in Rust, not C++ | The module shares the process and address space with Envoy, with no isolation; the rule engine continuously parses attacker-controlled input, so a memory-safety bug becomes a vulnerability or a process crash |
| A purpose-built rule engine, compatible with the ModSecurity rule language | The OWASP Core Rule Set can be used directly; a source review found the existing pure-Rust implementation unsuitable as a production dependency (see section 9) |
| The rule engine is a standalone library with no Envoy dependency | The in-process module, the ext_proc service and offline testing share one code base |
| A purpose-built control plane rather than a fork of an existing gateway project | Avoids maintaining a long-lived fork; the policy model (section 6) is this project's core difference |

---

## 4. 请求处理流程 / Request processing

1. Envoy 完成 TLS 终止与 HTTP 解析，匹配路由。
2. 访问控制：IP 黑白名单、地域封禁、回源身份校验、限速。这一步不需要规则引擎，先执行以尽早拒绝。
3. WAF 请求头阶段：对请求行与请求头执行规则。
4. WAF 请求体阶段：按第 5 节的上限读取并检测请求体。
5. 转发到后端。
6. WAF 响应头阶段：对响应头执行规则。响应体检测默认关闭。
7. 记录访问与安全事件。

WebSocket：握手请求按上述流程处理；升级之后的数据帧不经过规则引擎，只受连接数与速率限制。纯 TCP 路由不经过规则引擎。

1. Envoy terminates TLS, parses HTTP and matches a route.
2. Access control: IP allow and deny lists, geo blocking, origin authentication, rate limiting. This step does not need the rule engine and runs first so that requests can be rejected early.
3. WAF request-header phase: rules are evaluated against the request line and headers.
4. WAF request-body phase: the body is read and inspected within the limits in section 5.
5. The request is forwarded to the backend.
6. WAF response-header phase: rules are evaluated against response headers. Response-body inspection is off by default.
7. Access and security events are recorded.

WebSocket: the handshake request follows the flow above; frames after the upgrade bypass the rule engine and are subject only to connection and rate limits. Plain TCP routes bypass the rule engine.

---

## 4a. 检测分层 / Detection layers

| 层 | 做什么 | 输出 |
|---|---|---|
| 协议 | Envoy 解析 HTTP 一次；拒绝有歧义的帧；路径规范化；请求头上限 | 规范化后的请求 |
| 解析 | 请求体严格解析（表单、multipart、JSON、XML、GraphQL）；有歧义就置错误标志，不猜 | 参数、文件元信息、解析错误 |
| 规则 | 兼容 ModSecurity 规则语法，运行 OWASP 核心规则集 | 规则命中信号 |
| 语义 | 递归解码后，判断一个值是不是某种语言的可执行片段：SQL、HTML / JavaScript、Shell、路径、模板与表达式 | 语义信号，带语言与置信度 |
| 上下文 | 按接口定义（OpenAPI）校验；参数画像由离线统计生成、人确认后生效 | 违反定义的信号 |
| 行为 | 同一来源跨请求累计：攻击信号总量、扫描与枚举、登录失败 | 来源级信号 |
| 决策 | 综合信号给出裁决；观测或拦截；可选的响应动作包括拒绝、质询、临时封禁 | 裁决与解释 |

各层不各自拦截。规则检出高、误报也高；语义误报低、覆盖的语言有限；两者同时命中才是高置信，只有一个命中时可以只记分并交给行为层累计。这是降低误报的主要手段。

行为层的计数默认保存在每个副本本地，不依赖外部存储；需要多副本精确一致时可以接一个共享存储（可选）。除此之外数据面没有状态。

质询（人机验证）按客户端类型处理：浏览器与内嵌页面走页面质询；原生应用与接口调用方无法完成页面质询，对它们返回机器可读的响应，由应用侧的凭证或集成组件应答，或者按策略直接限速、拒绝。策略按路由声明客户端类型。

引擎内部设计见 [engine.md](engine.md)，各类规避手法的对策见 [detection.md](detection.md)。

| Layer | What it does | Output |
|---|---|---|
| Protocol | Envoy parses HTTP once; ambiguous framing is rejected; paths are normalised; header limits apply | The normalised request |
| Parsing | Strict body parsing (forms, multipart, JSON, XML, GraphQL); anything ambiguous sets an error flag instead of being guessed | Arguments, file metadata, parse errors |
| Rules | ModSecurity-compatible rule language, running the OWASP Core Rule Set | Rule-match signals |
| Semantic | After recursive decoding, decides whether a value is an executable fragment of some language: SQL, HTML / JavaScript, shell, paths, templates and expressions | Semantic signals with language and confidence |
| Context | Validation against the API definition (OpenAPI); parameter profiles are produced by offline statistics and take effect only after a person confirms them | Definition-violation signals |
| Behaviour | Accumulation per source across requests: total attack signals, scanning and enumeration, login failures | Source-level signals |
| Decision | Combines the signals into a verdict; observe or block; the available responses include reject, challenge and temporary ban | The verdict and its explanation |

The layers do not block on their own. Rules detect a lot and also raise many false positives; semantic analysis raises few and covers a limited set of languages; only when both agree is confidence high, and when just one fires the request can merely be scored and left to the behaviour layer to accumulate. This is the main way false positives are brought down.

The behaviour layer keeps its counters locally in each replica by default and needs no external store; a shared store can be attached (optionally) when replicas must agree exactly. Apart from that the data plane holds no state.

A challenge (human verification) depends on the kind of client: browsers and embedded pages get a page challenge; native apps and API callers cannot complete one, so they receive a machine-readable response that the app answers with a credential or an integration component, or they are simply rate-limited or rejected, as the policy says. A policy declares the kind of client per route.

For the engine's internals see [engine.md](engine.md); for counter-measures to each class of evasion see [detection.md](detection.md).

---

## 5. 请求体与响应体 / Request and response bodies

把攻击载荷放在检测上限之后是公开的绕过手法，所以默认行为必须是安全的，放宽必须显式配置。

| 设置 | 默认值 | 说明 |
|---|---|---|
| 请求体最大允许值 | 不限 | 配了才拒绝；超过检测上限的部分转发、不缓冲；按路由可调 |
| 非文件内容检测上限 | 1 MB | 表单字段、JSON、XML 等需要解析的内容；按路由可调 |
| 超过检测上限时的动作 | 只检测前面部分 | 其余放行并计数；可按路由改为「视为命中一条专用规则」 |
| 上传的文件内容 | 不经过规则引擎 | 流式转发、不占内存；只检查文件名、类型与大小。大文件场景由使用者按路由配置上限 |
| 响应头检测 | 开启 | |
| 响应体检测 | 关闭 | 按路由可开，开启时必须限定内容类型与大小上限 |

规则引擎以字节而非字符串为基础处理所有值，避免二进制内容与字节级检测失真。解析失败或超限时设置错误标志并交给规则判断，不静默截断。

Placing a payload beyond the inspection limit is a publicly documented bypass technique, so the default must be safe and any relaxation must be configured explicitly.

| Setting | Default | Notes |
|---|---|---|
| Maximum request body size | none | Rejected only when set; what is past the inspection limit is forwarded unbuffered; adjustable per route |
| Inspection limit for non-file content | 1 MB | Content that must be parsed, such as form fields, JSON and XML; adjustable per route |
| Action when the inspection limit is exceeded | Inspect the first part | The rest passes and is counted; can be changed per route to a match on a dedicated rule |
| Uploaded file content | Not passed through the rule engine | Streamed without buffering; only the file name, type and size are checked. For large-file use cases the operator sets the limits per route |
| Response-header inspection | On | |
| Response-body inspection | Off | Can be enabled per route; when enabled, content types and a size limit must be specified |

The rule engine handles all values as bytes rather than strings, so that binary content and byte-level checks are not distorted. On a parse failure or an exceeded limit it sets an error flag and lets the rules decide; it does not silently truncate.

---

## 6. 策略模型 / Policy model

- 路由使用 Gateway API 的标准资源（GatewayClass、Gateway、HTTPRoute、GRPCRoute）。
- 安全能力通过策略资源表达：WAF 策略、限速策略、访问控制策略、回源身份校验策略。
- 策略可以挂在三层：Gateway、命名空间、单条路由。越具体的优先。
- 挂在 Gateway 上的策略自动作用于其下所有路由，因此新路由无需任何额外配置即受保护。
- 豁免（关闭检测、排除规则、放宽上限）必须在更具体的一层显式写出，并出现在审计记录里。
- 每条 WAF 策略有两种模式：**观测**（只记录）与**拦截**。新接入默认为观测；长期停留在观测模式会产生告警，避免「以为有防护，其实只在记录」。
- 传统环境没有 Kubernetes 时，用文件表达同样的模型，由控制面读取。

- Routing uses the standard Gateway API resources (GatewayClass, Gateway, HTTPRoute, GRPCRoute).
- Security features are expressed as policy resources: WAF policy, rate-limit policy, access-control policy, origin-authentication policy.
- A policy can attach at three levels: Gateway, namespace, or a single route. The more specific level wins.
- A policy attached to a Gateway applies to every route under it, so a new route is protected without any extra configuration.
- Exemptions (disabling inspection, excluding rules, raising limits) must be written explicitly at a more specific level and appear in the audit trail.
- Each WAF policy has two modes: **observe** (log only) and **block**. New onboardings default to observe; staying in observe mode for a long time raises an alert, to avoid believing a service is protected when it is only being logged.
- In traditional environments without Kubernetes, the same model is expressed in files read by the control plane.

---

## 7. 故障处理 / Failure handling

| 情况 | 行为 |
|---|---|
| 规则引擎处理单个请求时出错或超时 | 默认放行该请求；按路由可改为拒绝。每次放行都计数并可告警，不允许静默放行 |
| 规则文件加载失败（语法错误等） | 拒绝新规则，继续使用上一版，并告警；不会带着不完整的规则集运行 |
| 规则中存在引擎无法执行的部分 | 加载时逐条列出并告警，不静默跳过 |
| 模块触发 Rust panic | 由 SDK 在边界拦截，只终止受影响的请求 |
| 控制面不可用 | 数据面沿用最后一次下发的配置继续工作 |

模块与 Envoy 同进程，内存错误会影响整个代理进程。应对措施：引擎不使用 unsafe 代码、持续做模糊测试、数据面多副本部署。

| Situation | Behaviour |
|---|---|
| The rule engine fails or times out on a single request | The request is allowed by default; this can be changed per route to reject. Every such pass is counted and can raise an alert; silent passes are not permitted |
| A rule file fails to load (syntax error and the like) | The new rules are rejected, the previous version stays in use, and an alert is raised; the gateway never runs with a partial rule set |
| A rule contains something the engine cannot execute | Listed item by item at load time with a warning; never skipped silently |
| The module triggers a Rust panic | Caught at the boundary by the SDK; only the affected request is terminated |
| The control plane is unavailable | The data plane keeps running on the last configuration it received |

The module shares a process with Envoy, so a memory error affects the whole proxy process. Mitigations: no unsafe code in the engine, continuous fuzzing, and multiple data-plane replicas.

---

## 8. 1.0 功能范围 / Scope of 1.0

**网关**：HTTP/1.1、HTTP/2、gRPC、WebSocket；TLS 终止与证书自动加载；按主机名、路径、请求头路由；权重分流、超时、重试、健康检查。

**安全**：第 4a 节的全部检测层（规则、语义、上下文、行为）与决策层；按源 IP 与按路由限速；回源身份校验（密钥请求头或双向 TLS）；IP 黑白名单与地域封禁；质询。

**管理**：自带界面；规则与配置热更新且不断开现有连接；结构化访问日志与安全事件。日志输出为可插拔接口，第一期实现 Kafka，后续可加入搜索引擎、对象存储等。

**Gateway**: HTTP/1.1, HTTP/2, gRPC, WebSocket; TLS termination with automatic certificate loading; routing by host, path and header; weighted traffic splitting, timeouts, retries, health checks.

**Security**: every detection layer of section 4a (rules, semantic, context, behaviour) and the decision layer; rate limiting per source IP and per route; origin authentication (shared-secret header or mutual TLS); IP allow and deny lists and geo blocking; challenges.

**Management**: a built-in UI; hot reload of rules and configuration without dropping existing connections; structured access logs and security events. Log output is a pluggable interface; phase one implements Kafka, with search engines, object storage and others to follow.

---

## 9. 规则引擎的要求 / Rule-engine requirements

引擎的内部设计与当前实现状态见 [engine.md](engine.md)。

以下要求来自对一个现有纯 Rust 实现的源码评估：它能加载完整的核心规则集，但在这些方面存在缺口，这些也是工作量最容易被低估的部分。

- 与 ModSecurity 的语义对齐：规则链、跨阶段跳转、默认动作继承、运行时控制指令（含按标签排除）、捕获、多次匹配、宏展开，以及每个操作符与转换函数的边界行为。
- 请求体：第 5 节的上限与流式处理；multipart 的严格解析。
- 正则：核心规则集中使用回溯特性的规则必须有明确处理方式（改写或第二引擎），不能跳过；正则预编译，请求路径上不得临时编译；有输入长度与耗时上限。**未验证**：核心规则集当前版本有多少条规则依赖回溯特性。
- SQL 注入与跨站脚本检测：需要对 libinjection 的忠实实现，并与原版逐用例做差分测试。**未验证**：libinjection 的许可证。
- 执行模型：规则预编译并在线程间共享；每个请求不拷贝规则集；尽量减少每请求的内存分配。
- 加载期报告：无法解析的正则、未实现的变量、不支持的指令逐条报出。

For the engine's internal design and its current state see [engine.md](engine.md).

The following requirements come from a source review of an existing pure-Rust implementation: it can load the full Core Rule Set but has gaps in these areas, which are also the parts whose effort is most easily underestimated.

- Semantic alignment with ModSecurity: rule chains, cross-phase skips, default-action inheritance, runtime control directives (including exclusion by tag), capture, multi-match, macro expansion, and the edge behaviour of every operator and transformation.
- Request bodies: the limits and streaming in section 5; strict multipart parsing.
- Regular expressions: Core Rule Set rules that use backtracking features must be handled explicitly (rewritten or run on a second engine), never skipped; patterns are precompiled and never compiled on the request path; input length and time are bounded. **Unverified**: how many rules in the current Core Rule Set depend on backtracking features.
- SQL injection and cross-site scripting detection: a faithful implementation of libinjection is required, differential-tested case by case against the original. **Unverified**: the licence of libinjection.
- Execution model: rules are precompiled and shared across threads; the rule set is not copied per request; per-request allocations are kept to a minimum.
- Load-time reporting: unparseable patterns, unimplemented variables and unsupported directives are reported one by one.

---

## 10. 验收与测试 / Acceptance and testing

- **规则集回归**：用核心规则集自带的回归用例与其测试工具，对整个网关做端到端测试（按 HTTP 状态码判定）。通过率达到 99% 以上才允许开启拦截；未通过的用例逐条入库并说明原因；用例版本固定，门槛只升不降。
- **差分测试**：同一批请求同时交给本引擎与一个成熟的参考实现，裁决不一致即为缺陷。
- **误报率**：在公开的正常流量样本上度量，「只用规则」与「规则加语义」并列报告。它与回归通过率并列为验收指标。
- **模糊测试**：规则解析器、各请求体解析器、各转换函数持续做模糊测试。
- **性能基准**：同一套机器与后端，对比四组——现有 Envoy 系入口网关、云厂商托管网关、MXWAF 关闭 WAF、MXWAF 开启 WAF。指标为中位数与 99 分位延迟、单核吞吐。基准在测量前先断言规则确实被执行。延迟增量的上限数字在首次基准后写入本文档。

- **Rule-set regression**: the Core Rule Set's own regression cases and test tool are run end to end against the whole gateway (judged by HTTP status code). Blocking may be enabled only at a pass rate of 99% or higher; every failing case is recorded in the repository with an explanation; the case version is pinned and the threshold only moves up.
- **Differential testing**: the same requests are given to this engine and to a mature reference implementation; any difference in verdict is a defect.
- **False-positive rate**: measured on a public sample of legitimate traffic and reported side by side for "rules only" and "rules plus semantic analysis". It is an acceptance metric alongside the regression pass rate.
- **Fuzzing**: the rule parser, every body parser and every transformation are fuzzed continuously.
- **Performance benchmark**: on the same machines and backends, four configurations are compared — an existing Envoy-based ingress gateway, a cloud vendor's managed gateway, MXWAF with the WAF off, and MXWAF with the WAF on. Metrics are median and 99th-percentile latency and single-core throughput. The benchmark asserts that rules actually ran before measuring. The upper bound on added latency is recorded in this document after the first benchmark.

---

## 11. 风险与未验证项 / Risks and unverified items

| 项 | 状态 |
|---|---|
| Envoy 原生模块机制较新（1.34 引入），近期仍有与 Rust SDK 相关的内存生命周期问题在修复 | 需要固定 Envoy 版本，升级时重新编译并回归；具体问题尚未逐条阅读 |
| 原生模块相对内置扩展的实际开销 | 未验证，文档未给出数字 |
| 托管负载均衡器经 ext_proc 回调时能否直接拒绝请求 | 已在一个托管 Kubernetes 环境实测可以；其它云未测 |
| 进程内规则引擎在完整核心规则集下的单请求耗时 | 未验证，目前没有可信的公开数字 |
| 规则引擎的工作量 | 最大的不确定项；见第 9 节 |

| Item | Status |
|---|---|
| Envoy's dynamic-module mechanism is recent (introduced in 1.34), and memory-lifetime issues involving the Rust SDK were still being fixed recently | The Envoy version must be pinned, with a rebuild and regression run on every upgrade; the individual issues have not been read one by one |
| Actual overhead of a dynamic module compared with a built-in extension | Unverified; the documentation gives no figures |
| Whether a managed load balancer calling out over ext_proc can reject a request directly | Confirmed by test on one managed Kubernetes platform; other clouds not tested |
| Per-request cost of an in-process rule engine under the full Core Rule Set | Unverified; no trustworthy public figure exists yet |
| Effort required for the rule engine | The largest uncertainty; see section 9 |

---

## 12. 验收关口 / Acceptance gates

1.0 不分期。下面四个关口按依赖顺序排列，每一个都有可以复跑的判定条件。

| 关口 | 条件 |
|---|---|
| 引擎可信 | 核心规则集回归通过率 ≥ 99%，未通过的逐条列出；与参考实现的差分没有未解释的分歧；模糊测试持续运行 |
| 下一代检测成立 | 语义、上下文、行为三层都在产生信号；公开的误报率对比 |
| 云原生成立 | 在 Kubernetes 上从配置到拦截请求端到端跑通；多副本；规则与配置热更新不断连接；外部处理模式可用 |
| 可发布 | 性能基准、文档、界面、快速上手、许可证 |

工作的先后只由依赖决定：先把引擎的输出从「裁决」改成「信号」，其余各层都建立在它上面；规则引擎补完、请求体解析、语义层可以并行；Envoy 模块在正则与请求体解析之后；控制面与界面不依赖引擎，可以同时进行。

1.0 is not split into phases. The four gates below are in dependency order, and each has a condition that can be re-run.

| Gate | Condition |
|---|---|
| The engine can be trusted | Core Rule Set regression pass rate ≥ 99%, with every failing case listed; no unexplained difference from the reference implementation; fuzzing runs continuously |
| Next-generation detection holds | The semantic, context and behaviour layers all produce signals; a public false-positive comparison |
| Cloud-native holds | On Kubernetes, the path from configuration to a blocked request works end to end; multiple replicas; rules and configuration reload without dropping connections; the external-processing mode works |
| Releasable | Performance benchmark, documentation, UI, quick start, licence |

The order of work follows dependencies only: the engine's output changes from a verdict to signals first, since every other layer builds on it; completing the rule engine, body parsing and the semantic layer can proceed in parallel; the Envoy module follows regular expressions and body parsing; the control plane and the UI do not depend on the engine and can proceed at the same time.
