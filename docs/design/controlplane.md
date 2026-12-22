# 控制面设计 / Control Plane Design

**状态 / Status**：草稿，待评审；随实现更新 / Draft, awaiting review; updated as the implementation grows
**日期 / Date**：2026-10-14

每一节先中文、后英文，内容一致。每一项都标了状态：**已实现**（代码里有，有测试）、**已设计**（定了，代码还没有）、**未验证**（凭记忆或推断，没有对照规范或实测）、**局限**。

Each section is written in Chinese first, then English, with the same content. Every item carries a status: **Implemented** (in the code, with tests), **Designed** (decided, not in the code yet), **Unverified** (from memory or inference, not checked against a specification or a measurement), or **Limitation**.

相关文档 / Related documents：[architecture.md](architecture.md)、[detection.md](detection.md)、[engine.md](engine.md)。

---

## 1. 范围 / Scope

控制面读取配置（Kubernetes 资源或文件），校验后算出每条路由的生效策略，再生成数据面的配置。代码在 `controlplane/`，是独立的 Go 模块。

| 部分 | 包 | 状态 |
|---|---|---|
| 策略模型、分层与继承 | `policy` | 已实现 |
| 生效策略翻译成下发给 WAF 模块的配置文本 | `dataplane` | 已实现 |
| Envoy 监听器、路由、集群的生成 | `envoycfg` | 已实现（没有健康检查） |
| Kubernetes 资源的定义、转换与状态回写 | `api/v1alpha1`、`kube`、`controller` | 已实现（没在真实集群上运行过） |
| 文件配置 | `fileconfig` | 已实现（JSON） |
| 配置快照 | `snapshot` | 已实现 |
| 经 xDS 下发、多副本 | `xds`、`controller` | 已实现（在本地集群上验收过）；多副本可能回退配置，默认单副本 |
| 导出为 Envoy 启动配置（不经 xDS） | `render`、`cmd/mxwaf-render` | 已实现 |
| 限速、访问控制、回源身份校验三类策略 | — | 已设计 |

The control plane reads configuration (Kubernetes resources or files), validates it, computes the effective policy of every route and generates the data-plane configuration. The code lives in `controlplane/`, a Go module of its own.

| Part | Package | Status |
|---|---|---|
| Policy model, layers and inheritance | `policy` | Implemented |
| Translating the effective policy into the WAF module's configuration text | `dataplane` | Implemented |
| Generating Envoy listeners, routes and clusters | `envoycfg` | Implemented (no health checks) |
| Kubernetes resource definitions, conversion and status | `api/v1alpha1`, `kube`, `controller` | Implemented (never run on a real cluster) |
| File configuration | `fileconfig` | Implemented (JSON); experimental and unverified in 0.1 — see section 11 |
| Snapshots | `snapshot` | Implemented |
| Delivery over xDS, several replicas | `xds`, `controller` | Implemented (accepted on a local cluster); several replicas can go back a version, so one is the default |
| Export as an Envoy bootstrap (without xDS) | `render`, `cmd/mxwaf-render` | Implemented |
| Rate-limit, access-control and origin-authentication policies | — | Designed |

---

## 2. 谁配什么 / Who configures what

设计的前提：**接入站点的人只配路由和后端，不配安全。** 所以一条没有任何安全配置的路由也必须经过检测，安全设置是少数人在少数地方做的事。

每个站点（路由）三选一：

| 选项 | 含义 |
|---|---|
| 跟随系统（默认） | 站点没有自己的策略，全部取自系统设置 |
| 仅记录 | 照常检测，命中只记录，不拦截；其余跟随系统 |
| 自定义 | 站点只写要改的项，没写的仍然跟随系统 |

系统设置有两项：默认模式（观测或拦截）与防护等级。出厂值是**观测 + 平衡**：新站点接入后被检测并记录，但不拦截，由管理员在系统设置或单个站点上切换到拦截。

状态：已实现（模型）；界面未实现。

The design assumes that **the people who onboard a site configure routing and backends, not security.** A route with no security configuration at all must therefore still be inspected, and security settings are something few people do in few places.

Each site (route) picks one of three:

| Choice | Meaning |
|---|---|
| Follow the system (default) | The site has no policy of its own; everything comes from the system setting |
| Log only | Inspected as usual; hits are recorded, never blocked; the rest follows the system |
| Custom | The site states only what it changes; everything else still follows the system |

The system setting has two parts: the default mode (observe or block) and the protection level. The factory value is **observe + balanced**: a new site is inspected and recorded but not blocked, and an administrator switches to blocking in the system setting or on a single site.

Status: implemented (model); the interface is not built.

---

## 3. 分层与继承 / Layers and inheritance

策略可以挂在三层：网关（即系统设置）、命名空间、路由。

- **逐字段继承。** 某个字段取最具体的、设置了它的那一层；都没设置就取内置默认值。站点策略因此只需要写与系统不同的部分。
- **排除的规则逐层累加。** 系统排除的规则，站点不用重写。
- **策略只能作用于自己命名空间里的对象。** 否则能在一个命名空间写策略的人，就能削弱另一个命名空间的防护。
- **同一目标上有两条策略**：创建时间早的生效，时间相同按名字；没有时间戳的排在有时间戳的之后。落败的那条报错，并列在受影响的路由上。
- **没有强制下限**（访问策略的放行名单除外，见第 15 节）。更具体的一层可以放宽上一层。放宽不被阻止，但每一处都被记录（见第 4 节）。

状态：已实现。

A policy attaches to one of three layers: the gateway (the system setting), a namespace, or a route.

- **Fields are inherited one by one.** A field takes its value from the most specific layer that sets it, and from the built-in default if none does. A site policy therefore states only what differs from the system.
- **Excluded rules accumulate across layers.** A rule the system excludes need not be repeated by a site.
- **A policy reaches only objects in its own namespace.** Otherwise whoever can write policies in one namespace could weaken the protection of another.
- **Two policies on one target**: the older one applies, then the name decides; a policy without a timestamp sorts after those that have one. The loser is reported as an error and listed on the routes it was meant for.
- **There is no enforced floor** (except for the allow list of access policies; section 15). A more specific layer may relax a less specific one. Relaxing is not prevented, but every instance is recorded (section 4).

Status: implemented.

---

## 4. 不静默 / Nothing is silent

每条路由的解析结果除了生效的值，还带：

| 内容 | 用途 |
|---|---|
| 每个字段来自哪一条策略 | 界面显示「这个值是谁设的」 |
| 放宽记录：生效值相对每一层、以及相对内置默认值，弱在哪里 | 例外的审计依据；对照每一层，中间层无法把放宽藏起来 |
| 未生效的策略：无效、重名、冲突落败 | 路由可能比配置的意图更弱，这条路由会标为「降级」 |
| 合并后的结果本身是否有效 | 每条策略单独合法，合并后仍可能不合法（例如累加的排除规则超过上限） |

此外，不匹配任何路由的策略会被报告（它什么也没保护）。任何策略都不会被无声地丢弃。

局限：字段来源里，排除规则只记到最具体的一层；逐层的差异在放宽记录里是准确的。

状态：已实现。

Besides the effective values, the result for each route carries:

| Content | Purpose |
|---|---|
| Which policy each field came from | Lets the interface show who set a value |
| Relaxations: where the effective value is weaker than each layer and than the built-in defaults | The audit trail for exemptions; every layer is compared, so an intermediate layer cannot hide one |
| Policies that were not applied: invalid, duplicated, or the loser of a conflict | The route may be weaker than intended, and is marked degraded |
| Whether the merged result is itself valid | Each policy can be valid on its own and the merge still not be (for example, accumulated exclusions over the limit) |

A policy that matches no route is reported as well (it protects nothing). No policy is ever dropped without a trace.

Limitation: the origin of excluded rules is attributed to the most specific layer only; the per-layer differences in the relaxation records are exact.

Status: implemented.

---

## 5. WAF 策略的字段 / Fields of the WAF policy

| 字段 | 取值 | 出厂值 |
|---|---|---|
| 模式 | 关闭、观测、拦截 | 观测 |
| 防护等级 | 宽松、平衡、严格 | 平衡 |
| 引擎出错时 | 放行、拒绝 | 放行 |
| 请求体最大值 | 字节数，上限 1 GiB | 不限（超过检测上限的部分转发、不缓冲） |
| 检测上限 | 字节数，上限 16 MiB，不超过请求体最大值 | 1 MiB |
| 超过检测上限时 | 拒绝、只检测前段 | 只检测前段 |
| 不解析的格式（`unparsedBody`） | 记录、拦截 | 记录 |
| 写坏的请求体（`malformedBody`） | 扫描、拦截 | 扫描 |
| 含义不明的 `Content-Type`（`ambiguousContentType`） | 扫描、拦截 | 扫描 |
| 参数太多或嵌套太深（`tooManyArguments`） | 扫描、拦截 | 扫描 |
| 带 `Content-Encoding` 的请求体（`encodedBody`） | 扫描、拦截 | 扫描 |
| 原始内容扫描（`rawScan`） | 关闭、语义 | 语义 |
| 排除的规则 | 规则号列表，每条策略最多 1024 个 | 无 |
| 排除的目标 | 规则号加「集合:名字」，每条策略最多 1024 个 | 无 |
| 语义排除 | 类别加「集合:名字」，每条策略最多 1024 个 | 无 |
| 语义检测 | 关闭、记录、组合、拦截 | 记录 |

这六项与「超过检测上限时」都是「判断不了就放行」的开关，每一项可以逐路由配回拒绝，写回放行算放宽。只写了小于 1 MiB 的请求体最大值时，检测上限随之压低，不下发模块会拒收的配置。

**防护等级**是产品层的预设，引擎只看到算好的变量：

| 等级 | 规则严格度档位 | 记分阈值 |
|---|---|---|
| 宽松 | 1 | 10 |
| 平衡 | 1 | 5 |
| 严格 | 2 | 5 |

一条严重规则计 5 分，所以「平衡」是一条严重规则命中即达到阈值，「宽松」需要两条。两个变量总是显式下发，结果不依赖规则集自己的默认值。这张表是暂定的。

**只有检测规则可以被排除。** 规则集里还有初始化、档位门控、把累计分数变成拦截的规则；排除其中任何一条，等于关掉整体拦截而模式仍显示「拦截」。判断以引擎自己导出的规则清单（rule-inventory.md）为准：只有能执行、并且不会自己结束请求（`blocks`）、不维护规则集状态（`control`）、不改变请求处理方式（`steers`）的规则才能排除，其余排除项使策略无效并写明原因。控制面内置默认三行规则对应的那份清单（根目录 `make inventory` 生成，`make test` 检查与重新生成的一致）；自定义规则用 `--rule-inventory` 给出它们的清单。清单只在它的 `sources` 与加载的规则在路径、顺序、摘要上完全一致时才用；给出的清单对不上，启动失败。没有对得上的清单时（例如自定义规则又没给清单），退回按核心规则集的编号段推算，并在 Gateway 状态里写明；这种推算已知会放过少数不该排除的规则（920539、921180、922110、941010）。

按清单判断时，响应阶段的检测规则可以排除，清单里没有的规则号会被拒绝；退回编号段推算时，响应阶段的规则与自定义规则一律不能排除，不存在的规则号会被接受但不起作用，并会放过 920539、921180、922110、941010 这几条不该排除的规则。文件模式与 `mxwaf-render` 退回时在标准错误输出上警告。

**语义检测**由解析 SQL、脚本、命令行、路径与模板语法的分析器做：「记录」只出信号，由规则决定；「组合」在语义层与同类规则都有发现时才拦；「拦截」时高置信的发现单独就能拦；「关闭」不运行。宽严依次是关闭、记录、组合、拦截，往宽的方向改记为放宽。**排除某一类攻击里的任意一条规则，这一类的语义发现在这些路由上就都只记录不拦**；设置仍显示「组合」或「拦截」，所以控制面另外记一条放宽（如「拦截，sqli 除外」）。规则属于哪一类，以规则清单的 `releases` 为准，清单按规则编号所属的类别写（[crs-coverage.md](crs-coverage.md)），不按标签；没有对得上的清单时，控制面按同一套编号区间推算，只用于报告。「拦截」时请求里的值总量超过语义层的预算（512 KiB），而超出检测上限的处理是「拒绝」，这个请求会被拦。给模块的文本里，只有不是「记录」时才写 `semantic` 这一行：「记录」是格式第 1 版的默认值，而且语义层之前的模块不认识这一行，见到就拒收整份配置；这样不用语义检测的策略，在控制面先升级、代理后升级时仍然兼容（用旧模块实测过）。设成「关闭」「组合」或「拦截」的策略需要新版模块；旧模块会拒收，Envoy 随之拒收整次配置更新，网关停在旧配置上。

**排除的目标**让一条规则不再读某一个参数、Cookie 或请求头，用于误报只出在某个值上的情况；比整条排除规则窄得多。集合只能是 `ARGS`、`ARGS_NAMES`、`REQUEST_COOKIES`、`REQUEST_COOKIES_NAMES`、`REQUEST_HEADERS` 之一，名字写全，只能用字母、数字与 `_.-[]$@~:`，整个目标不超过 256 个字符；不接受正则（以 `/` 开头）、整个集合或响应变量：那些去掉的检查远多于一个值上的误报所需，真要那样就用排除规则。引擎比较名字时不分大小写，所以 `ARGS:q` 也去掉 `Q`；控制面把名字统一写成小写，放宽记录与实际范围一致。JSON 请求体的键被展开成 `json.a.b` 这样的参数名，排除它也同时覆盖同名的查询参数；`ARGS:json` 与 `ARGS_NAMES:json` 不接受：请求体顶层是数组或标量时，这个名字指整份请求体。规则能否排除目标，与能否整条排除用同一个判断；如果排除的正是这条规则唯一读取的变量，效果等同于整条排除。逐层累加；每个新增的目标记一条放宽。排除目标只影响规则，**不影响语义层**：为一条有噪音的规则去掉一个参数，不该连这个参数上往往最准的那一层也放掉。每条策略的目标合计不超过 32 KiB；多层累加后一条路由的配置超过模块的 64 KiB 上限时，这条路由回 503 并写明原因，网关的其它路由照常下发；一个网关所有路由的配置合计超过 32 MiB（每个监听器各算一次）时，从最长的开始关，直到放得下。放宽记录只列前 10 个新增目标，其余写成「另有 N 个」。给模块的文本里写成 `exclude_target <规则号>-<规则号> <集合:名字>`，只有列了目标时才写，所以不用它的策略在旧模块上照常加载；用了它的策略需要支持这一行的模块：旧模块拒收整份配置，网关停在旧配置上，其它路由的变更也下发不了，所以升级时先升级网关镜像，再使用这个字段。

**语义排除**（`excludedSemantic`）让某一类语义发现在某一个参数或 Cookie 上不拦（`RAW_BODY:all` 指读不懂的请求体的原始内容扫描，只能整体排除；`ARGS:名字` 对这种扫描只在请求体声明为表单时生效），仍作为信号出现（`semantic-held-back`），用于语义层自己在某个值上误报的情况；同一个值上别的类别照样拦。类别是 `sqli`、`xss`、`path-traversal`、`file-inclusion`、`command-injection`、`template-injection`；集合只能是语义层读的 `ARGS`、`ARGS_NAMES`、`REQUEST_COOKIES`；名字的规则、条数与字节上限都与排除的目标相同（不分大小写，`ARGS:json` 不接受）。`ARGS:q` 同时覆盖查询串与表单里的 `q`。逐层累加；每个新增的语义排除记一条放宽，不论语义检测设在哪一档（设在「记录」时它暂时不起作用，但上一层改严时就会起作用）。给模块的文本里写成 `exclude_semantic <类别> <集合:名字>`，只有列了才写；旧模块不认识这一行，会拒收整份配置，网关停在旧配置上、其它路由的变更也下发不了，所以先升级网关镜像再用这个字段。排除整条规则仍会让同一类的语义发现在这些路由上不拦，这一点不变。

**上下文层**（`context`，见 `context.md`）按接口定义校验请求：`mode` 为 `Off`（默认）、`Record`、`Block`；`definition` 指一份 OpenAPI 3.0 / 3.1 的 JSON，写成网关所在 Gateway 的安装挂载的某个 ConfigMap 与 key，外加路径前缀 `base`；`unknownParameters` 为 `Allow`、`Record`（默认）、`Block`；`onFailure` 为 `Skip`（默认，定义用不了就跳过上下文层并留痕）、`Reject`（回 503，敏感路由用；只管控制面查得到的问题，代理本地读不到文件时模块仍跳过并计数）。模式与 `unknownParameters` 逐字段继承；`definition` 连同前缀整体来自一层。调低模式或 `unknownParameters`、换掉上一层的定义都记作放宽（换定义不论内容：新的定义可能放过旧的不放过的）。**定义由平台提供**：放在网关代理所在命名空间、设为 `immutable` 的 ConfigMap 里（不超过 1 MiB），带注解 `mxwaf.matrixplus.io/openapi-for: <Gateway 命名空间>/<Gateway 名>`（多个用逗号分隔），列进 Helm 的 `gateway.openapi.configMaps`；控制面把注解写了这个 Gateway 的那些挂到它的代理的 `/etc/mxwaf/openapi/<ConfigMap>/<key>`（见 `provisioning.md`），挂了哪些就是索引：策略只能引用这些。不建控制面、自己部署代理时，控制面改为读 Gateway 命名空间里的索引 `<Gateway 名>-openapi-index`（写明挂了哪些、在哪个命名空间），同样只认注解里写了这个 Gateway 的。注解是必要的：控制面对所有 Gateway 用同一个身份读，只靠索引的话，能写某个 Gateway 索引的人就能让它去读、并从原因里探知别的安装放行它读的 ConfigMap。控制面只能按名字读列出的 ConfigMap（以及自己部署代理时的索引；Helm 建的 Role，`resourceNames`），每次调和直接从 API 读、算 SHA-256，用到定义的网关每分钟再看一次。定义不在索引里、注解不含这个 Gateway、不存在、不是 immutable、超过 1 MiB、不是 JSON，或过不了最小预检（`openapi` 为 3.0.x / 3.1.x、有 `paths` 对象、每个路径以 `/` 开头）时，那条路由跳过上下文层（见下文）。路由状态与管理接口里只写原因类别（「这个 Gateway 不能用该 ConfigMap」等），不写 ConfigMap 名与命名空间（租户可读路由状态）；细节只进控制面日志。读 API 遇到临时错误（超时、限流等）时不算定义的问题：这次构建作废，网关继续用上一份快照，带退避重试，不把在用的配置换掉。给模块的文本里写 `context`、`openapi`、`openapi_sha256`、`openapi_base`、`openapi_unknown_parameters`，只在上下文层开着时写（旧模块不认识这些键）。挑战路由始终不带上下文层。改定义要建新名字的 ConfigMap、改 Helm 列表，代理随之滚动；还没重启的代理读不到新文件，会拒收引用它的配置，停在旧配置上直到被替换。定义编译不过时模块会拒收整张路由表（这个端口所有路由的更新都会被挡住；引擎方在路由内联于监听器时已在 Envoy 上实测，改为 RDS 后拒收的是路由表，未重新实测）。控制面下发前只做上面的最小预检，**不是模块的完整检查**，过了预检仍可能被拒；与模块同一份代码的预检命令 `mxwaf-rules openapi` 已有，接进控制面（需要把它装进控制面镜像）另行做。代理拒收时，主副本把它连着的代理报的拒收（版本、资源类型、截断到 512 字节的原因）写进 Gateway 的 `Programmed=False`（`Invalid`），直到这些代理接受当前版本；连在其他副本上的代理的拒收只在指标 `mxwaf_xds_rejected_total` 里（未做跨副本汇总）。集群实测（单节点本地集群）：删掉 immutable 的定义 ConfigMap 再用同名、不同内容重建后，控制面读到新摘要，**连新建的代理 Pod 读到的也还是旧内容**（同一节点上 kubelet 缓存了 immutable 的 ConfigMap），全部拒收，新 Pod 一直不就绪，旧 Pod 继续服务，Gateway 状态写明拒收原因；所以定义 ConfigMap 不能同名重建，要换新名字。文件模式：控制面能读到定义文件时自己算摘要（文件里没写 `sha256` 时也随内容变化换版本）并做同样的预检；读不到的打警告「内容未固定」。在 Envoy 上实测（文件模式，网关镜像含上下文层第 1 步）：定义里有的请求 200，未知路径、未声明参数（`Block`）、参数超出 schema 都回 403，信号分别为 `context-unknown-path`、`context-unknown-parameter`、`context-invalid-parameter`。 GRPCRoute 不带上下文层（定义描述的是 HTTP 接口），记一条放宽（context 到 Off）；平台要禁止租户借 GRPCRoute 绕开上下文层 Block，就把 GRPCRoute 从监听器的 `allowedRoutes.kinds` 去掉，它就挂不上（测试 `TestListenerKinds`）。状态写法：路由状态、来源策略状态与管理接口的 `notes` 写明，生效设置显示 Off，文件模式打日志，`mxwaf-render` 写到 stderr，都不算配置错误。下发前用 `mxwaf-rules openapi`（镜像自带，模块同一份代码）检查被引用的定义，定义不可用、不通过或查不了（工具缺失、超时、写不了临时文件）时，引用它的路由**跳过上下文层**、其他检测照常（判断不了就放行并留痕）：路由和策略状态写明，放宽记录里记一条，指标 `mxwaf_controlplane_context_skipped_routes` 按网关计数；给模块的配置里写 `context_skipped`（`unavailable`、`refused`、`not_checked`），模块每个请求记 `context-unavailable`、`context-refused` 或 `context-not-checked`。读 API 临时失败不算结论，保留现有配置并重试。工具查不了而摘要相同的定义已在生效配置里时，照旧下发，不跳过。`--openapi-preflight-dir` 要给专用目录：启动时会删掉里面看着像遗留的文件。控制面内存上限要够放预检：工具每个拿到 (上限 - 128 MiB) / 2，少于 128 MiB 时不运行工具，定义按查不了处理，启动时报错；默认 384Mi。已知限制：这份检查按内容，不看 base。索引列出的定义至多每分钟全查一次，问题写进 Gateway 的 `Accepted` 消息，只写数量和类别，名字在日志。文件模式与 `mxwaf-render` 默认只做最小预检并告警，给 `-openapi-preflight` 才用完整检查（代理可能不在这台机器，工具未必有）。这个检查看不到两种情况：定义刚列入索引而代理还没滚动挂载、同名重建后代理读的是旧内容；此时代理会拒收整份配置，`Programmed=False` 的消息会提示，策略与路由状态改为未生效，管理接口标 `notAcceptedByProxies`，刚列入的重启代理解决；同名重建的重启也可能仍读旧内容（节点缓存 immutable ConfigMap，实测新 Pod 同样拒收），要换新名字。代理拒收按连接分别记，状态只写资源类型、版本和数量，原文进日志。**状态只反映连在写状态那个副本上的代理**：连在这里的代理全部确认当前版本才 `Programmed=True`；有代理没确认时是 `Unknown`（原因 `Pending`），写明几个中几个已确认，策略同样按未生效；新版本发布后 5 秒内不判沉默，免得每次更新都翻转。没有代理连在这里时也是 `Unknown`。连在其他副本上的代理看不到（只在指标里，不做跨副本汇总），所以没有代理连在这里或控制面多于一个副本时，策略和路由状态也写明这一限制，管理接口始终返回 `notAcceptedByProxies`（`no`、`refused`、`unconfirmed`、`unknown`）和 `notAcceptedByProxiesSeenFrom`。从未答复的代理不让策略进入未生效，但 `Programmed` 不会是 True。同一 Gateway 因代理的应答或连接变化至多每 10 秒重新调和一次。代理拒收后，这条连接等待后再继续（1 秒起翻倍，最多 30 秒），否则控制面立刻重发、代理立刻再拒，会空转占满 CPU；新配置发布或连接断开时立即结束等待，其他连接不受影响。读定义被拒绝（RBAC）时，读到过的保留现有配置并重试，最多 10 分钟，之后才按不可用处理；从未读到过的直接按不可用，否则租户在没装定义的网关上写一条引用就能卡住更新。

**调优建议**：`mxwaf-tune` 读网关的事件日志（`event_log`），统计被标记、被拦的请求里，哪条规则在哪个参数名（值可以各不相同）上命中，达到请求数、不同客户端网络数（IPv4 按 /24、IPv6 按 /48）与不同小时数三个门槛（默认 20、5、2）的，按宿主名输出成 `excludedTargets` 片段，每条带拦截数、标记数、客户端网络数、小时数、平均每个请求命中的规则数（误报通常只触发一两条，攻击通常触发很多）。裁决原因是语义层的请求，另外按「类别 × 参数」给出 `excludedSemantic` 建议（查询与表单参数都写成 `ARGS`）。规则建议不计带高置信语义发现的请求。语义建议只取决定裁决的那一条发现（类别与裁决原因一致、高置信），同一请求里有同类规则在同一个值上命中的不取；这些请求是语义层判定为攻击的请求，要格外小心。它只输出，不改任何东西：事件里攻击同样被标记，攻击者从多个网络、分几个小时反复发的值，在这里与站点自己的值无从区分；站点正被攻击时，建议里会出现排除正在拦截这次攻击的规则。所以由人逐条判断。事件里没有路由名，建议按宿主名分组（通配宿主的路由上，宿主名由请求方决定），对应到哪条策略由人决定；日志跨了多个路由配置版本时会提示规则号可能来自不同的规则集。参数名来自请求，所以只采用能通过策略校验的名字，宿主名只在注释里加引号输出，不同组合的数目有上限（默认 10 万）。

状态：已实现；等级映射暂定。

| Field | Values | Factory value |
|---|---|---|
| Mode | off, observe, block | observe |
| Protection level | relaxed, balanced, strict | balanced |
| On engine error | allow, deny | allow |
| Maximum body size | bytes, at most 1 GiB | no limit (what is past the inspection limit is forwarded unbuffered) |
| Inspection limit | bytes, at most 16 MiB and not above the maximum body size | 1 MiB |
| Over the inspection limit | reject, inspect the first part | inspect the first part |
| Formats not parsed (`unparsedBody`) | record, block | record |
| Malformed bodies (`malformedBody`) | scan, block | scan |
| An unclear `Content-Type` (`ambiguousContentType`) | scan, block | scan |
| Too many arguments or too deep (`tooManyArguments`) | scan, block | scan |
| Bodies with a `Content-Encoding` (`encodedBody`) | scan, block | scan |
| Raw content scan (`rawScan`) | off, semantic | semantic |
| Excluded rules | rule ids, at most 1024 per policy | none |
| Excluded targets | a rule id and "COLLECTION:name", at most 1024 per policy | none |
| Semantic exclusions | a kind and "COLLECTION:name", at most 1024 per policy | none |
| Semantic analysis | off, record, combine, block | record |

These six and "over the inspection limit" are what passes for want of a judgment; each can be set back to refusing, route by route, and setting it back to passing is a relaxation. A maximum body size below 1 MiB written alone lowers the inspection limit with it, so that no configuration goes out that the module would refuse.

The **protection level** is a product-level preset; the engine sees only the resulting variables:

| Level | Paranoia level | Anomaly threshold |
|---|---|---|
| relaxed | 1 | 10 |
| balanced | 1 | 5 |
| strict | 2 | 5 |

A critical rule scores 5, so "balanced" reaches the threshold on one critical hit and "relaxed" needs two. Both variables are always sent, so the outcome does not depend on the rule set's own defaults. This table is provisional.

**Only detection rules can be excluded.** The rule set also contains rules that initialise it, gate the paranoia levels and turn the accumulated score into a block; excluding any of those disables blocking as a whole while the mode still reads "block". The check follows the rule inventory the engine exports (rule-inventory.md): only rules that run and neither end the request themselves (`blocks`), keep the rule set's own state (`control`) nor change how the request is processed (`steers`) can be excluded; any other exclusion makes the policy invalid, with the reason. The control plane has the inventory of the default three rule lines built in (generated by `make inventory` at the repository root; `make test` checks it against a fresh one); custom rule files bring theirs with `--rule-inventory`. An inventory is used only when its `sources` match the rule files loaded in path, order and digest; a given inventory that does not match stops the start. Without a matching inventory (custom rules and none given, say), the check falls back to the id ranges of the Core Rule Set, and the Gateway's status says so; the ranges are known to let a few rules be excluded that should not be (920539, 921180, 922110 and 941010).

With an inventory, response-phase detection rules can be excluded and a rule id the inventory does not have is refused; falling back to id ranges, response-phase and custom rules cannot be excluded, a rule id that does not exist is accepted without effect, and 920539, 921180, 922110 and 941010, which should not be excludable, are let through. File mode and `mxwaf-render` warn on standard error when they fall back.

**Semantic analysis** is done by analysers that parse SQL, script, shell, path and template syntax: "record" reports findings and leaves the decision to the rules; "combine" blocks when the analysers and a rule of the same attack class both find something; "block" lets a high-confidence finding block on its own; "off" does not run them. From weakest to strongest: off, record, combine, block; moving toward weaker is recorded as a relaxation. **Excluding any one rule of an attack class keeps all of that class's semantic findings from blocking on those routes**; the setting still reads "combine" or "block", so the control plane records a separate relaxation (e.g. "block except sqli"). Which class a rule belongs to follows the rule inventory's `releases`, which goes by the category of the rule's id ([crs-coverage.md](crs-coverage.md)), not by its tags; without a matching inventory the control plane infers it from the same id ranges, for reporting only. Under "block", a request whose values exceed the semantic layer's budget (512 KiB) is blocked when going over the inspection limit is set to "reject". In the text for the module the `semantic` line is written only when the value is not "record": "record" is the default of version 1 of the format, and a module from before the semantic layer does not know the line and refuses the whole configuration over it; this way a policy that does not use semantic analysis still works when the control plane is upgraded before the proxies (tested with an older module). A policy set to "off", "combine" or "block" needs the newer module; an older one refuses it, Envoy refuses the whole update with it, and the gateway stays on its previous configuration.

**Excluded targets** keep one rule from reading one parameter, cookie or header, for a false positive that occurs on one value only; far narrower than excluding the rule. The collection is one of `ARGS`, `ARGS_NAMES`, `REQUEST_COOKIES`, `REQUEST_COOKIES_NAMES` and `REQUEST_HEADERS`, the name is written out in letters, digits and `_.-[]$@~:`, and the whole target is at most 256 characters. A regular expression (starting with `/`), a whole collection or a response variable is refused: those remove much more inspection than a false positive on one value calls for, and excluding the rule says so if that is meant. The engine compares names without regard to case, so `ARGS:q` also removes `Q`; the control plane writes names in lower case so that the recorded relaxation is as wide as the real one. Keys of a JSON body become parameter names such as `json.a.b`, and excluding one also covers a query parameter of that name; `ARGS:json` and `ARGS_NAMES:json` are refused, since when the body is an array or a scalar that name is the whole body. Whether a rule may have targets excluded is judged as whether it may be excluded; excluding the only variable a rule reads amounts to excluding the rule. Targets add up across layers and each new one is recorded as a relaxation. Excluding a target affects the rules only, **not the semantic layer**: leaving one parameter out of a noisy rule must not also give up the layer that is often the most exact on it. One policy's targets take at most 32 KiB together; when targets merged from several layers make a route's configuration longer than the module's 64 KiB, that route answers 503 with the reason given, and the gateway's other routes are delivered as usual; when all of a gateway's route configurations together exceed 32 MiB (counted once per listener), the longest are closed first until the rest fit. A relaxation names the first 10 new targets and counts the rest. The module receives `exclude_target <rule>-<rule> <COLLECTION:name>`, written only when there are targets, so a policy without them still loads in an older module; one with them needs a module that knows the line. An older module refuses the whole configuration and the gateway stays on its previous one, other routes' changes included, so on an upgrade update the gateway image before using the field.

**Semantic exclusions** (`excludedSemantic`, with `RAW_BODY:all` for the scan of raw content of bodies that cannot be read, excluded only as a whole, and `ARGS:name` reaching that scan only on a body declared as a form) keep one kind of semantic finding on one parameter or cookie from blocking, still reported (`semantic-held-back`), for a value the semantic layer itself misjudges; other kinds on the same value still block. The kinds are `sqli`, `xss`, `path-traversal`, `file-inclusion`, `command-injection` and `template-injection`; the collection is one the semantic layer reads, `ARGS`, `ARGS_NAMES` or `REQUEST_COOKIES`; names, counts and the byte limit follow excluded targets (case ignored, `ARGS:json` refused). `ARGS:q` covers `q` in the query string and in a form alike. They add up across layers, and each new one is recorded as a relaxation whatever the semantic setting (under "record" it has no effect yet, but a stricter setting above brings it into play). The module receives `exclude_semantic <kind> <COLLECTION:name>`, written only when there are any; an older module does not know the line and refuses the whole configuration, leaving the gateway on its previous one with other routes' changes held back too, so update the gateway image before using the field. Excluding a whole rule still keeps semantic findings of its kind from blocking on those routes, as before.

**The context layer** (`context`, see `context.md`) checks requests against an interface definition: `mode` is `Off` (the default), `Record` or `Block`; `definition` names an OpenAPI 3.0 or 3.1 definition as JSON, as a ConfigMap and key the Gateway's installation mounts, with the paths' prefix `base`; `unknownParameters` is `Allow`, `Record` (the default) or `Block`; `onFailure` is `Skip` (the default: without a usable definition the context layer is skipped and reported) or `Reject` (503, for sensitive routes; it covers what the control plane can see, and a file a proxy cannot read still makes the module skip and count). The mode and `unknownParameters` inherit field by field; `definition` comes whole from one layer, with its prefix. Lowering the mode or `unknownParameters`, or replacing a less specific layer's definition, is recorded as a relaxation (replacing a definition whatever it holds: the new one may let through what the old one did not). **Definitions are the platform's**: in ConfigMaps of the proxies' namespace, `immutable`, at most 1 MiB, annotated `mxwaf.matrixplus.io/openapi-for: <Gateway namespace>/<Gateway name>` (several comma separated), listed in Helm's `gateway.openapi.configMaps`; the control plane mounts those whose annotation names a Gateway into that Gateway's proxies at `/etc/mxwaf/openapi/<ConfigMap>/<key>` (see `provisioning.md`), and what is mounted is the index: policies may name only those. Where the control plane does not make the proxies and they are deployed by hand, it reads instead an index `<Gateway name>-openapi-index` in the Gateway's namespace, telling which are mounted and in which namespace, again taking only those whose annotation names the Gateway. The annotation is needed: the control plane reads with one identity for every Gateway, so with the index alone whoever writes one Gateway's index could have it read, and learn from the reasons about, ConfigMaps another installation lets it read. The control plane may read only the listed ConfigMaps (and, with proxies deployed by hand, the index), by name (Roles Helm creates, with `resourceNames`), reads them from the API at every reconciliation and digests them with SHA-256, and looks at a Gateway that uses them again every minute. A definition not in the index, whose annotation does not name the Gateway, missing, not immutable, over 1 MiB, not JSON, or failing the minimal check (`openapi` is 3.0.x or 3.1.x, a `paths` object, every path starting with `/`) makes the route skip the context layer (see below). Route status and the management API give only the kind of reason ("the ConfigMap is not one this Gateway may use" and so on), not ConfigMap names or namespaces (tenants read route status); details go to the control plane's log only. A passing failure reading the API (a timeout, throttling) is not held against the definition: the build is dropped, the gateway keeps its previous snapshot, and it is retried with backoff, rather than replacing a working configuration. The module receives `context`, `openapi`, `openapi_sha256`, `openapi_base` and `openapi_unknown_parameters`, written only while the layer is on (an older module does not know them). Challenge routes never have the context layer. A changed definition is a new ConfigMap and a changed Helm list, which rolls the proxies; a proxy not yet restarted cannot read the new file, refuses the configuration naming it and stays on its previous one until replaced. The module refuses a whole route table when a definition does not compile (holding back the updates of every route on that port; tested on Envoy by the engine side while routes were inline in the listener; with RDS it is the route table that is refused, not tested again). Before delivering, the control plane does only the minimal check above, **not the module's whole check**: a definition passing it may still be refused. The checking command `mxwaf-rules openapi`, the module's own code, exists; using it in the control plane (which needs it in the control plane's image) is to be done separately. When proxies refuse, the leader writes what the proxies connected to it reported (version, resource type, the reason cut to 512 bytes) into the Gateway's `Programmed=False` (`Invalid`) until they accept the version in effect; refusals by proxies connected to other replicas are only in the metric `mxwaf_xds_rejected_total` (not gathered across replicas). Tested on a single-node local cluster: after an immutable definition ConfigMap is deleted and re-created under the same name with other content, the control plane reads the new digest, and **even a new proxy pod reads the old content** (the kubelet caches immutable ConfigMaps on the node); all refuse, the new pod never becomes ready, the old one goes on serving, and the Gateway's status gives the refusal. A definition ConfigMap is therefore never re-created under its name; a new name is. File mode: where the control plane can read a definition file it digests it itself (so a changed file is a new version even without `sha256` in the file) and runs the same check; one it cannot read is logged as not pinned. Tested on Envoy (file mode, a gateway image with the context layer's first step): a request the definition has answers 200; an unknown path, an undeclared parameter (`Block`) and a parameter beyond its schema answer 403, with signals `context-unknown-path`, `context-unknown-parameter` and `context-invalid-parameter`. GRPCRoutes do not get the context layer (a definition describes HTTP interfaces), recorded as a relaxation (context to Off); a platform that must stop tenants going round a context layer Block by GRPCRoute removes GRPCRoute from the listener's `allowedRoutes.kinds`, and it cannot attach (test `TestListenerKinds`). In status: route status, the status of the policy it came from and `notes` in the management API say so, the effective setting reads Off, file mode logs it and `mxwaf-render` writes it to stderr, none of it an error. Before delivery, definitions in use are checked with `mxwaf-rules openapi` (in the image, the module's own code); when a definition is unavailable, fails or cannot be checked (tool missing, out of time, nowhere to write), the routes naming it **skip the context layer** with their other detection as it was (what cannot be judged is let through and reported): route and policy status say so, a relaxation records it, and the metric `mxwaf_controlplane_context_skipped_routes` counts them by gateway; the module's configuration gets `context_skipped` (`unavailable`, `refused`, `not_checked`), and the module counts `context-unavailable`, `context-refused` or `context-not-checked` on each request. A passing failure to read the API server decides nothing: the configuration in effect stays and is retried. When the tool cannot answer for a definition whose digest is already in the configuration in effect, it is delivered as before and not skipped. `--openapi-preflight-dir` must name a directory of its own: what looks left over in it is removed at start. The control plane's memory limit must leave room: each tool gets (limit - 128 MiB) / 2, and below 128 MiB the tool is not run, definitions count as not checkable, and start logs an error; the default is 384Mi. Known limit: this check goes by content and does not look at the base. The definitions an index lists are all looked at once a minute at most, with problems in the Gateway's `Accepted` message as counts and kinds, the names in the log. File mode and `mxwaf-render` make only the minimal check, with a warning, unless given `-openapi-preflight` (the proxies may be on another machine, and the tool need not be here). Two cases this check cannot see: a definition just listed whose mount has not reached the proxies, and one re-created under the same name, whose old content running proxies still read. Proxies then refuse the whole configuration; the `Programmed=False` message points at this, policy and route status read as not in effect, the management API shows `notAcceptedByProxies`, restarting the proxies resolves the first; for the second even a new Pod may read the old content (the node keeps immutable ConfigMaps, as measured), so give the definition a new name. Refusals are kept per connection; status gives resource type, version and count, the proxies' words going to the log. **Status speaks only for the proxies connected to the replica writing it**: `Programmed` is True when all of them confirmed the current version; with any not yet confirmed it is Unknown (reason `Pending`) saying how many have, and policies read as not in effect the same way; silence is not judged for 5 seconds after a new version, so that updates do not flip it. With none connected it is Unknown too. Proxies on other replicas are not seen (metrics only, with no aggregation across replicas), so with none connected here or more than one replica, policy and route status state this limit as well, and the management API always gives `notAcceptedByProxies` (`no`, `refused`, `unconfirmed`, `unknown`) and `notAcceptedByProxiesSeenFrom`. A proxy that has answered nothing does not make a policy read as not in effect, but `Programmed` is not True either. One Gateway is reconciled over proxy answers or connections at most once per 10 seconds. After a refusal its connection waits before going on (from 1 second, doubling, up to 30), or the control plane resends at once, the proxy refuses at once and both spin; a new configuration or the connection closing ends the wait, and other connections are unaffected. A denied read (RBAC) of something read before keeps the configuration in effect and is retried, for 10 minutes at most, then counts as unavailable; of something never read it counts as unavailable at once, or a tenant naming a definition on a Gateway with none installed could hold back its updates.

**Tuning suggestions**: `mxwaf-tune` reads a gateway event log (`event_log`), counts which rule flagged which parameter name (the values may all differ) in flagged or blocked requests, and prints those that reach a request, a client-network (IPv4 by /24, IPv6 by /48) and a distinct-hour threshold (20, 5 and 2 by default) as `excludedTargets` fragments per host. Each carries its blocked and flagged counts, client networks, hours, the mean number of rules per request (a false positive usually trips one or two, an attack many). Where the semantic layer made the decision, `excludedSemantic` suggestions are given by kind and value as well (query and form parameters both named `ARGS`). Rule suggestions leave out requests with a high-confidence semantic finding; semantic suggestions take only the finding that decided (of the kind the cause names, with high confidence) and none where a rule of the same kind agreed on the same value. Those are requests the semantic layer judged to be attacks: be most careful with them. It prints and changes nothing: attacks are flagged too, and a value attackers send from many networks over several hours cannot be told apart here from one the site sends; a site under attack gets suggestions to exclude the very rules stopping it. So a person judges each one. Events do not name the route, so suggestions are grouped by host (on a route with a wildcard host, the requester chooses it) and a person decides which policy they belong to; when the log spans several route configurations, it warns that rule ids may come from different rule sets. Names come from requests: only names that pass the policy's own check are used, hosts are written quoted inside comments only, and the number of distinct combinations is bounded (100,000 by default).

Status: implemented; the level mapping is provisional.

---

## 6. 下发给数据面的内容 / What the data plane receives

**资源怎么分（RDS / EDS）**：都走同一条 ADS 流。监听器（LDS）只按名字引用自己的路由表（RDS，`RouteConfiguration`，每个端口一张，名字同监听器）；路由、每条路由的 WAF 配置（`typed_per_filter_config`）与访问名单都在路由表里。后端地址全是 IP 的集群（Kubernetes 上全部是）用 EDS，端点作为 `ClusterLoadAssignment` 单独下发，名字同集群；后端是域名的（文件配置）仍是 `STRICT_DNS`、端点内联。证书走 SDS。RDS、EDS 与 LDS、CDS、SDS 一样不设首次拉取超时（`initial_fetch_timeout: 0`）。**每类资源各有版本**（内容哈希），只改路由时监听器的字节和版本都不变、不会重发，Envoy 也就没有监听器更新、不排空连接（WebSocket 等长连接不被踢）；只改端点时集群也不变。仍会改监听器的：网关级 WAF 配置（规则文件）、过滤器链、可信代理、证书链结构、端口增减。快照里五类资源总是都在、都有版本，哪怕是空的（没有 EDS 集群、没有证书），否则缓存不应答代理的第一次请求，不设超时的代理就一直起不来。`Programmed` 要连在本副本的代理把在用的监听器、路由表、集群、端点四类都确认（快照里没有的类不等），只改路由时只需确认新路由表。单元测试证明了只改路由时监听器字节不变、代理只收到路由表（`TestRouteChangesLeaveTheListenerAsItWas`、`TestRouteChangeLeavesTheListenerAlone`）；**真实 Envoy 上不排空连接未验证**，要在集群上实测。升级时控制面从内联路由换到 RDS，监听器会变一次，代理排空一次。`mxwaf-render` 写静态 bootstrap 时把路由表和端点内联回去（没有控制面可问）。

**How resources are split (RDS / EDS)**: all over the one ADS stream. A listener (LDS) names its route table (RDS, a `RouteConfiguration`, one per port, named as the listener); routes, each route's WAF configuration (`typed_per_filter_config`) and access lists are in the route table. Clusters whose backends are all IP addresses (all of them on Kubernetes) use EDS, their endpoints sent apart as a `ClusterLoadAssignment` named as the cluster; a backend that is a DNS name (file configuration) stays `STRICT_DNS` with its endpoints inline. Certificates go over SDS. RDS and EDS, like LDS, CDS and SDS, have no initial fetch timeout (`initial_fetch_timeout: 0`). **Each kind of resource has its own version** (a content hash): a route changing leaves the listener's bytes and version as they were, so it is not sent again, Envoy has no listener update and drains no connections (WebSocket and other long connections are not cut); endpoints changing leave the cluster as it was. What still changes the listener: the gateway-wide WAF configuration (rule files), filter chains, trusted proxies, the shape of certificate chains, ports added or removed. All five kinds are always in the snapshot with a version, even empty (no EDS cluster, no certificate); otherwise the cache does not answer a proxy's first request, and a proxy with no fetch timeout never comes up. `Programmed` needs the proxies connected to this replica to confirm the listeners, route tables, clusters and endpoints in effect (a kind the snapshot holds none of is not waited for); after a route change only the new route tables need confirming. Unit tests show that a route change leaves the listener's bytes as they were and that a proxy is sent the route table alone (`TestRouteChangesLeaveTheListenerAsItWas`, `TestRouteChangeLeavesTheListenerAlone`); **that a real Envoy then drains nothing is unverified** and is to be measured on a cluster. Upgrading from inline routes to RDS changes the listener once, and the proxies drain once. `mxwaf-render`, writing a static bootstrap, inlines route tables and endpoints again (there is no control plane to ask).

**Gateway 被删除或不再归本控制面时**，每个副本都丢掉它的快照，其配置和 TLS 私钥不再可下发，并断开它的代理的 xDS 流（`Unavailable`）。这不等于内存里已没有私钥：informer 缓存里仍有 Secret，Go 也不能清零已释放的内存。

- **已连的代理**不收任何东西，继续跑手上的配置，重连后等待。Envoy 1.39.4 上实测：删除后日志写 `streams=1`，旧代理保留监听器照常服务，未重启；同名重建后它收到新配置（攻击请求从 200 变 403）。
- **新代理**什么也拿不到：端口不开，不就绪（实测 0/1）。证书未吊销时仍能连上并等待。要让已跑的代理停止服务，得停它们本身。
- **控制面重启**后本来就没有快照，行为相同。
- **已排队的响应**：断流后不再发送；等待流控的写入几乎总是作废（极小概率抢先写成）；已交给 gRPC 传输层的帧撤不回，代理之后放开窗口仍会收到。这部分是在删除之前就已发给它的内容。
- **文件模式**：文件被拒时上一份配置继续生效，文件里删掉的网关也继续可取，直到有一份文件被接受。
- **GatewayClass 被删或改了 controller**，其下所有网关都按此处理：全部断流，已跑的代理继续服务，但**重启或新起的代理在 Class 恢复前起不来**（实测 0/1，恢复后就绪）。发现手段：日志 `gateway removed from xDS`（带网关名与断流数）、计数器 `mxwaf_xds_removed_total`、以及 `mxwaf_xds_proxies_without_snapshot`（本副本上连着却没有快照的流数，不是代理数；多副本要相加；长时间不为 0 就是孤儿代理）。

**副本数**：Helm 默认一个副本。控制面重启期间，已跑的代理沿用现有配置继续服务和拦截，配置改动要等它恢复才生效，**这期间新起或重启的代理起不来**。多副本时每个副本各自出快照，版本是内容哈希、没有先后：代理重连到落后的副本（informer 延迟，或与 API server 断连时一直落后）会立刻收到旧配置，WAF 模式可能从 Block 退回 Observe，直到该副本追上。代理每小时会重连一次，多副本时这个窗口反复出现，所以 `replicas` 大于 1 时安装提示会警告。滚动升级默认先起新副本，**短暂有两个副本，有同样的窗口**。这个问题还没有解决。

- **连接寿命**：证书只在建连时验证。流断了连接还在，所以 xDS 连接最长约 1 小时（±10% 抖动）加 1 分钟宽限后被关闭，上限约 67 分钟；代理重连时按当时的 CA 重新验证。Envoy 1.39.4 上实测（寿命临时调成 40 秒加 10 秒宽限）：130 秒内断连 2 次，556 个请求全部 200，监听器没有重新加载，之后的策略更新照常到达。这就是过期证书或换掉的 CA 失效的上限。**证书没有吊销机制**：同名重建后，新配置和新私钥按名字交给任何持该名字且未过期证书的代理，包括旧网关留下的。名字要换主人时，先换 CA 或等旧证书过期。

**When a Gateway is deleted or no longer belongs to this control plane**, every replica drops its snapshot, so its configuration and TLS private keys can no longer be delivered, and ends its proxies' xDS streams (`Unavailable`). That does not mean the key is gone from memory: the informer cache still holds the Secret, and Go cannot zero freed memory.

- **Connected proxies** receive nothing, keep running what they have, reconnect and wait. Measured on Envoy 1.39.4: after a deletion the log says `streams=1`, the old proxy keeps its listener and goes on serving without a restart; when the same name is created again it receives the new configuration (an attack goes from 200 to 403).
- **New proxies** get nothing: no port open, not ready (measured 0/1). They can still connect and wait while their certificate is not revoked. Proxies already running stop serving only when they are stopped themselves.
- **After a control-plane restart** there is no snapshot anyway, and the behaviour is the same.
- **Responses already queued**: nothing more is sent once the stream ends; a write waiting on flow control is almost always abandoned (by a narrow race it can still get through); frames already handed to gRPC's transport cannot be taken back and reach the proxy if it opens its window later. That content was on its way to it before the deletion.
- **File mode**: while a file is refused the previous configuration stays in effect, so a gateway removed in that file can still be fetched until a file is accepted.
- **A GatewayClass deleted or given another controller** does this to every gateway under it: all streams end, running proxies go on serving, but **proxies restarted or newly started do not come up until the class is back** (measured 0/1, ready once restored). To notice: the log line `gateway removed from xDS` (with gateway name and stream count), the counter `mxwaf_xds_removed_total`, and `mxwaf_xds_proxies_without_snapshot` (streams, not proxies, connected to this replica with no snapshot on it, to be added up over replicas; lasting above 0 means orphaned proxies).

**Replicas**: one by default in Helm. While the control plane restarts, running proxies keep serving and blocking with what they have, changes wait for it, and **proxies started or restarted meanwhile do not come up**. With several replicas each builds its own snapshot, and versions are content hashes with no order: a proxy reconnecting to a replica behind (informer lag, or for as long as it is cut off from the API server) is sent older configuration at once, possibly going from Block to Observe, until the replica catches up. Proxies reconnect every hour, so the window recurs, and installing with `replicas` above 1 warns of it. A rolling update starts the new replica first: **two run for a moment, with the same window**. This is not solved yet.

- **Connection lifetime**: a certificate is checked only when a connection is made, and a connection outlives its streams. So an xDS connection is closed after about an hour (±10% jitter) plus a minute of grace, about 67 minutes at most; the proxy reconnects and is checked against the CA of that moment. Measured on Envoy 1.39.4 (with the lifetime temporarily at 40 seconds plus 10 of grace): 2 disconnections in 130 seconds, all 556 requests answered 200, no listener reloaded, and a later policy update arrived as usual. That is the bound on how long an expired certificate or a replaced CA goes on counting. **Certificates cannot be revoked**: when the same name is created again, the new configuration and new private keys go by name to any proxy holding an unexpired certificate for that name, including those left from the old gateway. If a name changes hands, replace the CA or wait for the old certificates to expire first.

每条路由一份，分两部分：

| 给谁 | 内容 |
|---|---|
| 规则引擎 | 模式（观测或拦截）、请求体被截断时怎么办、预置变量、排除的规则号段、排除的目标、语义排除 |
| Envoy 模块 | 引擎出错时是否拒绝、请求体最大值、检测上限 |

- **「关闭」不是引擎的一种模式。** 不检测的路由不产生引擎策略，由模块跳过并计数。这样「没有被调用」和「被调用但被告知忽略」不会混淆。
- **不猜。** 策略有任何字段没解析完、或取值不认识，翻译失败且不产生任何配置。
- 排除的规则号只合并连续的号，号段不会覆盖没有列出的规则。

编码是 WAF 模块的逐行文本格式（`名字 值`，第一行 `version 1`），装在 `google.protobuf.StringValue` 里。全局配置挂在过滤器上，只有规则文件（`rules`，可选紧跟 `rules_sha256`），不含任何策略项；每条路由的配置挂在路由的 `typed_per_filter_config` 上。只要开了过滤器，每条非「不可用」的路由都必须带自己的配置，否则整个网关不生成：模块对没有配置的路由一律拒绝。

**模块常驻、默认关闭、按路由打开**：WAF 过滤器在每个 HTTP 监听器的链上都有，`disabled: true`；路由表在需要它的路由上用 `FilterConfig{config: <路由配置>}` 打开它（与 JWT、外部授权的打开方式相同）。开关检查因此只改路由表、不改监听器：不排空连接，已有连接立刻按新路由表走，模块的过滤器配置（其中的封禁与频率表）也不重建；别的租户的策略或解封也就不会让监听器排空。不打开的只有「明确设为 `mode off`、且模块在这里没事可做」的路由：路由配置只有 `mode off` 与 `config_version`、`route_namespace`、`route_name`，网关级配置只有 `rules`、`rules_sha256`、`event_log`、`event_detail`，路由拿到的是给它的策略（`Applied`）。只配了人机验证服务、网关没有密钥时也算：人机验证路由自己单独打开，模块没有密钥就不校验令牌。其余一律打开：有请求体上限的、`off_reason no_policy`（不检查）的、`Degraded` 的、开了 `event_clean` 的、有人机验证密钥的、带 `behavior_release` 的，以及任何不认识的行。不可用的路由、守卫与无后端的路由同以前一样显式关闭。没打开的路由上不再有的：`mxwaf_uninspected{reason="route-off"}` 计数、`event_clean` 才写的事件（这里已排除）、访问日志里的 `config_version` 元数据、对 `mxwaf-pass` 头与 Cookie 的剥离；`route-off` 在 `eventkind.OrdinaryReasons` 里，是配置明确关掉、不是「判断不了」，不属于必须留痕的放行。没有匹配到任何路由的请求同样不经过模块（不再计 `no-route`，也是 `OrdinaryReasons`）。`mxwaf-pass` 头：模块不检查令牌的网关（没有 `challenge_key_file`）由早期请求头清理统一删掉；有密钥的网关上模块在每条路由上打开，自己读取并删掉。Cookie 里的令牌代理删不了（只能整个删 Cookie 头），因此在没有密钥的网关上，不开模块的路由会把 `mxwaf-pass` / `__Host-mxwaf-pass` Cookie 转给后端；这种 Cookie 只可能来自同一主机名上另一个带密钥的网关。已在 Envoy 1.39.6 上实测：`disabled` 过滤器由 `FilterConfig` 打开后照常拦截；WebSocket 握手受检查；开关检查期间监听器不变、已有的 HTTP/1.1、HTTP/2 与 WebSocket 连接从下一个请求起按新模式判断；全部关闭再打开后封禁仍在；规则只加载一次。升级 Envoy 时要重做这几项。

规则文件不带哈希时，模块只按路径加载，规则集的内容靠镜像或挂载保证。

出厂默认值（依据见 false-positives.md，104 万个公开的正常请求，PL1 下误报从约 27% 降到约 13%）：
- 不给 `--rules` 时，加载网关镜像里的四份（给了任何一个就整套替换，不是追加：只想多加一份文件，也要把规则集一起列上），带摘要，按这个顺序：`/etc/mxwaf/crs/crs-setup.conf`、`/etc/mxwaf/crs/mxwaf-setup.conf`（安装方没设 `tx.allowed_methods` 时把它设为网关接受的 GET、HEAD、POST、PUT、PATCH、DELETE、OPTIONS；要在规则集读它之前生效，所以排在规则集前面）、`/etc/mxwaf/crs/rules`、`/etc/mxwaf/crs/mxwaf-defaults.conf`（MXWAF 自己的默认规则：`text/plain` 请求体按表单读；常见第三方 Cookie 的排除，只在值合乎该服务的格式、且这个 Cookie 只出现一次时生效）。摘要钉的是镜像内容，换了镜像内容而不改参数，模块会拒绝整份配置：已有配置的网关停在旧配置上，首次启动的网关没有配置可用。有测试按钉住的规则集重算这四个摘要。镜像里的规则清单 `inventory.json` 对应这四行。
- 每条检测的路由都带变量 `allowed_request_content_type`：规则集的默认列表再加上 `text/plain`（920420 现已由默认规则移除，这个变量不再决定放行）。把 `text/plain` 请求体（主要是统计上报）按表单读、让攻击规则看得到它，由默认规则文件里的一条规则做，只对这一种类型生效。规则集自带的开关 `enforce_bodyproc_urlencoded` 不用：它对所有没有解析器的请求体都生效，这些请求体就不再按「未解析」拦截（独立审查实测：YAML 请求体里的命令执行因此被放过）。带 `{` 或 `[`、或本身是合法 JSON 字符串的 `text/plain` 请求体按 JSON 读，严格解析不了的拦截；其余按表单读。按表单读不等于按后端的真实格式解析，已知仍会漏的写法见 engine.md。

状态：已实现。

One per route, in two parts:

| For | Content |
|---|---|
| Rule engine | Mode (observe or block), what to do with a truncated body, preset variables, excluded rule-id ranges, excluded targets, semantic exclusions |
| Envoy module | Whether to reject on engine error, maximum body size, inspection limit |

- **"Off" is not an engine mode.** A route that is not inspected has no engine policy; the module skips it and counts the requests. "Not called" and "called but told to ignore" cannot be confused.
- **Nothing is guessed.** If any field of the policy is unresolved or has an unknown value, translation fails and produces no configuration.
- Excluded rule ids are merged only when consecutive, so a range never covers a rule that was not listed.

The encoding is the WAF module's line-based text format (`name value`, first line `version 1`) in a `google.protobuf.StringValue`. The global configuration sits on the filter and holds only rule files (`rules`, optionally followed by `rules_sha256`), never policy items; each route's configuration sits in the route's `typed_per_filter_config`. With the filter on, every route that is not unavailable must carry its own configuration, or the gateway is not generated at all: the module refuses any route without one.

**The module is resident, off by default and turned on per route**: the WAF filter is in every HTTP listener's chain with `disabled: true`, and the route table turns it on with `FilterConfig{config: <the route's configuration>}` on the routes that need it (as the JWT and external authorization filters are turned on). Turning inspection on or off then changes the route table and not the listener: nothing drains, open connections take the new table at once, and the module's filter configuration, which holds its ban and rate tables, is not rebuilt; another tenant's policy or a ban release cannot drain the listener either. It is left off only on routes set plainly to `mode off` where it has nothing to do: the route's configuration holds `mode off` and `config_version`, `route_namespace`, `route_name` alone, the gateway-wide one `rules`, `rules_sha256`, `event_log` and `event_detail` alone, and the route has the policy aimed at it (`Applied`). A challenge service without keys on the gateway does not change that: the challenge route is turned on by itself, and without keys the module checks no passes. It is on everywhere else: a body limit, `off_reason no_policy` (uninspected), `Degraded`, `event_clean`, challenge keys, `behavior_release`, and any line it does not know. Unavailable routes, the guards and routes without backends stay explicitly off as before. What a route without the module no longer has: the `mxwaf_uninspected{reason="route-off"}` count, the events written only with `event_clean` (which keeps the module on), the `config_version` access-log metadata, and the removal of the `mxwaf-pass` header and cookies; `route-off` is in `eventkind.OrdinaryReasons`, inspection turned off by configuration rather than a request that could not be judged, so not a pass that must leave a trace. A request that matches no route does not go through the module either (no more `no-route` count, also in `OrdinaryReasons`). The `mxwaf-pass` header: on a gateway whose module checks no passes (no `challenge_key_file`) the early header sanitizer removes it; on one with keys the module is on on every route and reads and removes it itself. A pass in a cookie cannot be removed by the proxy (only the whole Cookie header), so on a gateway without keys, a route without the module passes `mxwaf-pass` / `__Host-mxwaf-pass` cookies to its backend; such a cookie can only come from another gateway with keys serving the same host name. Tested on Envoy 1.39.6: a `disabled` filter turned on by a `FilterConfig` blocks as usual; WebSocket handshakes are inspected; while inspection is turned on and off the listener does not change, and open HTTP/1.1, HTTP/2 and WebSocket connections follow the new mode from their next request; bans survive every route being turned off and on again; the rules are loaded once. These are to be redone when Envoy is upgraded.

A rule file without a digest is loaded by path alone; its content is then only as trustworthy as the image or mount it comes from.

Factory defaults (the grounds are in false-positives.md: on 1.04 million public normal requests at PL1, false positives went from about 27% to about 13%):
- Without `--rules`, the four files of the gateway image are loaded (any `--rules` replaces them as a whole rather than adding to them: to add a file, list the rule set too), with their digests, in this order: `/etc/mxwaf/crs/crs-setup.conf`, `/etc/mxwaf/crs/mxwaf-setup.conf` (when the installation has not set `tx.allowed_methods`, it sets it to the methods the gateway takes, GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS; it has to come before the rule set reads it), `/etc/mxwaf/crs/rules`, `/etc/mxwaf/crs/mxwaf-defaults.conf` (MXWAF's own defaults: `text/plain` bodies read as forms; exclusions for well-known third-party cookies, applied only when the value has that service's shape and the cookie appears once). The digests pin the image's content: an image with other content and unchanged flags makes the module refuse the whole configuration: a gateway that had one keeps the previous one, and one starting for the first time has none. A test recomputes the four digests from the pinned rule set. The image's rule inventory `inventory.json` is the one for these four lines.
- Every inspected route carries `allowed_request_content_type`: the rule set's default list plus `text/plain` (the default rules now drop 920420, so this variable no longer decides what passes). Reading `text/plain` bodies (mostly analytics beacons) as forms, so that the attack rules see them, is done by a rule in the default rule files, for that type only. The rule set's own switch, `enforce_bodyproc_urlencoded`, is not used: it applies to every body no parser takes, which then is no longer blocked as unparsed (an independent review measured a command injection in a YAML body passing because of it). A `text/plain` body holding a `{` or `[`, or that is a valid JSON string as it stands, is read as JSON, and blocked when it does not parse strictly; any other is read as a form. Reading a body as a form is not parsing it as the backend will; the forms still missed are in engine.md.

Status: implemented.

---

## 7. Envoy 配置里写死的保护 / Protections fixed in the Envoy configuration

本项目钉定 Envoy 1.39.6；下表的字段对照的是 1.39.4 的接口定义，未对 1.39.6 复核。Envoy 对其中多数项的默认值是宽松的，所以由生成器显式写出，而不是留给默认值。

| 保护 | 做法 | 可否放宽 |
|---|---|---|
| 路径规范化 | 打开 | 网关级，记为放宽 |
| 合并连续的斜杠 | 打开 | 网关级，记为放宽 |
| 带转义斜杠的路径 | 拒绝 | 网关级，记为放宽 |
| 名字带下划线的请求头 | 拒绝请求；可改为丢弃该头（不算放宽）或放行（算放宽） | 网关级 |
| 客户端地址 | 取自连接；配置了可信代理网段时，只相信来自这些网段的对端写的转发头（见第 15 节） | 只能配置可信代理网段 |
| 客户端自带的 `x-envoy-*` | 一律在任何处理之前删掉 | 不可 |
| 转发类请求头（`x-forwarded-proto`、`x-request-id`、`x-forwarded-for`、`x-forwarded-host`/`port`/`prefix`、`forwarded`、`x-real-ip`、`true-client-ip`、`x-original-url`、`x-rewrite-url`、`x-original-forwarded-for`） | 按连接的真实对端分两条过滤器链（`direct_source_prefix_ranges`，客户端选不了）。对端是可信代理：只保留 `X-Forwarded-For`（客户端地址按它取）和 `X-Forwarded-Proto`（负载均衡终结 TLS 时靠它告诉后端是 https），所以**可信代理必须覆盖 `X-Forwarded-Proto`，而不是转发客户端发来的值**；其余转发头照删，请求 ID 由 Envoy 重新生成（WAF 事件带着它，客户端不能自选）。常见的负载均衡会原样转发 `x-forwarded-host`、`x-real-ip` 这类头，所以这些不保留。其他对端，包括绕过代理直连的客户端：全部删掉，地址、协议、请求 ID 由 Envoy 按连接重写或生成。两种情况都在 Envoy 1.39.4 上实测过。代价：配了可信代理的网关，每个监听器（HTTPS 每个服务器名）多一条链；两条链引用同一张路由表（RDS），路由表不随链数翻倍。规则集不随链数增加：WAF 模块按规则文件的摘要在进程内共用编译结果（见 envoy-module.md） | 不可 |
| 请求头总大小与个数 | 显式写出 60 KiB 与 100 个 | 不可 |
| HTTP/2 每连接并发流 | 100 | 不可 |
| HTTP/2 流控窗口（上下游） | 每条流 64 KiB、每个连接 1 MiB（Envoy 边缘部署的建议值；默认 256 MiB，会让一个对端令代理为每条流缓存那么多） | 不可 |
| 每个连接的缓冲上限 | 32 KiB（Envoy 边缘部署的建议值，默认 1 MiB），所有监听器都写；代理为一个连接最多先收这么多，再等下游读走。WAF 模块打开的路由，请求缓冲上限仍是 32 KiB（0.1 不提供响应体检查：控制面不下发 `inspect_response_bytes`，因为响应体没有进程级内存上限，而提高响应上限会连带提高同一个流的请求上限）；模块留住一个请求体检查时，只把这个流的上限提到它已计入内存上限的字节数，所以检查不会先被 Envoy 回 413，一条路由的检查上限也不会让它所有的流都缓冲那么多。模块的内存上限 `max_buffered_bytes` 默认是容器内存上限的十分之一（没有上限时 256 MiB），留住的请求体按两份计（模块一份、代理缓冲一份），用尽时请求按「内存上限」放行并记录。实测模块连同由请求体派生的数据约占这个值的两倍，派生部分未完全归因，下一版收紧。没开模块的路由请求体按流转发，不缓冲。代价：所有路由上，超过 32 KiB 的请求体不再能在连接失败时重发（以前到 1 MiB），这时失败回 503，重试退避期间才到达的回 Envoy 自己的 507（失败也见 `upstream_cx_connect_fail`）；`retry_or_shadow_abandoned` 对每个放弃了重试与镜像缓冲的超限请求体记一次，不论成败，不能当失败告警。在 Envoy 1.39.6 上实测过（HTTP/1.1 与 HTTP/2） | 不可 |
| 每次唤醒接受的新连接 | 1，所有监听器都写，一波新连接分到各工作线程，而不是都落在先醒的那个 | 不可 |
| 路由器生成的 `x-envoy-*` 头 | 不生成（`suppress_envoy_headers`）：后端收不到超时、重试次数，客户端收不到 `x-envoy-upstream-service-time`。连接管理器写的 `x-envoy-external-address`（网关判定的客户端地址）照旧发给后端 | 不可 |
| 流空闲超时 | 5 分钟，显式写出（长 gRPC 调用靠它） | 不可 |
| HTTP/1.0；同时带两种长度声明的消息 | 保持拒绝；模型里没有打开它们的途径 | 不可 |
| 主机头里的端口与尾随的点 | 去掉尾随的点；端口原样保留（监听器自己的也是），选路由时忽略，后端收到客户端发来的端口 | 不可 |
| 路径前缀匹配 | 按整段匹配：`/api` 匹配 `/api/x`，不匹配 `/apix` | 不可 |
| 请求方法 | 只放 GET、HEAD、POST、PUT、PATCH、DELETE、OPTIONS，其余（包括 TRACE）回 405 并带 Allow 头；未知方法 Envoy 自己回 400；CONNECT 没有路由，回 404 | 不可 |
| 绝对形式的请求目标（`GET http://主机/`） | 不接受（回 404，不路由，不改写 Host） | 不可 |
| 畸形的 authority（主机部分含字母、数字、`.`、`-`、`_` 以外的字符，端口不是数字，方括号用错等） | 回 400（每个虚拟主机的第一条路由，见 `docs/design/gateway-api.md` 第 3 节） | 不可 |
| 重复的 Host、重复的 Content-Type | 回 400。Envoy 把重复的请求头用逗号合并后再路由，含逗号即视为重复；带逗号的合法 Content-Type（引号里的 multipart 边界）也会被拒，属已知误拦 | 不可 |
| 内存保护（Helm `gateway.memoryGuard`，默认开） | 新请求在 Envoy 堆用量到容器内存上限的 80% 或容器内存到 90% 时回 503（先到者），不再接受连接为 85% 或 92%；释放内存（75%）与重置大流按容器内存。只看容器内存时，洪泛结束后分配器留着已释放的页、容器内存停在 80% 以上，全站 503 可持续五分钟以上；只看堆时洪泛中拒得太晚（内核套接字缓冲不在堆里），被杀更多；容器档放到 85% 时，洪泛后孤儿后端套接字与分配器留着的页让容器停在 89%，又是几分钟全站 503，所以留在 90%，离上限只剩 10%，快速爬升时比以前容易被杀（kind 实测，512 MiB）。没有内存限制的环境不起作用。在本机实测（2 GiB，单机一次）：1000 条连接 90 秒内逐步发完 1.5 MiB 后挂起，内存停在约 79%，没有被杀，探测请求时而 503，放开后恢复。**一次涌入挡不住**：1000 条连接同时发完请求头、再发请求体，或 20 条 HTTP/2 连接各 100 个流，都被 OOMKilled，因为请求头已放行，保护只拦新请求。要模块对缓冲的请求体设总量才能解决，未做。早先认为 Envoy 的堆监控（`fixed_heap`）看不到模块分配的内存；现在的构建里模块经 Envoy 的 tcmalloc 分配，持有请求体时堆与容器内存基本一致（实测） |
| 每个代理的客户端连接总数 | 默认按容器内存上限推导：上限的一半减去先收完请求体那份池（上限的 1/40）与为后段规则保留请求体副本那份池（上限的 1/40，连同 WAF 从中派生的数据按两份算），即上限的 17/40，按每个连接 1.25 MiB 算（实测一条停在请求体中途的 HTTP/1.1 连接约占容器 1.2 MiB，多数是 Envoy 停读后积在内核的套接字缓冲，Envoy 自己的统计看不到），至少 64、至多 50000，2Gi 约 696；没有内存上限时 50000。`gateway.maxConnections` 写的数字超过这个预算时照用，控制面启动时记一条警告。HTTP/2 一个连接可承载多个流，这里只数连接，内存保护是兜底。超出的新连接一接受就关闭，已有连接不受影响；`mxwaf-render -max-connections` 可改。按整个 Envoy 进程计，所有监听器合计。在 Envoy 1.39.4 上实测过。没有按来源地址的连接数限制：少数地址开满连接，其他客户端的新连接会被拒；空闲连接 60 秒、发请求头 10 秒的超时让这种占用不能持久。健康检查不要打在业务端口上，名额占满时它也会失败 | 可调大小 |
| 没有请求的连接、慢速发送的请求头 | 连接上没有请求超过 60 秒就关闭（Envoy 默认 1 小时）；请求头从第一个字节起 10 秒内没发完回 408。升级后的连接（WebSocket）有流在用，不算空闲。在 Envoy 1.39.4 上实测过 | 不可 |

这些设置属于整个监听器，**不能按路由设置**。Envoy 在路由匹配之前就应用它们，路由配置里没有对应的字段（缓冲上限例外：路由只能把它调大，见上表）。

另外三项默认值不属于保护：后端没有 BackendPolicy 选负载均衡算法时用最少请求（`LEAST_REQUEST`），选了的（轮询、随机、一致性哈希、慢启动）照旧，所有重试都避开已试过的端点（`previous_hosts`，最多重选 10 次）；只剩一个后端的路由直接写集群名，不再写只有一项的 `weighted_clusters`（该项带自己的请求头、按后端的配置，或有无效后端的份额时照旧）；人机验证服务的路由与集群只在网关有路由能要求通行令牌时才生成（有验证密钥，且至少一条开着模块的路由打开了行为层；看不懂的配置按「能」算），不生成时 `/.mxwaf/challenge` 落到网关自己的路由。三项都不改监听器，开关 WAF 仍只改路由表。

选路由时不忽略端口的话，`Host: shop.example.com:1` 匹配不到 `shop.example.com` 的路由，会落到不限主机名的路由上，得到那条路由的后端与策略。所以路由表忽略端口（`ignore_port_in_host_matching`），Host 照 Gateway API 的要求原样转发，端口一个都不去掉；重定向自己处理客户端端口（见 `docs/design/gateway-api.md` 第 3 节）。按前缀而不是按段匹配时，`/admin` 的路由会接住 `/administrator`。

路由的次序：主机名更具体的在前；同一主机名下按 Gateway API 的排序：精确路径，再最长的前缀；其次带方法的在前，再请求头匹配多的，再查询参数匹配多的，最后创建早的路由在前（文件配置里按出现的先后）。不限主机名的路由也会接住具体主机名下没有被覆盖的路径。

匹配条件：路径（前缀或精确）、方法、请求头、查询参数，后两者按值精确匹配。请求头名按小写比较；同一个名字写两次会被拒绝，而不是只认第一个。一条路由的请求头与查询参数匹配合计不超过 16 个；每个匹配器在路由表里都要重复，所以路由表的上限按匹配器加权计算。两条路由在同一主机名下的匹配条件完全相同时，后来的一条那一项不提供服务。各种匹配的选路结果在 Envoy 1.39.4 上逐条实测过。

**不支持正则匹配**（路径、请求头、查询参数都不支持；在 Gateway API 里是可选特性），遇到就整条路由不提供服务并说明。原因：Envoy 遇到编译后超过 100 条指令的正则会拒收整份监听器配置，一个租户写的正则就能让同一端口上所有租户的配置停在旧版本。我们试过在控制面按 Go 的解析结果估算 RE2 的程序大小，独立审查三轮各找到一种低估（可空循环、`+`、Go 合并了 RE2 不合并的分支），所以不再靠估算。以后要支持，得在控制面用真正的 RE2 校验。

这几项都在一个真实的 Envoy 1.39.4 上按原始请求逐条测过。同时测得：请求头值里的裸回车会被 Envoy 删掉、折行会被换成空格后才转发，后端与 WAF 看到的一致，所以不另外拒绝。

未验证：HTTP/2 请求同时带 `:authority` 与普通的 `host` 头时，依赖 Envoy 丢弃后者；路由匹配里 Envoy 把 `host` 当作 `:authority` 的别名，这一层无法单独拦它。并发流上限 100 是按记忆里 Envoy 对边缘部署的建议取的；「主机名更具体者优先」是按记忆里 Gateway API 的规则实现的。

局限：路径匹配区分大小写。后端不区分大小写时，换个大小写写法的路径会落到同一主机上范围更宽的路由。网关无法替后端决定，按路径配置策略的人需要知道这一点。

状态：已实现。

The project pins Envoy 1.39.6; every field below was checked against the API definitions of 1.39.4, not yet again for 1.39.6. Envoy's own default is permissive for most of them, so the generator writes each one out rather than rely on a default.

| Protection | How | Can it be relaxed |
|---|---|---|
| Path normalisation | On | Per gateway; recorded as a relaxation |
| Merging adjacent slashes | On | Per gateway; recorded as a relaxation |
| Paths with escaped slashes | Rejected | Per gateway; recorded as a relaxation |
| Request headers with an underscore in the name | Request rejected; may be changed to dropping the header (not a relaxation) or allowing it (a relaxation) | Per gateway |
| Client address | Taken from the connection; with trusted proxy ranges configured, the forwarding header is believed only as written by peers in those ranges (section 15) | Only the trusted proxy ranges |
| `x-envoy-*` sent by the client | Always removed before anything else | No |
| Forwarding headers (`x-forwarded-proto`, `x-request-id`, `x-forwarded-for`, `x-forwarded-host`/`port`/`prefix`, `forwarded`, `x-real-ip`, `true-client-ip`, `x-original-url`, `x-rewrite-url`, `x-original-forwarded-for`) | Two filter chains by the connection's real peer (`direct_source_prefix_ranges`, which a client cannot choose). From a trusted proxy: only `X-Forwarded-For` (the client address is taken from it) and `X-Forwarded-Proto` (how a load balancer that terminates TLS tells backends it was https) are kept, so **a trusted proxy must overwrite `X-Forwarded-Proto` rather than pass on its client's value**; the other forwarding headers are removed and Envoy generates the request id afresh (the WAF's events carry it, and a client must not choose it). Common load balancers pass `x-forwarded-host`, `x-real-ip` and the like through as sent, which is why they are not kept. From any other peer, including a client that bypassed the proxies: all removed, and Envoy rewrites or generates address, scheme and request id from the connection. Both cases were tested on Envoy 1.39.4. Cost: with trusted proxies every listener (every server name on HTTPS) has one more chain; both name the same route table (RDS), which is not repeated per chain. The rule set does not grow with the chains: the WAF module shares compiled rules within the process by the rule files' digests (see envoy-module.md) | No |
| Total size and number of request headers | Written out as 60 KiB and 100 | No |
| Concurrent HTTP/2 streams per connection | 100 | No |
| HTTP/2 flow-control windows (both sides) | 64 KiB per stream, 1 MiB per connection (Envoy's edge recommendations; the 256 MiB defaults let one peer make the proxy buffer that much per stream) | No |
| Buffer limit per connection | 32 KiB (Envoy's edge recommendation; the default is 1 MiB), on every listener: the most the proxy takes in from a connection before waiting for it to be read on. Routes with the WAF module on keep 32 KiB for requests (0.1 offers no response body inspection: the control plane never sets `inspect_response_bytes`, since response bodies have no process-wide memory ceiling and raising the response limit raises the same stream's request limit too); when the module holds a request body for inspection it raises that one stream's limit, only as far as the bytes it has counted against its memory ceiling, so Envoy does not answer 413 before the body is inspected and a route's inspection limit does not let every stream on it buffer that much. The module's ceiling `max_buffered_bytes` defaults to a tenth of the container's memory limit (256 MiB without one); a held body counts twice (the module's copy and the proxy's buffer), and once the ceiling is reached requests pass on what was read and are recorded. Measured, the module with what it derives from request bodies takes about twice the ceiling; the derived share is not fully accounted for and is to be tightened in a later version. On routes without the module, request bodies stream through unbuffered. The cost: on every route, a request body over 32 KiB can no longer be sent again after a failed connection (up to 1 MiB before): a failure gets 503, or Envoy's own 507 when the body arrives during the retry backoff (failures also show in `upstream_cx_connect_fail`); `retry_or_shadow_abandoned` counts once for every over-limit body whose retry and mirror buffering was given up, whatever the outcome, and is no failure alert. Tested on Envoy 1.39.6 (HTTP/1.1 and HTTP/2) | No |
| New connections accepted per wake-up | 1, on every listener, so that a burst of new connections is spread over the workers rather than landing on whichever woke first | No |
| `x-envoy-*` headers the router makes | Not generated (`suppress_envoy_headers`): backends get no timeouts or attempt counts, clients no `x-envoy-upstream-service-time`. `x-envoy-external-address`, written by the connection manager (the client address the gateway determined), still reaches backends | No |
| Stream idle timeout | 5 minutes, written out (long gRPC calls rely on it) | No |
| HTTP/1.0; messages with two length declarations | Stay refused; the model has no way to enable them | No |
| Port and trailing dot in the Host header | A trailing dot is removed; the port is kept as sent (the listener's own included) and ignored for matching, so backends receive the client's port | No |
| Path prefix matching | Whole segments: `/api` matches `/api/x`, not `/apix` | No |
| Request methods | Only GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS; anything else (TRACE included) gets 405 with an Allow header; Envoy itself answers 400 to unknown methods; CONNECT has no route and gets 404 | No |
| Absolute request targets (`GET http://host/`) | Not accepted (404, not routed, Host not rewritten) | No |
| Malformed authorities (a host with characters other than letters, digits, `.`, `-` and `_`, a non-numeric port, misused brackets and the like) | 400 (the first route of every virtual host; see section 3 of `docs/design/gateway-api.md`) | No |
| Repeated Host or Content-Type | 400. Envoy joins repeated request headers with a comma before routing, so a comma means repetition; a legitimate Content-Type with a comma (a quoted multipart boundary) is refused too, a known false positive | No |
| Memory guard (Helm `gateway.memoryGuard`, on by default) | New requests answer 503 once Envoy's heap reaches 80% of the container's memory limit or the container 90%, whichever comes first; no connections are accepted at 85% or 92%; handing memory back (75%) and resetting large streams read the container. On the container alone, the allocator kept freed pages after a flood ended, the container stayed above 80%, and everything got 503 for over five minutes; on the heap alone, refusing came too late during a flood (kernel socket buffers are not on the heap) and more proxies were killed; with the container's mark at 85%, orphaned backend sockets and pages the allocator kept held the container at 89% after a flood, everything got 503 for minutes again, so it stays at 90%, 10% short of the limit, and a fast rise is killed more easily than before (measured on kind, 512 MiB). No effect without a memory limit. Measured here (2 GiB, one run on one machine): 1000 connections sending 1.5 MiB over 90 seconds and stalling held memory at about 79%, nothing was killed, a probe sometimes got 503, and it recovered afterwards. **A burst gets past it**: 1000 connections sending headers at once and then bodies, or 20 HTTP/2 connections of 100 streams each, were OOMKilled, since the headers had been let through and the guard stops only new requests. That takes a total for buffered bodies in the module, not done. Envoy's heap monitor (`fixed_heap`) was once taken not to see what the module allocates; in the current build the module allocates through Envoy's tcmalloc, and with bodies held the heap and the container measured about the same |
| Client connections per proxy | Derived from the container's memory limit by default: half the limit, less the pool of bodies collected first (a fortieth of the limit) and the pool of body copies kept for a later rule (a fortieth, counted twice with what the WAF derives from them), 17/40 of the limit in all, at 1.25 MiB a connection (an HTTP/1.1 connection stalled mid-body measured about 1.2 MiB of the container, most of it kernel socket buffers filling once Envoy stops reading, which Envoy's own accounting does not see), at least 64 and at most 50000, about 696 for 2Gi; 50000 without a memory limit. A number in `gateway.maxConnections` above that budget is used, with a warning when the control plane starts. An HTTP/2 connection carries several streams and only connections are counted here; the memory guard is the backstop. New connections beyond it are closed on accept, open ones are kept; `mxwaf-render -max-connections` changes it. Counted over the whole Envoy process, all listeners together. Tested on Envoy 1.39.4. There is no per-source connection limit: a few addresses opening every slot get other clients' new connections refused; the 60-second idle and 10-second header timeouts keep such a hold from lasting. Keep health checks off the traffic ports, or they fail too when the slots are full | The size |
| Connections without a request, request headers sent slowly | A connection with no request for 60 seconds is closed (Envoy's default is an hour); request headers not complete 10 seconds after their first byte get 408. An upgraded connection (WebSocket) has a stream open and is not idle. Tested on Envoy 1.39.4 | No |

These settings belong to the whole listener and **cannot be set per route**. Envoy applies them before a route is matched, and the route configuration has no such fields (the buffer limit aside: a route can only raise it, see the table).

Three more defaults are not protections: a backend whose BackendPolicy chooses no balancing algorithm gets least request (`LEAST_REQUEST`), while a chosen one (round robin, random, consistent hash, slow start) stays, and every retry avoids the endpoints already tried (`previous_hosts`, up to 10 picks); a route left with one backend names its cluster directly rather than in a one-entry `weighted_clusters` (unless the entry carries headers or configuration of its own, or an invalid backend has a share); and the challenge service's route and cluster are generated only where a route of the gateway can demand a pass (there are keys, and at least one route with the module on has the behaviour layer on; a configuration that cannot be read counts as one that can), `/.mxwaf/challenge` otherwise falling to the gateway's own routes. None of the three changes a listener; turning the WAF on or off still changes the route tables alone.

Were the port not ignored for matching, `Host: shop.example.com:1` would fail to match the routes of `shop.example.com` and fall to a route for any host, with that route's backend and policy. So route tables ignore the port (`ignore_port_in_host_matching`) and Host is passed on as sent, as Gateway API asks, with no port removed; redirects deal with the client's port themselves (see section 3 of `docs/design/gateway-api.md`). With plain prefix matching, the route for `/admin` would also take `/administrator`.

Route order: a more specific hostname first; under one hostname, Gateway API's ranking: an exact path, then the longest prefix; then a method; then more header matches; then more query matches; then the older route (in the file configuration, the earlier one). A route for any host also serves the paths that the routes of a specific host do not cover.

Matches: the path (prefix or exact), the method, headers and query parameters, the last two by exact value. Header names compare in lower case; a name given twice is refused rather than only its first entry used. A route has at most 16 header and query matches together; each matcher is repeated in the route table, so the table's bound weighs entries by their matchers. When two routes have exactly the same match under one hostname, the later one's match is not served. The routing outcome of each kind of match was tested on Envoy 1.39.4.

**Regular-expression matches are not supported** (in paths, headers or query parameters; they are optional in Gateway API); a route with one is not served, and says why. Reason: Envoy refuses the whole listener configuration over a regex compiling to more than 100 instructions, so one tenant's regex would hold every tenant on that port to the previous configuration. Estimating the RE2 program size in the control plane from Go's parse was tried, and three rounds of independent review each found an underestimate (loops over optional parts, `+`, branches Go merges and RE2 does not), so estimating is no longer relied on. Supporting them would need real RE2 in the control plane.

Each of these was tested request by request on a real Envoy 1.39.4. The same tests showed that Envoy removes a bare carriage return from a header value and replaces a folded header line with a space before forwarding, so the backend and the WAF see the same thing, and neither is refused separately.

Unverified: an HTTP/2 request carrying both `:authority` and a plain `host` header relies on Envoy dropping the latter; route matching treats `host` as another name for `:authority`, so it cannot be guarded separately there. The stream limit of 100 follows what is remembered of Envoy's advice for edge deployments; "the more specific hostname wins" follows what is remembered of the Gateway API rules.

Limitation: path matching is case-sensitive. When a backend is not, a path written in another case falls to a broader route on the same host. The gateway cannot decide this for the backend, and whoever binds a policy to a path needs to know.

Status: implemented.

---

## 8. 后端地址 / Backend addresses

后端是网关按配置去连接的地方，而配置可能出自租户，所以有些目的地被拒绝：

| 地址 | 处理 | 理由 |
|---|---|---|
| 链路本地地址（IPv4 与 IPv6），以及链路本地之外几个已知的云元数据地址（阿里云 ECS 的、`fd00:ec2::254` AWS IPv6、`fd20:ce::254` GCE IPv6，名单在 `envoycfg` 的 `metadataAddresses`） | 拒绝 | 云平台的元数据服务在这里。这份名单很短，**不是完整的 SSRF 防护**：集群能到的其他地方照样能到 |
| 未指定地址、组播地址、带区域标识的地址 | 拒绝 | 不是合法的后端 |
| 内嵌 IPv4 的 IPv6 地址段 | 拒绝 | 能到达与内嵌地址相同的地方 |
| 回环地址与 `localhost` | 默认拒绝；网关可显式放开 | 代理的管理接口通常监听在这里 |
| 末段是数字、或以 `0x` 开头的主机名 | 拒绝 | 解析器可能把它读成地址；真实的顶级域没有数字的 |

同一个地址的不同写法会被归一成同一个后端。

局限：后端是一个域名时，它解析到哪里由 Envoy 在运行时决定，这里拦不住一个解析到上述地址的域名。在 Kubernetes 上后端是 Service 而不是任意地址，这个缺口主要存在于文件配置模式。

状态：已实现。

A backend is somewhere the gateway connects to because the configuration says so, and the configuration may come from a tenant, so some destinations are refused:

| Address | Handling | Reason |
|---|---|---|
| Link-local addresses (IPv4 and IPv6), and a few well-known cloud metadata addresses outside that range (Alibaba Cloud ECS's, `fd00:ec2::254` AWS over IPv6, `fd20:ce::254` GCE over IPv6; the list is `metadataAddresses` in `envoycfg`) | Refused | Cloud metadata services live there. The list is short and **not a complete defence against request forgery**: whatever else the cluster can reach stays reachable |
| The unspecified address, multicast, addresses with a zone | Refused | Not a valid backend |
| IPv6 ranges that embed an IPv4 address | Refused | They reach the same place as the embedded address |
| Loopback addresses and `localhost` | Refused by default; a gateway can allow them explicitly | The proxy's admin interface usually listens there |
| Hostnames whose last label is numeric or starts with `0x` | Refused | A resolver may read them as an address; no real top-level domain is numeric |

Different spellings of one address are folded into one backend.

Limitation: when a backend is a DNS name, Envoy decides at run time where it resolves, and a name that resolves to one of the addresses above cannot be caught here. On Kubernetes a backend is a Service rather than an arbitrary address, so the gap is mostly one of file configuration.

Status: implemented.

### Kubernetes 上的后端：EndpointSlice / Backends on Kubernetes: EndpointSlices

默认（Helm `gateway.backendEndpoints: endpointSlice`，`--backend-endpoints=endpointSlice`）路由的后端是 Service 的就绪 Pod，取自 EndpointSlice，经 EDS 下发，不再经 kube-proxy 转发到集群 IP：

- **只认 endpointslice 控制器建的 slice**（标签 `endpointslice.kubernetes.io/managed-by: endpointslice-controller.k8s.io`），**并且只认有选择器的 Service 的**。理由是 SSRF：任何能在某命名空间写 EndpointSlice 的人，都能给一个没有选择器的 Service 手写一份指向任意地址的 slice，网关会替他去连——包括他自己的权限到不了的内网地址。**managed-by 只是一个标签**，有 EndpointSlice 创建权限的人也能写上它；控制器只给有选择器的 Service 建 slice，也不会去纠正没有选择器的 Service 的 slice，所以这个标签只和 EndpointSlice 创建权限的 RBAC 一样可靠，没有选择器的 Service 的 slice 不论标签如何默认都不用（这条后端回 503，路由状态写明）。有选择器时控制器建的 slice 里是被选中的 Pod 的地址，租户选不了（手写一份同名标签的 slice 仍可能被并进来，同样取决于谁有创建权限）。其他 slice（标签不对的、镜像控制器从手写 Endpoints 生成的）一律忽略，路由状态写明忽略了几份；要认它们以及没有选择器的 Service，安装级开关 `gateway.unmanagedEndpointSlices`（`--unmanaged-endpointslices`）默认关。**打开它等于允许租户把网关指向集群可达的任何私网地址**；不论开关、不论有没有选择器，slice 里不是私网的地址都要在 GatewayClass 参数 `externalBackends.endpointCIDRs` 里列出才用（Pod 网段不在私网的集群要列入 Pod 网段）（[gateway-api.md](gateway-api.md) 第 13 节）。对照：集群 IP 模式下 kube-proxy 同样会把请求转给手写 Endpoints 指的任意地址，可达范围与打开这个开关相同。slice 只算它所在命名空间的同名 Service，别的命名空间塞不进来。地址仍过上面的禁止地址检查（回环、链路本地、已知元数据地址等），不过的丢掉并在路由状态里写数量。
- **端点**：只取 `ready` 为真（不写按 Kubernetes 约定视为就绪）且不在 `terminating` 的；`serving` 不看（终止中的不再接新请求，Envoy 移除主机不主动断已有连接）。地址族只收 IPv4、IPv6（FQDN 不收），双栈 Service 只取它的主地址族（`spec.ipFamilies[0]`），一个 Pod 算一个端点。
- **端口**：路由写的是 Service 端口，按它的名字到每份 slice 的 `ports` 里找对应端口号，所以命名的 `targetPort`、各 Pod 端口号不同也对。
- **数量**：一个后端最多 1024 个端点，超出时按地址排序取前 1024 个，路由照常提供服务并在状态里写明。端点计入第 10 节的配额（每个命名空间 2 万、全网关 10 万），**每个后端只算一次**，不论多少条路由、多少个端口用它。**扩容超过配额不会让路由下线**：按路由的先后（先来的先算），配额用完时后算到的后端只拿剩下的端点数，可能是 0（这部分回 503），路由照常提供服务、状态写明，指标 `mxwaf_controlplane_endpoints_cut_backends` 按网关计数。触发条件是 Pod 增多（例如 HPA 扩容）使就绪端点总数超过配额；如果让路由下线，它的请求会落到更宽的路由上，可能是别人的、更弱的 WAF 策略。
- **没有就绪端点**：集群为空，Envoy 回 503（与集群 IP 下 kube-proxy 拒连效果相近）。headless Service 因此可以用了；ExternalName 只在 GatewayClass 参数允许时可用（[gateway-api.md](gateway-api.md) 第 13 节）。
- **频率**：EndpointSlice 变化按 Gateway 合并，同一 Gateway 至多每 1 秒重建一次（与发布、拒收重查共用同一个节流器实现）；端点变化只改 EDS，不动监听器和路由表。
- **读取范围**：控制面在整个集群只读 list/watch EndpointSlice（ClusterRole 加 `discovery.k8s.io/endpointslices` 的 get、list、watch），与读 Service 相同。没有改成只看有路由的命名空间：那个集合随路由变化，而缓存的命名空间在启动时就固定了。缓存只留转换要读的字段（去掉拓扑、hint、指向的 Pod 等），不认手写 slice 时只缓存控制器建的。每次重建只按标签列出路由用到的 Service 的 slice。
- **回到集群 IP**：`gateway.backendEndpoints: clusterIP`（`--backend-endpoints=clusterIP`）恢复以前的行为（后端是 Service 的集群 IP，headless 拒绝，不读 EndpointSlice）。**不会自动回退**：静默切换会让负载与会话行为说变就变。

未验证：以上在真实集群与真实 Envoy 上都没有测过（滚动更新时的抖动、EDS 生效、空集群 503）。

By default (Helm `gateway.backendEndpoints: endpointSlice`, `--backend-endpoints=endpointSlice`) a route's backend is its Service's ready Pods, read from EndpointSlices and delivered over EDS, no longer through kube-proxy to the cluster IP:

- **Only slices the endpointslice controller made count** (label `endpointslice.kubernetes.io/managed-by: endpointslice-controller.k8s.io`), **and only for Services with a selector**. The reason is request forgery: anyone who may write EndpointSlices in a namespace can write one for a Service without a selector pointing at any address, and the gateway would connect there on their behalf, internal addresses their own permissions do not reach included. **The managed-by label is only a label**: whoever may create EndpointSlices can write it too. The controller makes slices only for Services with a selector and never corrects those of a Service without one, so the label is only as strong as RBAC on creating EndpointSlices, and by default the slices of a Service without a selector are not used whatever their labels (that backend answers 503, and route status says why). For a Service with a selector the controller's slices hold the addresses of the Pods it selects, which a tenant does not choose (a hand-written slice with the same labels may still be merged in, again as far as RBAC on creating them allows). Other slices (wrongly labelled ones, and those the mirroring controller makes from hand-written Endpoints) are ignored, and route status says how many; the installation switch `gateway.unmanagedEndpointSlices` (`--unmanaged-endpointslices`), off by default, lets them, and Services without a selector, count. **Turning it on lets tenants point the gateway at any private address the cluster reaches**; whatever the switch or the selector, an address in a slice that is not private is taken only when the GatewayClass parameter `externalBackends.endpointCIDRs` lists it (a cluster whose Pod range is not private lists it) (section 13 of [gateway-api.md](gateway-api.md)). For comparison: with cluster IPs, kube-proxy forwards to whatever hand-written Endpoints name just the same, the reach this switch gives. A slice counts only for the Service of its name in its own namespace, so another namespace cannot add to it. Addresses still go through the checks above (loopback, link-local, well-known metadata addresses and so on); those that fail are dropped and counted in route status.
- **Endpoints**: only those `ready` (left out means ready, as Kubernetes defines it) and not `terminating`; `serving` is not looked at (a terminating Pod takes no new requests, and Envoy removing a host does not cut its connections). IPv4 and IPv6 only (never FQDN), and of a dual-stack Service only its primary family (`spec.ipFamilies[0]`), so a Pod is one endpoint.
- **Ports**: a route names the Service's port; its name finds the port number in each slice's `ports`, so a named `targetPort`, with Pods on different numbers, works.
- **How many**: at most 1024 endpoints per backend; past that the first 1024 by address are used, the route is served as usual and its status says so. Endpoints count towards the quotas of section 10 (20,000 per namespace, 100,000 per gateway), **each backend once**, however many routes and ports use it. **Scaling past the quota never takes a route down**: in route order (earlier first), once the quota is used up a backend charged later gets only what is left, possibly nothing (that share answers 503); the route stays served, its status says so, and the metric `mxwaf_controlplane_endpoints_cut_backends` counts such backends by gateway. The trigger is Pods growing in number (an HPA scaling up, say) until the ready endpoints exceed the quota; taking the route down instead would send its requests to a broader route, possibly another owner's with a weaker WAF policy.
- **No ready endpoint**: the cluster is empty and Envoy answers 503 (much as kube-proxy refusing the connection to a cluster IP). Headless Services therefore work; ExternalName ones only where the GatewayClass parameters allow them (section 13 of [gateway-api.md](gateway-api.md)).
- **How often**: EndpointSlice changes are coalesced per Gateway, rebuilt at most once a second (the same throttle as for releases and refusal rechecks); endpoint changes change EDS alone, not listeners or route tables.
- **What is read**: the control plane lists and watches EndpointSlices across the cluster, read-only (the ClusterRole gains get, list and watch on `discovery.k8s.io/endpointslices`), as it does Services. It is not narrowed to the namespaces with routes: that set changes with the routes, while the cache's namespaces are fixed at start. The cache keeps only the fields the conversion reads (topology, hints, the Pods pointed to are dropped), and holds only the controller's slices unless hand-written ones are allowed. Each rebuild lists by label only the slices of the Services its routes use.
- **Back to cluster IPs**: `gateway.backendEndpoints: clusterIP` (`--backend-endpoints=clusterIP`) restores the earlier behaviour (a backend is the Service's cluster IP, headless Services are refused, no EndpointSlice is read). **Nothing switches over by itself**: a silent switch would change load balancing and session behaviour without warning.

Unverified: none of this has been tested on a real cluster or a real Envoy (churn during a rolling update, EDS taking effect, 503 from an empty cluster).

---

## 9. 出错时 / On failure

| 情况 | 行为 | 状态 |
|---|---|---|
| 某条策略无效、重名或冲突落败 | 不生效并报错；目标路由回落到上一层，并在该路由上列出这条策略 | 已实现 |
| 合并后的 WAF 策略无效，或无法翻译 | 这条路由不检查放行，状态写明，计入 `mxwaf_controlplane_uninspected_routes`，访问规则与显式的请求体上限照常 | 已实现 |
| 访问策略有问题，或名单放不下 | 这条路由回 503 | 已实现 |
| 网关的配置无效 | 整个网关不产生新配置，上一版快照继续生效 | 已实现 |
| 生成的 Envoy 配置不符合 Envoy 自己的约束 | 视为生成器的缺陷，不产生配置 | 已实现 |

错误报告有上限（每个网关 50 条），内容里来自配置的文字都经过转义和截断。

| Situation | Behaviour | Status |
|---|---|---|
| A policy is invalid, duplicated or loses a conflict | Not applied and reported; its routes fall back to the next layer and list the policy | Implemented |
| The merged WAF policy is invalid or cannot be translated | The route is served uninspected, said in status and counted in `mxwaf_controlplane_uninspected_routes`, with its access rules and an explicit body limit holding | Implemented |
| The access policy has a problem, or its lists do not fit | The route answers 503 | Implemented |
| A gateway's configuration is invalid | No new configuration for the gateway; the previous snapshot stays in effect | Implemented |
| The generated Envoy configuration violates Envoy's own constraints | Treated as a defect of the generator; no configuration | Implemented |

Problem reports are bounded (50 per gateway), and any text taken from the configuration is escaped and truncated.

---

## 10. Kubernetes 资源 / Kubernetes resources

路由用 Gateway API 的标准资源；安全策略用本项目的资源 `WAFPolicy`（组 `mxwaf.matrixplus.io`，版本 `v1alpha1`）。它的字段与第 5 节一一对应，用 `targetRef` 指向 Gateway、HTTPRoute 或命名空间。清单在 `controlplane/config/crd/`，由类型生成，闸门会检查两者一致。

校验有两道：清单里的约束让 API 服务器拒绝大多数错误；控制面读到资源后再校验一遍，不依赖前者。**写了但写错的值不会被当成「没写」**：没写表示继承上一层，把写错当成没写会让一条严格的策略悄悄变成上一层的值。写错的策略被拒绝，并列在它本想作用的路由上。

从 Gateway 与 HTTPRoute 到内部模型的转换遵守下面几条：

| 规则 | 说明 |
|---|---|
| 监听器的准入由 Gateway 的所有者决定 | 默认只接受同命名空间的路由；按标签选择时，标签未知的命名空间不匹配；取值不认识一律拒绝 |
| 同一端口上的监听器相互隔离 | 一个主机名属于覆盖它的最具体的监听器，只有那个监听器接受的路由能在它下面提供服务；宽泛监听器放进来的通配路由也进不去。没有被提供服务的监听器仍然占着自己的主机名；端口与主机名都相同的两个监听器都不提供服务 |
| 一个所有者的错误不影响别人 | 无效、不支持、超配额或冲突的路由被剔除并报告，其余照常 |
| 先来的路由保住自己的主机名与路径 | 两条路由要同一个主机名与路径时，创建时间早的保留；没有时间戳的排在后面 |
| 有任何一条规则无法照原样提供服务的路由，整条不提供服务 | 只去掉那一条规则，它的请求会落到同一路由里范围更宽的规则上，等于以更弱的形式提供 |
| 后端用 Service 的集群地址 | 不用域名；ExternalName 类型（GatewayClass 参数允许的除外，名字由控制面解析，见 [gateway-api.md](gateway-api.md) 第 13 节）与无集群地址的 Service 被拒绝；其他命名空间的 Service 要那个命名空间里有 ReferenceGrant 允许（见下文「跨命名空间的后端」） |
| 配额 | 每个命名空间在一个网关上最多 2000 条路由、带进 2000 个新的主机名，全网关 10000 条路由、20000 个不同的主机名；每个端口的路由表不超过 20 万条（每条路由的每个主机名算一条，再加「通配路由数 × 主机名数」），其中一个命名空间的路由点名的主机名最多占 4 万条；后端每个命名空间最多 2000 个不同的（Service 加端口算一个）、2 万个端点（每个后端算一次，不论多少路由与端口用它：读 EndpointSlice 时是就绪 Pod 数，每个后端至多 1024；集群 IP 时算一个；超出时后算到的后端端点被截短而不是让路由下线，见第 8 节），全网关 10000 个、10 万个。其他配额放不下的路由整条不提供服务（不会只提供一部分），先来的保留；所以五个命名空间各自用满份额，就能占满整个网关 |

一条规则可以有 1 到 16 个后端，按权重分流（不写权重算 1；同一个 Service 的同一端口写两次合并、权重相加）；全部为 0 时这条规则回 500，路径仍归它，不让请求落到更宽的路由上；这条路由上 WAF 过滤器关闭（请求到不了任何后端，检测保护不了什么，而响应阶段的规则会把这个 500 当成应用出错拦成 403），访问控制照常生效，路由状态里写明这一点。后端无效（Service 名不合法或不存在、端口缺失、越界或不存在、未获允许的 ExternalName、无集群地址、不允许的地址、其他命名空间且没有授权、不支持的 `appProtocol`、不支持的类型或组）时，**按 Gateway API 只让分给它的那一份流量回 500**，同一规则里有效的后端照常分到其余的流量：生成的加权集群里多一项指向不存在的集群名（以点开头，不可能是后端名），路由的 `cluster_not_found_response_code` 设为 500；这张路由表因此显式写 `validate_clusters: false`（走 RDS 时本来就是默认值，内联的静态配置不是）；这一项管**整张路由表**（内联的静态表同样），Envoy 不再替表里任何路由核对集群是否存在，靠的是生成器自己为每个后端生成集群。路由状态写明是哪个后端、它那一份回 500。整条规则回 500、WAF 不检查、路径仍归它的情况：一个后端也没写、没有一个有效后端、有效后端的权重全是 0、权重越界、同一后端合并后权重超限；这样请求不会落到更宽的、可能是别的命名空间的路由上；同一路由的其他规则照常。路由状态里 ResolvedRefs 为 False 并写明原因（没写后端时不算引用无效；原因有几种时取 RefNotPermitted、InvalidKind、UnsupportedProtocol、BackendNotFound 中靠前的）。权重明确写成 0 的无效后端本来就分不到流量，只从规则里略掉，ResolvedRefs 照样为 False（比如先写好、Service 还没建的金丝雀）。分给无效后端的那一份请求仍经过 WAF（同一路由上有效的那几份要检查），所以开了响应阶段检查、规则把 5xx 当成应用出错时，这一份可能被拦成 403 而不是 500（**未验证**，未在 Envoy 上实测）。文件配置里用 `backends` 代替 `backend`。在 Envoy 1.39.4 上实测过分流比例，以及 WAF 拦截模式下全零的规则回 500、其他路由照常拦截；**按份额回 500 未在 Envoy 上实测**。

超时与重试（每条规则的 `timeouts`、`retry`；文件配置里同名）：

| 字段 | 生成的 Envoy 配置 | 上限与默认 |
|---|---|---|
| `timeouts.request` | 路由超时，覆盖所有重试 | 最长 1 小时；`0s`（不限）按 1 小时算；不写时用 Envoy 的默认 15 秒。后端一个字节都不回时，流空闲 5 分钟（Envoy 默认）先到 |
| `timeouts.backendRequest` | 每次尝试的超时 | 最长 1 小时，不能大于 `request`；`0s` 表示每次尝试不单独限时 |
| `retry.attempts` | 重试次数 | 1 到 5，不写算 1 |
| `retry.codes` | 按这些状态码重试 | 只收 500 到 599；4xx 整条路由不提供服务 |
| `retry.backoff` | Envoy 指数退避的基准间隔 | 最长 10 秒；不写用 Envoy 的默认。Envoy 的退避带随机抖动，第一次重试可能早于这个值，**与 Gateway API「不早于」的要求不一致** |

- **不写 `retry`**：只在请求不可能到过后端时重试一次，即连接失败、流被拒、请求发出前连接被重置（`connect-failure,refused-stream,reset-before-request`）。这几种重放对任何方法都安全；Envoy 的 `reset` 还包括请求发出之后的重置和读超时，重放可能让 POST 执行两次，所以不用。
- **写了 `retry`**：是路由所有者明确要的，按 Gateway API 的要求对断开、重置和超时都重试（`connect-failure,refused-stream,reset`），列了状态码的再按状态码重试。**这时非幂等请求（POST 等）可能被后端执行不止一次**，要由所有者判断。
- 每个后端都有重试预算：同时进行的重试不超过活跃请求的 20%（至少允许 3 个）。它取代 Envoy 默认的「最多 3 个并发重试」，负载高时允许的重试比默认多；限的是并发数，不是速率，后端很快回 5xx 时，`attempts` 为 5 的路由最多把请求放大约 6 倍。重试预算按后端计；同一个后端只有在它的命名空间用 ReferenceGrant 授权之后才会被别的命名空间的路由共用，预算也就只和被授权的租户共用。
- WAF 在重试之前，对一个请求只检查一次；响应阶段只看最终那次响应。请求体在重试时由 Envoy 保留重发，超过缓冲上限（默认 1 MiB）的请求体不重试。
- 在 Envoy 1.39.4 上实测过：按状态码重试的次数、不写 `retry` 时 503 不重试、整体超时与每次尝试超时回 504、连不上的后端按默认重试一次、WAF 拦截模式下带请求体的重试照常重发而攻击请求不到后端。

超出上表上限的值、写错格式的时长、4xx 状态码，都让整条路由不提供服务并在状态里说明。

GRPCRoute（`gateway.networking.k8s.io/v1`）：

- 与 HTTPRoute 走同一套规则：挂载、主机名、冲突、配额、无效后端回 500、ResolvedRefs，都与 HTTPRoute 相同。**与 Gateway API 不同的取舍**：规范要求同一监听器上主机名相交的 HTTPRoute 与 GRPCRoute 只接受较老的那一个；这里按匹配逐条判，同一匹配老的赢，不同路径两者共存，一个租户的 GRPCRoute 不会让别人的 HTTPRoute 整条下线。集群没装 GRPCRoute 资源时，控制面照常服务 HTTPRoute，GRPCRoute 不监听也不服务（装上后要重启控制面）。监听器的 `allowedRoutes.kinds` 只写了 HTTPRoute 时，GRPCRoute 不挂上去。同名的 HTTPRoute 与 GRPCRoute 是两条路由，状态各写各的。
- 匹配：服务加方法转成路径精确匹配 `/服务/方法`，只写服务转成路径前缀 `/服务`，请求头按精确值匹配。只写方法不写服务、正则匹配，整条路由不提供服务。
- 只转发 gRPC 与 gRPC-Web：同一个匹配上，Content-Type 恰好是 `application/grpc`、`application/grpc+proto`，或 gRPC-Web 的 `application/grpc-web`、`application/grpc-web+proto`、`application/grpc-web-text`、`application/grpc-web-text+proto`（固定的锚定匹配）的转给后端；其余由网关直接回 415，路径仍归这条路由，不落到更宽的路由上。带参数、其他编码、多个 Content-Type 头（Envoy 会用逗号拼起来）、大小写不同的写法，也都回 415（偏严）。类型以 `application/grpc` 开头的请求（如 `application/grpc+json`），Envoy 会把这个 415 换成 gRPC 形式的应答：HTTP 200 加 `grpc-status: 2`（UNKNOWN），客户端看到的是 UNKNOWN。在 Envoy 1.39.4 上实测过，这种请求不会到达后端。这样普通 HTTP 请求体不能借 gRPC 路径躲过请求体检查。
- 后端走明文 HTTP/2（h2c），与同一个 Service 的 HTTP/1 集群分开。端口的 `appProtocol` 只能不写或写 `kubernetes.io/h2c`，其他值（包括 `grpc`、`http2`）这个后端无效、ResolvedRefs 原因为 UnsupportedProtocol（见下文「后端协议」）。
- 时长：认客户端的 `grpc-timeout`，上限 1 小时；不带时就是 1 小时，不用普通路由的 15 秒默认值，否则长流会被切断。空闲的流仍受 5 分钟空闲超时约束。这意味着任何客户端都能把一次调用撑到 1 小时（每几分钟发一条消息）；每个后端集群默认最多 1024 个并发请求，占满的只是这个租户自己的服务，不影响别人。不写重试，只用默认的「请求发出前失败才重试一次」。
- WAF：只按请求头和路径判定，消息体不检查（`grpc_body headers_only`），每次调用都记一条「未检查」事件。模块只对 HTTP/2 上的 POST 这样做；走 HTTP/1.1 的 gRPC 请求照常检查请求体，解析不了按 `unparsedBody` 处理（默认放行并记录）。只按请求头判定的类型只有 `application/grpc` 和 `application/grpc+proto`；gRPC-Web 照常检查请求体（见下一条）。网关转发的类型之外的到不了 WAF。**已知局限**：载荷放在 protobuf 消息体里，WAF 看不到；gRPC 后端要自己校验输入。`max_body_bytes` 按整条流累计，长流超过上限会在中途收到 413，需要长流的服务要在策略里调大。
- 策略：网关级和命名空间级的 WAF、访问控制策略都对 GRPCRoute 生效；**路由级策略只能指向 HTTPRoute，到不了 GRPCRoute**（目标种类以后再加）。
- gRPC-Web：Envoy 的 `envoy.filters.http.grpc_web` 过滤器把它转成 gRPC 再发给后端。过滤器顺序是访问控制 → WAF → CORS → gRPC-Web → 路由器：**WAF 必须在它前面**，放在后面时请求已被改成 `application/grpc`（`-text` 的已解开 base64），开了 `grpc_body headers_only` 的路由就整段不检查；在前面时 WAF 按浏览器发来的原样检查，`-text` 是 base64，属于读不懂的内容，按原始内容扫、命中才拦并记录。这个过滤器在每个监听器上都有、默认关闭，只在 GRPCRoute 的转发项上按路由打开（`typed_per_filter_config` 里的 `FilterConfig`）；HTTPRoute 上的 grpc-web 请求原样转给后端。始终挂着是为了第一条 GRPCRoute 出现时只改路由表、不改监听器（改监听器会排空连接）。**gRPC-Web 没有 CORS**：CORS 过滤器已实现，但它是 HTTPRoute 的过滤器，gRPC 路由不接受 CORS 策略（`envoycfg/filters.go`），所以 gRPC-Web 仍只能同源调用，跨源的预检请求（OPTIONS）在 GRPCRoute 上回 415。按路由打开（不带配置的 `FilterConfig`）与转码结果**未在 Envoy 上实测**。
- 在 Envoy 1.39.4 上实测过（WAF 拦截模式，后端 h2c）：一元调用、服务端流、客户端流、双向流（包括服务端先发消息）都正常；客户端 2 秒超时在 2.0 秒得到 DeadlineExceeded，不带超时的流持续 20 秒没被切；扫描器 UA、Cookie 注入、查询参数里的路径穿越被拦，客户端收到 200 加 `grpc-status: 7`；消息体里的注入会放行（符合上面的局限）；非 gRPC 请求回 415。

跨命名空间的后端：

- 目标命名空间里要有 ReferenceGrant：`from` 为 `gateway.networking.k8s.io` 组的 `HTTPRoute`（或 `GRPCRoute`，各管各的）、`namespace` 等于路由所在命名空间；`to` 为核心组（`""`）的 `Service`，`name` 不写表示该命名空间的全部 Service，写了只许那一个。写在路由自己命名空间里的、`from` 种类或命名空间不对的、`to` 是别的种类的，都不算。缺省拒绝。
- 没有授权时这个后端无效，ResolvedRefs 为 False、原因 RefNotPermitted，它的份额回 500。**先查授权再查 Service**，所以消息不透露对方命名空间里有没有这个 Service；授权之前也不读它的 EndpointSlice。
- 授权的增删会触发所有 Gateway 重算（与证书的授权共用一个监听，授权很少变）；撤销后下一次重算这个后端变回无效。已经建立的长连接（WebSocket、gRPC 流）在撤销授权后不会被主动断开（未验证），写进已知限制。
- **授权之后，被借用的 Service 按引用它的路由所在命名空间的 WAF 策略防护**：策略跟着路由走，不跟着 Service 走。对方命名空间的路由若配成观察（`Observe`）或关掉 WAF，经它到达这个 Service 的请求就只记录或不检查；Service 的所有者给授权之前要想清楚这一点，只授权给信得过的命名空间，必要时用 `name` 只授权一个 Service。
- 配额（后端数、端点数）记在**路由所在的命名空间**上：发布方付费，借用别人的 Service 不会用掉对方的份额。集群名带着 Service 的命名空间（`命名空间.名字.端口`），不同命名空间的路由指向同一个 Service 时共用一个集群。端点的信任规则不变（默认只认有选择器的 Service、由 endpointslice 控制器生成的 EndpointSlice，且与 Service 同命名空间）。

后端协议（Service 端口的 `appProtocol`）：

| `appProtocol` | HTTPRoute | GRPCRoute |
|---|---|---|
| 不写、`http`（不分大小写） | HTTP/1 | h2c |
| `kubernetes.io/h2c` | 明文 HTTP/2（h2c），集群名加 `.h2`，与同一端口的 HTTP/1 集群分开 | h2c |
| `kubernetes.io/ws` | HTTP/1，可升级为 WebSocket；安装级关闭 WebSocket 时无效（UnsupportedProtocol） | 无效 |
| `kubernetes.io/wss`、`https` | 没有 BackendTLSPolicy 时无效（要到后端的 TLS）；有时见下 | 无效 |
| 其他（`grpc`、`http2`、网格自定义的名字等） | 无效，不猜 | 无效 |

无效的原因都是 UnsupportedProtocol。猜错协议每个请求都会失败，所以宁可拒绝并说明。

端口被 BackendTLSPolicy 指向时（第 16 节）只走 TLS：HTTPRoute 接受不写、`https`、`kubernetes.io/wss`，为 TLS 上的 HTTP/1；GRPCRoute 只接受不写，为 TLS 上的 HTTP/2（ALPN `h2`）；其余（`http`、`kubernetes.io/h2c`、`kubernetes.io/ws` 等说明文的值）与策略矛盾，无效（UnsupportedProtocol）。集群名加 `.tls`，与同一端口的明文集群分开。

WebSocket：

- **默认对所有路由开**（HCM `upgrade_configs` 里只有 `websocket`，不带自己的过滤器）：握手请求走和普通请求同一条过滤器链（访问控制 → WAF → 路由器），照常检查、拦截、封禁；收到后端的 101 之后，连接上的数据**不经过 WAF**（项目的既定行为），模块把这一次放行记为 `tunnel`。101 之前客户端先发的数据由模块回 403（`data-before-switch`），带请求体的伪升级按普通请求检查。
- 后端是 HTTP/2 的路由（GRPCRoute、`kubernetes.io/h2c` 端口）在路由上关掉升级：Envoy 不能把 HTTP/1 升级转给 HTTP/2 后端。`CONNECT` 不开，所以也不支持 HTTP/2 下游上的 WebSocket（RFC 8441）。
- 安装级开关：Helm `gateway.webSocket`（默认 `true`）、控制面 `--websocket`。关掉后监听器不接受升级（按 Envoy 的行为，没有配置的升级请求由 Envoy 回 403，未实测），指向 `kubernetes.io/ws` 端口的后端无效，GatewayClass 也不再声明 `HTTPRouteBackendProtocolWebSocket`。文件配置下 WebSocket 始终开着。
- **可见性**：**升级之后的流量不检查；每个隧道都留记录**。每打开一个隧道（一次成功的升级，即一条连接）模块都写一个 `uninspected` 事件、原因 `tunnel`，不论 `event_clean` 开没开，事件存储也收（它不算「按配置的普通放行」）；同时照常计入未检查计数。握手本身的判定照常记录。连接上之后的数据量、时长不在事件里。
- 超时：路由超时（`timeouts.request`，不写时 Envoy 默认 15 秒）按 Envoy 的定义从**下游请求结束**算起，已升级的连接在客户端关闭发送方向之前请求不结束，所以不会被它切断——这是读 Envoy 接口文档得出的，**未在 Envoy 上实测**。空闲回收靠 HCM 的流空闲超时（5 分钟，以后可配）：5 分钟没有任何数据的 WebSocket 会被断开，需要更久的应用要发心跳。连接空闲超时（60 秒）对有流的连接不生效。
- 路由表变化走 RDS，不改监听器，已升级的连接不被排空（见第 6 节，真实 Envoy 上未验证）。

过滤器（请求头、响应头修改，重定向，URL 改写，镜像，CORS；后端上只支持头部修改）见 [gateway-api.md](gateway-api.md)；镜像的目标在其他命名空间时同样要那边的 ReferenceGrant，没有时只略掉这个镜像。ExtensionRef 过滤器支持指向 ConfigMap 的直接应答（见 [gateway-api.md](gateway-api.md) 第 12 节）。目前不支持、遇到即整条路由不提供服务的：ExternalAuth 过滤器、指向 ConfigMap 直接应答以外的 ExtensionRef，以及写错或组合不合规的过滤器；会话保持；超过 16 个后端。HTTPS 监听器见第 14 节。这些是后续工作，不是设计取舍。

局限：

- **同一主机名下不同命名空间的路由按 Gateway API 的排序竞争**：更具体的匹配（更长的路径、带方法、带请求头或查询参数）拿到请求，不论路由属于谁；平局时旧的赢。也就是说，被同一个共享监听器接纳的租户之间可以互相接走流量，包括用方法或请求头匹配整段接走。我们试过两种跨命名空间的限制（主机名归最先的命名空间；共享主机名只许路径匹配），独立审查都找到了新的接管或停服办法（重建路由被旁人接管、加一条普通路由就停掉别人的匹配并接走流量、把整个网关逼进受限状态），所以不加特殊规则。**租户之间的隔离靠网关所有者**：互不信任的租户放到各自带主机名的监听器上（监听器之间的隔离是实测过的硬边界）。多个命名空间共用的主机名会写进 Gateway 的状态（谁能看到取决于谁有读 Gateway 的权限）。同样按 Gateway API：更具体的主机名优先于通配，`a.example.com` 的路由会接走 `*.example.com` 下这个主机名的全部流量，不写主机名的路由会接住具体主机名下没被覆盖的路径；这两种情况不在上面的报告里。
- 没有读取 EndpointSlice，流量经 Service 的集群地址转发，由集群自己的负载均衡分发到 Pod。
- 没有在真实集群上运行过；转换逻辑只用构造的对象测试。

状态：已实现（定义与转换）。

Routing uses the standard Gateway API resources; security policy uses this project's `WAFPolicy` (group `mxwaf.matrixplus.io`, version `v1alpha1`). Its fields mirror section 5 one to one, and a `targetRef` points it at a Gateway, an HTTPRoute or a namespace. The manifest lives in `controlplane/config/crd/`, is generated from the types, and the gate checks that the two agree.

Validation happens twice: the constraints in the manifest let the API server refuse most mistakes, and the control plane validates again on what it reads without relying on that. **A value that is present but wrong is never treated as absent**: absent means "inherit from the layer above", so reading a mistake as absent would quietly turn a strict policy into its parent's value. The policy is rejected and listed on the routes it was written for.

The conversion from Gateway and HTTPRoute to the internal model follows these rules:

| Rule | Detail |
|---|---|
| The Gateway's owner decides which routes a listener admits | Same namespace only by default; with a label selector, a namespace whose labels are unknown does not match; an unknown setting is a refusal |
| Listeners on one port are isolated from each other | A hostname belongs to the most specific listener that covers it, and only routes that listener admits may serve it; a wildcard route let in through a broad listener cannot reach in either. A listener that is not served still holds its hostname; two listeners with the same port and hostname are both left unserved |
| One owner's mistake does not affect the others | A route that is invalid, unsupported, over quota or in conflict is left out and reported; the rest is served |
| The earlier route keeps its hostname and path | When two routes want the same hostname and path the older one keeps it; a route without a timestamp sorts last |
| A route with any rule that cannot be served as written is left out as a whole | Leaving out only that rule would hand its requests to a broader rule of the same route, which is serving it in a weaker form |
| Backends use the Service's cluster address | Never a DNS name; ExternalName Services (but those the GatewayClass parameters allow, their names resolved by the control plane, section 13 of [gateway-api.md](gateway-api.md)) and Services without a cluster address are refused; a Service in another namespace needs a ReferenceGrant there that permits it (see "Backends in another namespace" below) |
| Quotas | Per namespace on one gateway at most 2000 routes and 2000 newly introduced hostnames; per gateway 10000 routes and 20000 distinct hostnames; per port a route table of at most 200,000 entries (one per hostname a route names, plus wildcard routes times hostnames), of which the hostnames named by one namespace's routes may take 40,000; backends per namespace at most 2000 distinct ones (a Service and port is one) and 20,000 endpoints (each backend once, however many routes and ports use it: with EndpointSlices its ready Pods, at most 1024 per backend; with cluster IPs one; past the quota the backends charged later are cut short rather than routes taken down, see section 8), per gateway 10000 and 100,000. A route that does not fit the other quotas is left out as a whole, never served in part, and earlier routes keep their place; so five namespaces using their full shares can fill the gateway |

A rule may have 1 to 16 backends and split by weight (a missing weight counts as 1; the same Service and port listed twice is merged, its weights added); when all are 0 the rule answers 500 and keeps its path, so requests do not fall to a broader route, and the WAF filter is off on it (no backend is reached, so inspection protects nothing, and the response rules would block the 500 as an application error with 403) while access control still applies, as the route's status says. When a backend is invalid (an invalid or missing Service name, a port missing, out of range or not on the Service, an ExternalName Service not allowed, no cluster address, an address that is not allowed, another namespace without a grant, an unsupported `appProtocol`, an unsupported kind or group), **only its share of the traffic answers 500, as Gateway API asks**, and the rule's valid backends get the rest: the generated weighted clusters have one more entry, naming a cluster that does not exist (it starts with a dot, which no backend name can), and the route's `cluster_not_found_response_code` is 500; that route table therefore says `validate_clusters: false` (already the default over RDS, but not for an inlined static configuration); it applies to **the whole route table** (inlined static ones too), so Envoy no longer checks for any of its routes that the cluster exists, relying on the generator making a cluster for every backend. The route's status names the backend and says its share answers 500. The whole rule answers 500, uninspected by the WAF, keeping its path, when it names no backend, has no valid backend, its valid backends all have weight 0, a weight is out of range, or merged weights go over the bound; requests then do not fall to a broader route, possibly another namespace's; the route's other rules are served. The route's status has ResolvedRefs False with the reason (a rule naming no backend is not an unresolved reference; of several reasons the first of RefNotPermitted, InvalidKind, UnsupportedProtocol, BackendNotFound). An invalid backend whose weight is explicitly 0 is sent nothing anyway and is only left out, ResolvedRefs still False (a canary written ahead of its Service, say). The invalid backends' share still passes through the WAF (the valid shares of the same route are inspected), so with response inspection on and rules that take a 5xx for an application fault, it may be blocked as 403 instead of 500 (**unverified**, not tested on Envoy). The file configuration uses `backends` in place of `backend`. The split, and the 500 of an all-zero rule under a blocking WAF while other routes still block, were tested on Envoy 1.39.4; **the 500 on a share alone is not tested on Envoy**.

Timeouts and retries (each rule's `timeouts` and `retry`; the same names in the file configuration):

| Field | Generated Envoy configuration | Bounds and defaults |
|---|---|---|
| `timeouts.request` | Route timeout, covering every retry | At most 1 hour; `0s` (none) counts as 1 hour; unset leaves Envoy's default of 15 seconds. A backend that sends no byte at all hits the 5-minute stream idle timeout (Envoy's default) first |
| `timeouts.backendRequest` | Per-try timeout | At most 1 hour and no longer than `request`; `0s` sets no per-try timeout |
| `retry.attempts` | Number of retries | 1 to 5, 1 when unset |
| `retry.codes` | Statuses retried | 500 to 599 only; a 4xx takes the whole route out of service |
| `retry.backoff` | Base interval of Envoy's exponential backoff | At most 10 seconds; unset leaves Envoy's default. Envoy's backoff is jittered, so a first retry may come sooner than this, **which falls short of Gateway API's "not before"** |

- **Without `retry`**, a request is retried once and only when it cannot have reached the backend: the connection failed, the stream was refused, or the connection reset before the request was sent (`connect-failure,refused-stream,reset-before-request`). Replaying those is safe for any method; Envoy's `reset` also covers resets and read timeouts after the request was sent, whose replay can run a POST twice, so it is not used.
- **With `retry`**, which is the route owner's explicit request, disconnects, resets and timeouts are retried as Gateway API asks (`connect-failure,refused-stream,reset`), and the listed statuses as well. **A non-idempotent request (a POST and the like) may then reach the backend more than once**; that is for the owner to judge.
- Every backend has a retry budget: retries in flight stay within 20% of its active requests (3 at least). It replaces Envoy's default of at most 3 concurrent retries, so under load it allows more than the default; it bounds concurrency, not rate, and against a backend that fails fast a route with `attempts` 5 multiplies requests by up to about 6. Budgets are per backend; routes of another namespace share a backend, and so its budget, only once its namespace has granted them with a ReferenceGrant.
- The WAF inspects a request once, before any retry, and the response phase sees only the final response. Envoy keeps the request body to send it again; a body over the buffer limit (1 MiB by default) is not retried.
- Tested on Envoy 1.39.4: the number of status retries, a 503 not retried without `retry`, 504 on the whole and on the per-try timeout, an unreachable backend retried once by default, and under a blocking WAF a request with a body resent on retry while an attack never reaches the backend.

A value beyond the bounds above, a malformed duration or a 4xx status takes the whole route out of service, and its status says why.

GRPCRoute (`gateway.networking.k8s.io/v1`):

- Served by the same rules as HTTPRoute: attachment, hostnames, conflicts, quotas, 500 on invalid backends and ResolvedRefs are the same. **A choice that differs from Gateway API**: the specification has an HTTPRoute and a GRPCRoute whose hostnames intersect on one listener accept only the older one; here matches are judged one by one, the older wins on the same match, and different paths coexist, so one tenant's GRPCRoute cannot take another's HTTPRoute out of service. In a cluster without the GRPCRoute resource the control plane serves HTTPRoutes as before and neither watches nor serves GRPCRoutes (restart it after installing the resource). A listener whose `allowedRoutes.kinds` lists HTTPRoute only does not take GRPCRoutes. An HTTPRoute and a GRPCRoute of the same name are two routes, each with its own status.
- Matches: service and method become the exact path `/service/method`, a service alone the path prefix `/service`; headers match by exact value. A method without its service, or a regular expression, takes the whole route out of service.
- Only gRPC and gRPC-Web are forwarded: on the same match, a Content-Type of exactly `application/grpc` or `application/grpc+proto`, or gRPC-Web's `application/grpc-web`, `application/grpc-web+proto`, `application/grpc-web-text` or `application/grpc-web-text+proto` (a fixed anchored match) goes to the backend, and anything else gets 415 from the gateway, the path still the route's, so it does not fall to a broader route. Parameters, other encodings, several Content-Type headers (which Envoy joins with commas) and other letter cases get 415 too (the stricter choice). For a request whose type starts with `application/grpc` (say `application/grpc+json`), Envoy turns that 415 into a gRPC reply, HTTP 200 with `grpc-status: 2` (UNKNOWN), which is what the client sees. Tested on Envoy 1.39.4: such a request does not reach the backend. A plain HTTP body therefore cannot use a gRPC path to escape body inspection.
- Backends are spoken to in HTTP/2 without TLS (h2c), as clusters apart from the HTTP/1 ones of the same Service. The port's `appProtocol` must be unset or `kubernetes.io/h2c`; any other value (`grpc` and `http2` included) makes the backend invalid, with ResolvedRefs reason UnsupportedProtocol (see "Backend protocols" below).
- Duration: the client's `grpc-timeout` is honoured up to 1 hour, and a call without one gets 1 hour, not the 15-second default of other routes, which would cut every stream. An idle stream is still closed by the 5-minute idle timeout. So any client can stretch a call to an hour by sending a message every few minutes; a backend cluster takes at most 1024 concurrent requests by default, and filling them affects that tenant's own service only. There is no retry policy of the route's own; the default, one retry only when the request cannot have been sent, applies.
- WAF: requests are judged by headers and path only, messages are not inspected (`grpc_body headers_only`), and every call records an uninspected event. The module does so for POSTs over HTTP/2 only; a gRPC request over HTTP/1.1 has its body inspected as usual, and one that cannot be parsed goes by `unparsedBody` (passed and recorded by default). Only `application/grpc` and `application/grpc+proto` are judged on headers alone; gRPC-Web has its body inspected as usual (next item). Types the gateway does not forward never reach the WAF. **Known limitation**: a payload inside a protobuf message is not seen by the WAF, and gRPC backends must validate their input. `max_body_bytes` counts the whole stream, so a long stream past it gets 413 midway; services with long streams need it raised in policy.
- Policies: gateway and namespace WAF and access policies apply to GRPCRoutes; **route policies can only target HTTPRoutes and do not reach a GRPCRoute** (a target kind for it is future work).
- gRPC-Web: Envoy's `envoy.filters.http.grpc_web` filter turns it into gRPC for the backend. The filter order is access control → WAF → CORS → gRPC-Web → router: **the WAF must come before it**; behind it, the request has become `application/grpc` (and `-text` has been decoded from base64), and a route with `grpc_body headers_only` would not inspect it at all. In front of it, the WAF inspects the request as the browser sent it; `-text` is base64, content it cannot read, so it is scanned raw, blocked only on a hit, and recorded. The filter is on every listener, off by default, and turned on per route on the forwarding entries of GRPCRoutes (a `FilterConfig` in `typed_per_filter_config`); a grpc-web request on an HTTPRoute goes to its backend untouched. It is always there so that the first GRPCRoute changes the route table and not the listener (which would drain connections). **gRPC-Web has no CORS**: the CORS filter exists, but it is an HTTPRoute filter and a gRPC route takes no CORS policy (`envoycfg/filters.go`), so gRPC-Web can still be called same-origin only, and a cross-origin preflight (OPTIONS) gets 415 on a GRPCRoute. Turning it on per route (a `FilterConfig` without configuration) and the translation are **not tested on Envoy**.
- Tested on Envoy 1.39.4 (blocking WAF, h2c backend): unary, server-streaming, client-streaming and bidirectional calls (the server speaking first included) work; a 2-second client deadline gives DeadlineExceeded at 2.0 s, and a stream without one ran 20 s uncut; a scanner User-Agent, an injection in a cookie and a traversal in the query are blocked, the client getting 200 with `grpc-status: 7`; an injection inside a message passes (the limitation above); non-gRPC requests get 415.

Backends in another namespace:

- A ReferenceGrant in the target namespace is needed: `from` an `HTTPRoute` (or a `GRPCRoute`, each for itself) of group `gateway.networking.k8s.io` in the route's namespace; `to` a `Service` of the core group (`""`), all of the namespace's Services when `name` is unset, that one when set. A grant in the route's own namespace, one whose `from` kind or namespace differs, or whose `to` is another kind, does not count. Refused by default.
- Without a grant the backend is invalid, ResolvedRefs False with reason RefNotPermitted, and its share answers 500. **The grant is checked before the Service is looked up**, so the message does not reveal whether such a Service exists over there; its EndpointSlices are not read before the grant either.
- A grant created or deleted rebuilds every Gateway (the same watch as grants for certificates; grants change rarely); once withdrawn, the backend is invalid again at the next rebuild. Long connections already open (WebSocket, gRPC streams) are not cut when a grant is withdrawn (unverified); this is in the known limitations.
- **Once granted, a borrowed Service is protected by the WAF policy of the referencing route's namespace**: policy follows the route, not the Service. If the other namespace's route is in observe mode (`Observe`) or has the WAF off, requests reaching this Service through it are only recorded, or not inspected at all; a Service's owner should weigh this before granting, grant only namespaces they trust, and use `name` to grant a single Service where needed.
- Quotas (backends, endpoints) are charged to **the route's namespace**: the publisher pays, and borrowing another namespace's Service does not use up that namespace's share. Cluster names carry the Service's namespace (`namespace.name.port`), so routes of different namespaces pointing at one Service share a cluster. The endpoint trust rules are unchanged (by default only slices the endpointslice controller made, for Services with a selector, in the Service's own namespace).

Backend protocols (a Service port's `appProtocol`):

| `appProtocol` | HTTPRoute | GRPCRoute |
|---|---|---|
| unset, `http` (any case) | HTTP/1 | h2c |
| `kubernetes.io/h2c` | HTTP/2 without TLS (h2c); the cluster name gets `.h2`, apart from the HTTP/1 cluster of the same port | h2c |
| `kubernetes.io/ws` | HTTP/1, upgradable to WebSocket; invalid (UnsupportedProtocol) when the installation turns WebSocket off | invalid |
| `kubernetes.io/wss`, `https` | invalid without a BackendTLSPolicy (it needs TLS to the backend); with one, see below | invalid |
| anything else (`grpc`, `http2`, a mesh's own names) | invalid, not guessed at | invalid |

The reason is always UnsupportedProtocol. A wrong guess fails every request, so the backend is refused, with a message, instead.

A port a BackendTLSPolicy targets (section 16) is spoken to in TLS only: an HTTPRoute takes it unset, `https` or `kubernetes.io/wss`, as HTTP/1 over TLS; a GRPCRoute takes it unset only, as HTTP/2 over TLS (ALPN `h2`); anything else (`http`, `kubernetes.io/h2c`, `kubernetes.io/ws`, values that say plain text) contradicts the policy and is invalid (UnsupportedProtocol). The cluster name gets `.tls`, apart from the plain cluster of the same port.

WebSocket:

- **On for every route by default** (only `websocket` in the HCM's `upgrade_configs`, with no filters of its own): the handshake goes through the same filter chain as any request (access control → WAF → router) and is inspected, refused and banned as usual; once the backend answers 101, the data on the connection **does not pass through the WAF** (the project's decided behaviour), and the module records that pass as `tunnel`. Data the client sends before the 101 gets 403 from the module (`data-before-switch`); a pretended upgrade with a body is inspected as an ordinary request.
- Routes whose backends are HTTP/2 (GRPCRoutes, `kubernetes.io/h2c` ports) turn upgrades off on the route: Envoy cannot carry an HTTP/1 upgrade to an HTTP/2 backend. `CONNECT` stays off, so WebSocket over HTTP/2 downstream (RFC 8441) is not supported.
- Installation switch: Helm `gateway.webSocket` (default `true`), control plane `--websocket`. Off, listeners take no upgrades (Envoy answers an upgrade it has no configuration for with 403, untested), backends on `kubernetes.io/ws` ports are invalid, and GatewayClasses no longer claim `HTTPRouteBackendProtocolWebSocket`. With the file configuration WebSocket is always on.
- **Visibility**: **upgraded traffic is not inspected; each tunnel is recorded.** For every tunnel opened (one successful upgrade, that is one connection) the module writes an `uninspected` event with reason `tunnel`, whether or not `event_clean` is on, and the event store keeps it (it is not an ordinary pass chosen by configuration); it is counted in the uninspected counter as well. The verdict on the handshake itself is recorded as usual. How much data the connection then carries, and for how long, is not in the event.
- Timeouts: the route timeout (`timeouts.request`, Envoy's 15 seconds when unset) runs, as Envoy defines it, from the **end of the downstream request**; on an upgraded connection the request does not end until the client closes its sending side, so the timeout does not cut it. This is from Envoy's API documentation and **not tested on Envoy**. Idle connections are reclaimed by the HCM stream idle timeout (5 minutes, configurable later): a WebSocket silent for 5 minutes is closed, and applications that need longer must send pings. The connection idle timeout (60 seconds) does not apply to a connection with a stream.
- Route table changes go over RDS and leave the listener alone, so upgraded connections are not drained (section 6; not verified on a real Envoy).

Filters (request and response header changes, redirects, URL rewrites, mirrors, CORS; header changes alone on backends) are in [gateway-api.md](gateway-api.md); a mirror whose target is in another namespace needs a ReferenceGrant there just the same, and without one that mirror alone is left out. The ExtensionRef filter is supported as a direct response to a ConfigMap (see section 12 of [gateway-api.md](gateway-api.md)). Not supported yet, and taking the whole route out of service: the ExternalAuth filter, an ExtensionRef other than that direct response, and filters written wrongly or combined against the rules; session persistence; more than 16 backends. HTTPS listeners: see section 14. These are work to come, not design choices.

Limitations:

- **Under one hostname, routes of different namespaces compete by Gateway API's ranking**: the more specific match (a longer path, a method, a header or query match) takes the request, whoever owns the route; on a tie the older route wins. Tenants admitted by one shared listener can therefore take each other's traffic, including whole, with a method or header match. Two cross-namespace restrictions were tried (a hostname belongs to the first namespace; shared hostnames accept path matches only), and independent review found a new way to take over or switch off someone else's routes in each (a re-created route handed to whoever waits, one plain route switching off another's matches and taking its traffic, forcing the whole gateway into the restricted mode), so no special rule is applied. **Isolating tenants is the Gateway owner's job**: tenants that do not trust each other go on listeners of their own with hostnames (isolation between listeners is a hard boundary, tested). Hostnames that several namespaces share are listed in the Gateway's status (who can see it depends on who may read the Gateway). Also by Gateway API: a more specific hostname ranks before a wildcard, so routes for `a.example.com` take all of that hostname's traffic from `*.example.com`, and routes without hostnames take the paths a specific hostname's routes leave uncovered; neither case is in that report.
- EndpointSlices are not read; traffic goes to the Service's cluster address and the cluster's own load balancing spreads it over the pods.
- None of this has run on a real cluster; the conversion is tested on constructed objects only.

Status: implemented (definitions and conversion).

---

## 11. 文件配置 / File configuration

> **0.1 实验性、未验证，勿用于生产。** 文件配置的解析与转换有实现，但没有虚机上的 Envoy 安装说明与示例，网关镜像里也不带独立运行所需的入口，界面与事件存储不随它提供。下面描述的是设计与已实现的解析行为，不是一条可直接用于生产的部署路径。
>
> **Experimental and unverified in 0.1; not for production.** The parsing and conversion of file configuration are implemented, but there is no Envoy-on-a-VM install guide or example, the gateway image carries no standalone entry point to run it, and the UI and event store do not come with it. What follows describes the design and the parsing behaviour that is implemented, not a deployment path ready for production.

没有 Kubernetes 时，配置写在一个 JSON 文件里，得到与 Kubernetes 路径相同的内部模型，后面的处理完全相同。网关级的 `waf` 就是系统设置，路由上的 `waf` 就是站点策略，字段名与取值与 `WAFPolicy` 资源一致。

文件整份接受或整份拒绝；拒绝时沿用已有的配置。下面这些都会使文件被拒绝，而不是被宽松地读进来：

| 情况 | 为什么拒绝 |
|---|---|
| 不认识的键，或大小写不同的键（`Mode`） | 拼错的 `waf` 或 `mode` 会让路由悄悄用上默认策略 |
| 同一个对象里重复的键 | 通用的 JSON 解析取最后一个，读文件的人和网关看到的会不一样 |
| `null` | 会被读成「没写」，而「没写」表示继承上一层 |
| 写了但写错的值（大小写不对、空串、类型不对、0 或负数的上限） | 同上：写错不能当成没写 |
| 文件之后还有内容、嵌套过深、超过 16 MiB | 不读不属于配置的东西 |

路由名在整个文件里唯一，因为策略按路由名找路由。文件格式目前只有 JSON；YAML 需要新的依赖，还没加。

运行方式有两种：

| 方式 | 用法 |
|---|---|
| 常驻（`mxwaf-controlplane-file`） | 读文件，经 xDS（双向 TLS，规则与 Kubernetes 模式相同）下发给代理；定时检查文件，变了就重新下发，代理不重启。启动时文件不可用就不启动。可选开只读管理接口（`-api-bind-address` 只接受回环地址，`-api-token-file` 静态令牌，见 management-api.md） |
| 一次性导出（`mxwaf-render`） | 把文件渲染成 Envoy 的启动配置，不需要控制面常驻 |

常驻模式下，一份文件整份生效或整份不生效：所有网关先全部构建，任何一个失败就什么都不变；有路由会降级、不检查或不可用的文件默认也拒绝（`-allow-degraded` 显式放行），所以下文「不检查」与 `Reject` 的 503 只在放行后才按路由生效；首次启动时文件被拒就不启动。被拒绝时沿用当前配置，记错误日志。

从文件里删掉的网关，已连接的代理保留现有配置，不会被下发空配置；控制面重启前，用这个网关证书新连上来的代理仍会拿到删除前的配置。要让它彻底停止，停掉它的代理或吊销它的证书。

文件模式没有 Kubernetes 的权限体系：能改这个文件的人就能改其中所有网关的路由与策略，只靠文件本身的权限保护。

状态：已实现。

Without Kubernetes, the configuration is a JSON file. It yields the same internal models as the Kubernetes path, and everything after that is shared. A gateway's `waf` is the system setting and a route's `waf` is its site policy; field names and values are those of the `WAFPolicy` resource.

A file is accepted as a whole or not at all; when it is refused, the configuration already in effect stays. All of the following make a file refused rather than read leniently:

| Case | Why it is refused |
|---|---|
| An unknown key, or a key in another case (`Mode`) | A misspelt `waf` or `mode` would quietly leave a route on the default policy |
| A key given twice in one object | A generic JSON reader takes the last one, so a reader of the file and the gateway would see different values |
| `null` | It would read as "absent", and absent means "inherit from the layer above" |
| A value that is present but wrong (wrong case, empty, wrong type, a zero or negative limit) | Likewise: a mistake must not read as absent |
| Content after the configuration, nesting too deep, more than 16 MiB | Nothing that is not configuration is read |

Route names are unique in the whole file, because policies find routes by name. The format is JSON only for now; YAML needs a new dependency that has not been added.

There are two ways to run it:

| Way | Use |
|---|---|
| Resident (`mxwaf-controlplane-file`) | Reads the file and serves it to the proxies over xDS (mutual TLS, same rules as in Kubernetes mode); checks the file periodically and delivers changes without restarting the proxies. It does not start on an unusable file. A read-only management API can be turned on (`-api-bind-address`, loopback only, with a static token from `-api-token-file`; see management-api.md) |
| One-off export (`mxwaf-render`) | Renders the file as an Envoy bootstrap; no resident control plane |

In resident mode a file takes effect as a whole or not at all: every gateway is built first, and if any fails nothing changes; a file under which some routes would be degraded, uninspected or unavailable is refused too, unless `-allow-degraded` is given, so "uninspected" below and the 503 of `Reject` take effect route by route only then; at first start a refused file means no start. A refused file leaves the configuration in effect and is logged.

A gateway taken out of the file is not sent an empty configuration: its connected proxies keep what they have, and until the control plane restarts a proxy that connects with that gateway's certificate still receives the configuration from before. To stop it for good, stop its proxies or revoke their certificate.

File mode has none of Kubernetes' access control: whoever can change the file can change every route and policy of every gateway in it, and the file's own permissions are the only protection.

Status: implemented.

---

## 12. 配置快照 / Snapshots

一个网关的全部配置（Envoy 的监听器与集群、每条路由的 WAF 配置）合成一个快照，带一个由内容算出的版本号：内容相同则版本相同，数据面收到的任何一项变了版本就变。

每条路由的 WAF 配置有四种状态：

| 状态 | 什么时候 | 结果 |
|---|---|---|
| 已应用 | 策略正常解析 | 按当前配置 |
| 降级 | 针对这条路由的某条策略被拒绝 | 用其余各层给出的配置，并标明。被拒的那条可能正是更严格的，所以这是变弱，状态里看得到 |
| 不检查 | 合并后的 WAF 策略无效、无法翻译、超长，或超过命名空间配额或网关配置总量（见下）；生效设置为 `context.onFailure: Reject` 的回 503（可从上层继承；写它的策略本身被拒时读不到这个设置，哪怕错在别的字段，仍按不检查） | 这条路由以 `mode off` 加 `off_reason no_policy` 转发（模块计 `no-route-policy`，显式请求体上限照常），不检查，访问规则照常；状态写明，指标 `mxwaf_controlplane_uninspected_routes` 按网关计数，告警 `MxwafRoutesUninspected`。这是用户定的「判断不了就放行」，与失败即拒绝冲突 |
| 不可用 | 访问策略有问题或放不下；或没有可用 WAF 配置、定义不可用且生效设置为 `context.onFailure: Reject`（计入 `mxwaf_controlplane_rejected_routes`） | 这条路由直接回 503：不放进所有者要挡住的地址，不在敏感路由上放弃检查，也不让请求落到范围更宽的路由上。WAF 过滤器在这条路由上关闭，否则它会因为找不到配置先回 500 |

**WAF 配置的配额**：每个代理要在内存里放下整份配置，所以网关有总量上限（32 MiB，按每个监听器算）。每个命名空间有固定配额（`--namespace-waf-quota-bytes`，Helm `controlplane.namespaceWAFQuotaBytes`，默认 4 MiB，总量的八分之一：单端口、网关层没有排除项时，八个命名空间用满也放得下；两个端口时一条路由计费一次、占两份，网关层排除项每条路由都占而不计费，放得下的就更少。约合 8000 条无排除项的路由，超过 Gateway 的路由数上限，或 64 条模块接受的最长路由）。超配额时只淘汰这个命名空间自己最长的路由，判定不看别的命名空间，所以跨不到别的租户。计费：一条路由只算一次，不管在几个监听器上；网关级策略的排除项不算（不是租户写的）；**命名空间级策略的排除项要算**，它是租户自己写的，不算的话一份长策略能乘以路由数绕过配额。**剩余风险**：配额之和可以超过总量，所有命名空间都在配额内而总量仍超时，由按实际字节占用最多的命名空间的最长路由让出（占着空间的先付），这时一个租户占的量会让另一个租户失去检查（或回 503），状态写明，告警 `MxwafGatewayWAFTotalExceeded`。能建很多命名空间的租户能分摊配额、走到这一步；平台要控制谁能在网关上建命名空间（`allowedRoutes`），必要时调低配额。设为 `Off` 的路由不是淘汰对象。文件模式整份文件一个作者，配额等于总量。

一条路由的策略出问题只影响这条路由。只有生成器拒绝整个网关时，构建才整体失败，这时继续使用上一版快照。

没有「沿用上一版」：每个副本各自出快照，一个副本以前见过什么，另一个副本未必见过。按历史决定会让各副本在同一份集群状态下给出不同的配置，而且看不出来。所以快照只由当前状态决定，同样的状态在每个副本上得到同样的版本。

局限：被拒的策略如果本来更严，路由会降级为更松的配置（状态里标明）；大部分写错的策略会先被 API 服务器按 CRD 的校验规则拒绝，到不了这一步。

状态：已实现（不含下发）。

The whole configuration of a gateway (Envoy listeners and clusters, the WAF configuration of every route) is assembled into one snapshot with a version computed from its content: equal content gives an equal version, and any change to what the data plane receives changes it.

The WAF configuration of each route is in one of four states:

| State | When | Result |
|---|---|---|
| Applied | The policy resolved normally | The current configuration |
| Degraded | A policy aimed at this route was rejected | What the remaining layers give, marked as such. The rejected policy may have been the stricter one, so this is a weakening, and a visible one |
| Uninspected | The merged WAF policy is invalid, cannot be translated, is too long, or is over its namespace's quota or the gateway's total (see below); with an effective `context.onFailure: Reject` it answers 503 (which can be inherited; a policy itself rejected, even over another field, leaves that setting unknown, and uninspected applies) | The route forwards under `mode off` with `off_reason no_policy` (counted as `no-route-policy`, an explicit body limit holding), uninspected, its access rules holding; status says so, the metric `mxwaf_controlplane_uninspected_routes` counts by gateway, and the alert is `MxwafRoutesUninspected`. This is the maintainers' decision that what cannot be judged passes, against failing closed |
| Unavailable | The access policy has a problem or does not fit; or no usable WAF configuration or definition with an effective `context.onFailure: Reject` (counted in `mxwaf_controlplane_rejected_routes`) | The route answers 503 itself: addresses its owner keeps out stay out, a sensitive route does not go unchecked, and it does not fall through to a broader route; with the WAF filter switched off on it (otherwise the filter would answer 500 first for want of a configuration): it is neither forwarded without a WAF nor allowed to fall through to a broader route |

**Quotas of WAF configuration**: every proxy holds the whole configuration in memory, so a gateway has a total (32 MiB, counted per listener). Each namespace has a fixed quota (`--namespace-waf-quota-bytes`, Helm `controlplane.namespaceWAFQuotaBytes`, 4 MiB by default, an eighth of the total: eight namespaces at full quota fit on one port with no exclusions at the Gateway; on two ports a route is billed once and held twice, and Gateway exclusions take room on every route unbilled, so fewer fit. About 8,000 routes without exclusions, past the limit on a Gateway's routes, or 64 of the longest the module accepts). Past it only that namespace's own longest routes give way, judged without looking at any other namespace, so it cannot reach another tenant. What counts: a route once, however many listeners it is on; not the exclusions of Gateway-level policies, which no tenant wrote; **but those of namespace-level policies**, which are the tenant's own and would otherwise multiply one long policy over routes past any quota. **The risk that remains**: quotas can add up past the total. With every namespace within its quota and the total still exceeded, the longest route of the namespace holding the most real bytes gives way (whoever holds the space pays first), and here what one tenant holds can cost another its inspection (or a 503); status says so and the alert is `MxwafGatewayWAFTotalExceeded`. A tenant able to create many namespaces can spread over quotas to get here, so a platform limits who may attach to a gateway (`allowedRoutes`) and lowers the quota if need be. Routes set to `Off` do not give way. In file mode one author writes the whole file, and the quota is the total.

A problem with one route's policy affects that route only. The build fails as a whole only when the generator refuses the gateway, and then the previous snapshot stays in effect.

There is no "keep what the route had before": every replica builds its own snapshot, and what one replica saw earlier another may not have. Deciding by history would let replicas serve different configurations for the same cluster state, invisibly. A snapshot therefore depends on the current state alone, and the same state gives the same version on every replica.

Limitation: when the rejected policy was the stricter one, the route is degraded to a looser configuration (and marked so); most mistakes are refused earlier by the API server under the CRD's validation rules.

Status: implemented (without delivery).

---

## 13. 依赖 / Dependencies

| 依赖 | 版本 | 许可证 | 用途 |
|---|---|---|---|
| go-control-plane 的 `envoy` 模块 | v1.39.0 | Apache-2.0 | Envoy 配置的类型 |
| protobuf（Go） | v1.36.12 | BSD-3-Clause | 上述类型的底层 |
| gateway-api | v1.6.3 | Apache-2.0 | Gateway、HTTPRoute 的类型 |
| apimachinery | v0.37.1 | Apache-2.0 | Kubernetes 资源的元数据类型 |

实际参与编译的第三方模块共 25 个，许可证为 Apache-2.0、BSD 或 MIT。依赖漏洞由 `make vuln` 用钉定版本的 govulncheck 检查，任何发现都使闸门失败。生成清单用的 controller-gen（v0.22.0）只在生成时运行，不进产物。

| Dependency | Version | Licence | Purpose |
|---|---|---|---|
| The `envoy` module of go-control-plane | v1.39.0 | Apache-2.0 | Types of the Envoy configuration |
| protobuf (Go) | v1.36.12 | BSD-3-Clause | Underlies those types |
| gateway-api | v1.6.3 | Apache-2.0 | Types of Gateway and HTTPRoute |
| apimachinery | v0.37.1 | Apache-2.0 | Metadata types of Kubernetes resources |

Twenty-five third-party modules take part in the build, under Apache-2.0, BSD or MIT licences. Dependency vulnerabilities are checked by `make vuln` with a pinned govulncheck; any finding fails the gate. controller-gen (v0.22.0), which generates the manifests, runs at generation time only and is not part of the product.

---

## 14. HTTPS 监听器与证书 / HTTPS listeners and certificates

网关终结 TLS。Kubernetes 上是 `protocol: HTTPS` 的监听器加 `tls.certificateRefs`；文件配置里是监听器上的 `tls.certificates`（证书与私钥的文件路径，可选 `serverName`）。

| 项 | 做法 |
|---|---|
| 协议版本 | TLS 1.2 到 1.3 |
| TLS 1.2 加密套件 | 只有带前向保密的 AEAD 套件（ECDHE 加 AES-GCM 或 ChaCha20），显式写出；Envoy 默认列表里的 CBC 套件不提供 |
| ALPN | h2、http/1.1 |
| 证书选择 | 按客户端请求的服务器名（SNI）。每个带主机名的监听器一条过滤器链；不带主机名的监听器是默认链，给不带 SNI 或 SNI 没有匹配的客户端；没有默认链时这些客户端被拒绝 |
| 路由 | 各链共用同一份路由。SNI 只决定证书，Host 头决定路由，与明文监听器相同 |
| 密钥类型 | RSA 2048 到 4096 位，ECDSA P-256 或 P-384；其他一律拒绝 |
| 同一端口 | 要么全是 HTTP，要么全是 HTTPS；混用时该端口的监听器都不提供服务 |

- **证书走 SDS，不内嵌在监听器里。** 证书更新只替换证书本身，监听器字节不变，Envoy 不会因此断开现有连接。证书内容计入快照版本，更新一定会下发。
- **证书在代理上按位置命名**（监听器、服务器名、序号；默认链用不可能是主机名的 `_default`），不按 Secret 名。经 ADS 时，只有快照里的每个证书名都在代理的请求里，控制面才回应；快照里一出现代理还没订阅的名字（它还没应用、或拒绝了用到这个名字的监听器），这个网关的所有证书更新都会停住，别的主机名的续期也包括在内。按位置命名后，只有过滤器链增减时才会出现新名字，换 Secret 或续期只改内容。正常变更时，新名字从进快照到代理应用监听器之间每个连着的代理会各有一条 `xds cache: ADS mode: not responding` 告警，属正常；持续出现说明代理拒绝了配置，证书更新也被一起挡住，要查代理那边的拒绝原因（未在 Envoy 上验证）。
- **证书在控制面就校验**：证书与私钥必须配对、类型受支持、大小有上限。Envoy 拒绝的证书会让它拒绝整次监听器更新，所以不能让它到达代理。证书有问题的监听器不提供服务，原因写在 Gateway 的状态里，消息里从不出现证书或私钥的内容。
- **跨命名空间引用要有 ReferenceGrant**（来源 Gateway，目标 Secret）。没有授权时先拒绝、不查 Secret，所以返回的消息不会透露别的命名空间里有没有这个 Secret。
- 只接受 `kubernetes.io/tls` 类型的 Secret；`mode` 只支持 `Terminate`；`tls.options` 与 `spec.tls.backend`（给后端的客户端证书）不支持，出现就不提供服务，而不是忽略后照常服务。`spec.tls.frontend`（客户端证书校验）只做严格模式，见 [gateway-api.md](gateway-api.md) 第 11 节。
- **读 Secret 的权限。** 控制面在集群范围有读 Secret 的权限，RBAC 无法按类型收窄：**控制面一旦被攻破，攻击者能读全集群的 Secret**，包括服务账号令牌。这和其他 Gateway 实现一样，属于部署时要接受的风险，控制面应单独部署、少暴露。代码自己的约束：缓存只向 API 服务器要 `kubernetes.io/tls` 类型的 Secret（按字段选择），每次只取网关的监听器引用到的那几个，代码里再过滤一次类型。私钥只在内存里，只下发给使用它的网关的代理（xDS 双向 TLS，客户端证书的名字必须是网关名），不写日志、不进状态。按命名空间授权目前做不到：缓存是集群范围的。
- **证书出问题时监听器下线，不保留上一份。** Secret 被删或被改成坏证书，对应主机名的过滤器链立即下线；端口上没有别的链时整个端口不再监听。这是 Gateway API 的语义（引用解析失败的监听器不服务），后果只限于那个监听器，但一次失败的续期就会停服，续期流程要先校验再写入。
- 文件模式常驻进程把证书文件读入后经 xDS 下发，文件内容变了就重新下发；读不了或不配对时整份配置不生效，沿用当前的。一次性导出（`mxwaf-render`）只写证书的文件路径，不把私钥写进启动配置；这种部署下换证书后要重启代理，除非验收证实 Envoy 会自己重新读取。

局限与未验证：
- 只验证了生成的配置符合 Envoy 1.39 的接口定义，还没在真实的 Envoy 上跑过：包括 SNI 选链、SDS 下发与证书热更新，以及导出模式下 Envoy 是否监视证书文件的变化（按接口说明，文件监视只对经 SDS 下发的证书生效；静态启动配置里的证书是否算在内，未验证）。
- 「P-384 可用」是按记忆里 Envoy 的支持范围定的，未验证。
- 依赖集群里的 Gateway API 清单提供 v1 版的 ReferenceGrant（v1.6 起提供）。
- 不同主机名的流量共用一条连接（HTTP/2 连接合并）时，客户端可能用一个主机名的证书访问另一个主机名的路由；因为各链共用路由，这能访问的就是那个主机名本来对外提供的路由，不越过监听器的隔离。

状态：已实现，未在集群上验证。

The gateway terminates TLS. In Kubernetes that is a listener with `protocol: HTTPS` and `tls.certificateRefs`; in the file configuration, `tls.certificates` on a listener (paths of the certificate and key files, optionally a `serverName`).

| Item | How |
|---|---|
| Protocol versions | TLS 1.2 to 1.3 |
| TLS 1.2 cipher suites | Forward-secret AEAD suites only (ECDHE with AES-GCM or ChaCha20), written out; the CBC suites in Envoy's default list are not offered |
| ALPN | h2, http/1.1 |
| Certificate selection | By the server name the client asks for (SNI). One filter chain per listener with a hostname; a listener without a hostname is the default chain, for clients that send no SNI or one nothing else matches; without a default chain such clients are refused |
| Routes | The chains share one set of routes. SNI picks the certificate, the Host header picks the route, as on a plain listener |
| Key types | RSA of 2048 to 4096 bits, ECDSA on P-256 or P-384; anything else is refused |
| One port | Either all HTTP or all HTTPS; a port with both serves neither |

- **Certificates go over SDS, not inlined in the listener.** A renewal replaces the certificate alone; the listener's bytes do not change, so Envoy does not close existing connections over it. Certificate content is part of the snapshot version, so a renewal is always delivered.
- **On the proxy a certificate is named by its position** (listener, server name, index; the default chain uses `_default`, which cannot be a hostname), not by its Secret. Over ADS the control plane answers a secrets request only when every certificate name in the snapshot is among those requested; once the snapshot holds a name the proxy has not subscribed to (it has not applied, or has rejected, the listener using it), every certificate update of the gateway stalls, renewals of other hostnames included. With positional names a new name appears only when filter chains are added or removed; switching Secrets or renewing changes content alone. During a normal change a `xds cache: ADS mode: not responding` warning appears for each connected proxy between a new name entering the snapshot and the proxy applying the listener; if it persists, the proxy has rejected the configuration and certificate updates are held back with it, and the cause is to be found on the proxy (unverified on Envoy).
- **Certificates are checked in the control plane**: the key must match the certificate, the type must be supported, the size is bounded. A certificate Envoy rejects makes it reject the whole listener update, so it must not reach a proxy. A listener with a bad certificate is not served, the reason is in the Gateway's status, and no message ever contains certificate or key material.
- **A reference to another namespace needs a ReferenceGrant** (from Gateway, to Secret). Without one it is refused before the Secret is looked up, so the answer does not reveal whether such a Secret exists in that namespace.
- Only Secrets of type `kubernetes.io/tls` are used; `mode` supports `Terminate` only; `tls.options` and `spec.tls.backend` (a client certificate for backends) are not supported, and their presence takes the listener or Gateway out of service rather than being ignored. `spec.tls.frontend` (client certificate validation) is strict only; see section 11 of [gateway-api.md](gateway-api.md).
- **Permission to read Secrets.** The control plane may read Secrets cluster-wide, which RBAC cannot narrow by type: **a compromised control plane can read every Secret in the cluster**, service account tokens included. Other Gateway implementations share this; it is a risk to accept at deployment, and the control plane should run apart and exposed as little as possible. What the code itself holds to: its cache asks the API server for `kubernetes.io/tls` Secrets only (by field selector), it fetches only the Secrets a gateway's listeners name, and it checks the type again. Keys stay in memory and go only to the proxies of the gateway that uses them (xDS with mutual TLS, the client certificate naming the gateway); they are never logged or written to status. Per-namespace permissions are not possible at present: the cache is cluster-wide.
- **A broken certificate takes its listener down; the previous one is not kept.** A Secret deleted or replaced with a bad certificate takes that hostname's filter chain down at once, and the whole port stops listening if no other chain is left. That is Gateway API's meaning (a listener whose references do not resolve is not served), and it is confined to that listener, but one failed renewal is an outage: renewal should validate before writing.
- The resident file mode reads the certificate files and delivers them over xDS, again whenever their content changes; a file that cannot be read or a pair that does not match leaves the whole configuration as it was. The one-off export (`mxwaf-render`) writes only the file paths and never puts a key into the bootstrap; in that deployment the proxy must be restarted after a renewal unless acceptance shows Envoy rereads the files itself.

Limitations and unverified points:
- The generated configuration has only been checked against Envoy 1.39's API definitions, not run on a real Envoy: SNI chain selection, SDS delivery and certificate hot reload, and whether Envoy watches certificate files in the exported mode (per the API, file watching applies to certificates delivered by SDS; whether static secrets in a bootstrap count is unverified).
- "P-384 works" follows what is remembered of Envoy's supported curves; unverified.
- The cluster's Gateway API manifests must serve ReferenceGrant at v1 (from v1.6).
- With HTTP/2 connection coalescing a client may reach one hostname's routes over a connection opened with another's certificate; as the chains share routes, it reaches only what that hostname serves anyway, and listener isolation still holds.

Status: implemented; not verified on a cluster.

---

## 15. 访问策略 / Access policy

按客户端地址放行或拒绝请求。和 WAF 策略一样挂在网关、命名空间或路由三层；Kubernetes 上是资源 `AccessPolicy`，文件配置里是网关与路由上的 `access`。

| 字段 | 取值 | 跨层怎么合并 |
|---|---|---|
| 放行名单（`allow`） | 地址或网段，最多 1024 个 | 最具体的、写了它的那一层决定，但只能收窄：超出上一层放行范围的条目使合并无效，路由关闭 |
| 拒绝名单（`deny`） | 地址或网段，最多 1024 个 | 逐层累加，路由解除不了网关拒绝的地址 |
| 放行组、拒绝组（`allowGroups`、`denyGroups`） | IP 组的名字，每份最多 32 个 | 展开后并入 `allow`、`deny`，按上面两行合并；展开后每份名单最多 4096 条 |

- 被拒绝的请求在 WAF 之前就回 403。过滤器链是 `[rbac, mxwaf, router]`，规则写在每条路由的配置上；没有访问策略的路由不受限制。
- **与 WAF 策略不同，放行名单有下限。** 平台在网关上设的放行范围，租户的命名空间或路由策略只能收窄，不能放宽；放宽的那份策略在状态里标为无效，并写明关闭了哪条路由。
- **客户端地址**是 Envoy 得出的地址（RBAC 的 `remote_ip`），不是客户端自己写的转发头。默认取连接的对端。网关前面有代理（如云负载均衡）时，配置可信代理网段：文件配置里是 `trustedProxies`，Kubernetes 上是 Gateway 的注解 `mxwaf.matrixplus.io/trusted-proxies`（逗号分隔，最多 64 个）。只有对端落在这些网段里，Envoy 才从右往左读 `X-Forwarded-For`，跳过可信网段内的条目，取第一个不在其中的地址；绕过代理直连网关的客户端，地址就是它自己的连接，写什么转发头都没用。不用「跳数」：跳数对任何对端都相信转发头。注解写错时整个网关不提供服务。没写注解的网关用安装级默认值里的可信代理（设置页「全局默认」，见 management-api.md）；注解写空值表示这个网关不信任任何代理，不管安装级怎么设。安装级默认值从没读到过时，所有网关都不更新配置。注解与安装级默认值用同一套规则：只收地址或不带主机位的网段，不收 /0、回环、链路本地、组播、未指定地址，过宽的网段在网关状态里警告。
- 网段不许带主机位（`10.0.0.1/8` 被拒绝，它更可能是笔误），IPv4 网段不许写成 IPv6 映射形式。
- **策略有问题时路由关闭（503），不降级。** WAF 策略被拒绝时路由退回上一层的配置；访问策略这样做会丢掉被拒绝那份策略里的拒绝名单，所以不这样做。策略的状态里写明它目标的路由已关闭。
- 文件配置里显式的空放行名单（`"allow": []`）表示谁都不放；Kubernetes 资源不接受空名单，因为空名单与没写太容易混淆，要拒绝所有人就拒绝 `0.0.0.0/0` 与 `::/0`。
- 每条路由的名单会在它出现的每个虚拟主机里重复一份，所以每个端口的路由表里访问规则总条数有上限（20 万）。超出时按命名空间公平分配，超出份额的命名空间从它自己占用最多的路由起关闭（503）直到放得下，其余路由照常，网关不会整个构建失败。占用按路由实际出现在几个虚拟主机里计算：`*.example.com` 这类通配路由不受别处无关主机名影响；但不写主机名（`*`）的路由会在同一端口的每个虚拟主机里各出现一次，别人在同一端口加主机名就会增加它的占用，因此可能被别人挤到超限而关闭。这是可用性问题，不会放行；需要时由网关所有者按端口分开租户。关闭的原因写在路由状态与决定它的策略的状态（`RoutesClosed`）里。
- **IP 组（`IPGroup`）**：按命名空间存放的地址或网段列表（每组最多 1024 条，加一行说明），条目规则与名单相同。策略只能引用本命名空间的组和控制面命名空间里的全局组，引用别的命名空间的组无效。`allowGroups` 设了就等于设了放行名单，即使组是空的（空组的放行名单谁都不放）；空的拒绝组不拒绝任何人。引用的组不存在、条目有错、超出范围，或集群没装 IPGroup CRD，策略都无效、路由关闭（503），状态写明是哪个组。控制面按索引只重建引用该组的策略所在的网关。管理接口拒删被引用的组（409）；用 kubectl 直接删掉被引用的组，同样是路由 503，不会放行。全局组只有全部命名空间的管理员账号能通过管理接口写，用令牌写时由 Kubernetes RBAC 决定。任何登录的调用方都能列出全局组的名字、说明和条数，以便引用；**组被引用就对引用方可见**：引用方的路由视图与策略状态里会出现组展开后的地址，所以不要把不想让租户知道的地址放进全局组。一份策略的名单上限按规范化、去重后的集合计；合并后的拒绝名单把各层的条数相加，跨层重复的也算，每端口路由表的访问规则预算也按同一口径计（否则可以用上限或预算逐条试出上层不对租户显示的拒绝条目），超限只写「超过 4096 条」与放宽条目的条数，不列条目。上层的放行名单对引用它的租户不保密（越界即无效，可以逐段试出），需要保密的地址用拒绝名单。
- **文件配置的 IP 组**：文件顶层 `ipGroups`，每项 `name`（1–63 位小写字母、数字、`-`）、`description`（≤256 字符）、`entries`（≤1024 条），最多 64 个组；网关与路由的 `access` 用 `allowGroups`、`denyGroups` 按名字引用，可与 `allow`、`deny` 混用，读文件时展开。规则同上（空组的放行名单谁都不放）。组不存在、有错条目（未被引用也算）、同一名单里重复引用、展开后超过 4096 条，**整个文件被拒**，与文件里其他错误一样，生效的配置不变。改组按展开后的名单判放宽：放行组加地址、拒绝组删地址都要原因。
- **每个命名空间的上限**：最多 64 个 IP 组、最多 64 份引用了组的访问策略，这些策略展开后合计最多 65536 条（`MaxGroupEntriesPerNamespace`，约 8 份满 4096+4096 的策略）。超出时按创建时间与名字，最新的那些不生效：超出的组被引用时策略无效，超出的策略无效，所在路由都回 503，不会放行；管理接口在到达前两项上限时直接拒绝新建（422）。依据：控制面每次构建都要读组、展开名单。超出上限的策略不展开；展开一过 4096 条就停；超出条数预算的策略只计数、不保留名单；组按 UID 与 generation、策略按 UID、generation 与所引用组的版本缓存，没变的下次构建既不展开也不重新校验；合并按策略链的后缀缓存，已排序的名单线性归并，前缀覆盖用按位的前缀树，一次查找最多 128 步。实测（单机单测）：40 个占满的命名空间热构建约 5 ms（内存见下一条）；640 份各引用 32+32 个组的策略，首次约 50 ms、之后约 1 ms；命名空间 4096+4095 条、每条路由各挂一份 1 条的策略，1000 条路由约 17 ms、3000 条约 90 ms（修复前约 2.3 s、6.9 s）；命名空间 128 种长度的 IPv6 前缀、1000 条路由各 1024 条都不被覆盖，约 320 ms（修复前约 2.5 s）；一次组改动的事件映射在 640 份策略、200 条路由下 6 次 List（修复前 1922 次）。超出的对象仍会被读取与排序，所以仍建议用 ResourceQuota 限制每个命名空间的对象数。删掉旧对象使原先超限的组或策略进入上限时（一次删多个也一样），相关网关会重建，管理接口的审计标为放宽；修好重复引用同样标为放宽。
- **内存**：合并后的拒绝名单不按路由复制：每层的规范化名单共享，只在写给代理时为预算留下的路由拼接；一条路由的访问规则在整个网关里只打包一次，各端口共用；被预算关掉的路由不保留名单。访问规则的预算有两层：每个端口 20 万条、每个网关 40 万条（各端口相加），两层都按命名空间公平分配（max-min：用量不超过平分份额的命名空间一条不关，剩下的再平分给其余的），超出份额的命名空间从它自己占用最多的路由起关闭（503），别的端口上的租户关不掉它的路由。控制面的缓存对 IPGroup 与 AccessPolicy 去掉 managedFields 与 `kubectl.kubernetes.io/last-applied-configuration`，并把组条目改成规范写法（49 字符的长写法变成约 26 字符）；每个命名空间最多缓存 64 个组的条目（按到达先后），其余只留元数据，构建或管理接口用到时从 API 服务器读整份。管理接口显示、编辑、审计组时读 API 服务器，看到的是原写法。Go 的堆上限按容器内存上限（cgroup v2，读不到再 v1）的 85% 设（`GOMEMLIMIT` 未设时；读不到上限时写日志说明）。接口定义检查的子进程与控制面共用一个 cgroup：每次检查给「容器上限减去控制面当前在用的内存（Go 的活跃堆加堆外部分，不算还没回收的垃圾）、减去正在跑的检查所占」的一半，至少 128 MiB，运行期间把 Go 的软上限压低同样多；不够 128 MiB 时这次不检查（照「检查跑不了」处理：用到该定义的路由先不带上下文层，稍后再试），记 `mxwaf_controlplane_definition_checks_skipped_total{reason="memory"}` 与一条日志。实测（单机单测，49 字符写法、对象经 JSON 往返并带 kubectl apply 的注解）：40 个占满的命名空间对象约 143 MiB，连同解析与展开约 230 MiB；写成最长的规范形式（43 字符）时约 183 与 270 MiB，在 326 MiB 的 Go 上限下构建峰值约 298 MiB。48 条路由分散挂在 64 个端口上、全部保留（共 39.3 万条）时常驻约 8 MiB、峰值约 41 MiB，每多一个这样的网关多约 8 MiB。一个命名空间 1000 个满组，缓存里约 4 MiB（只留 64 个组的条目；改前约 86 MiB）。**缓存里的对象数没有上界**：处理配额（第 17 节）限住了生效的份数、网关数与全部网关的访问规则合计，但没有 ResourceQuota 时单个命名空间里的对象本身仍整份留在缓存里。可选的界定（默认都关）：`quota.resourceQuota` 在列出的命名空间建 ResourceQuota（全部 mxwaf CRD 与 HTTPRoute、GRPCRoute、TLSRoute、TCPRoute）；`ipGroups.admission` 建 ValidatingAdmissionPolicy（需 Kubernetes 1.30+），组条目最长 50 字符；告警 `MxwafIPGroupEntriesHigh` 看 `mxwaf_controlplane_ipgroup_entries`（默认 100 万条，约 70 MiB）。按每个占满的命名空间约 4.6 MiB 对象给控制面留内存。
- 控制面启动时读 API 服务器的 OpenAPI 文档，AccessPolicy CRD 没有 `allowGroups`、`denyGroups`（旧版）就拒绝启动：否则不严格校验字段的客户端写入时组字段会被静默剪掉，只靠组放行的策略就变成不限制来源。刚应用 CRD 时 API 服务器的文档要几秒才更新，启动时会每 5 秒重查、最多 6 次，日志写明在等什么。只在启动时查：运行中有人把 CRD 换回旧版，要到下次重启才发现（写在已知限制里）。所以升级时**先应用 CRD，再升级控制面**。
- 写错目标、没有匹配到任何路由的策略，状态为 `Accepted=False`、原因 `TargetNotFound`。网关的配置构建或下发失败时，作用在它上面的策略为原因 `Pending`：数据面还在跑旧配置，新的拒绝条目没有生效。
- 可信代理网段不许是 `/0`：那等于所有客户端都是可信代理。网段太宽（例如把客户端所在的内网整段写进去）同样会让这些客户端能自填地址，这一点没有拦截，由配置的人负责。

局限：被 RBAC 拒绝的请求不进 WAF 的事件，只能从 Envoy 的 `rbac` 统计与访问日志看到。监听器只绑 IPv4，IPv6 网段只对从转发头得出的地址有用。IPv4 映射形式的地址一律不接受；可信代理若在转发头里写映射形式的地址，IPv4 拒绝条目可能匹配不上（放行名单仍会拒绝）。名单上限（4096 条，组展开后）按合并后计算，网关级的条目占用路由的额度。名单在 Envoy RBAC 里逐条比对，条目多时每个请求的比对开销随之增长（kind 单副本实测：4096 条全不命中时 p50 约 +0.02~0.03 ms，p99 在噪声内；8192 条未测）。策略状态的计算量随网关、策略与路由数增长，建议用 ResourceQuota 限制每个命名空间的策略数。配置了可信代理时，来自可信代理的连接与其他连接分走两条过滤器链，见第 7 节表。策略状态按控制面已构建的全部网关计算，控制面刚启动时可能短暂显示未匹配。已在 Envoy 1.39.4 上验证：放行、拒绝、按可信代理的转发头取址、IPv4 映射地址被放行名单拒绝。未验证：大名单的内存占用。

状态：已实现，未在集群上验证。

Allows or refuses requests by client address. Like the WAF policy it attaches at three layers (gateway, namespace, route); in Kubernetes it is the `AccessPolicy` resource, in the file configuration the `access` of a gateway or a route.

| Field | Values | How layers combine |
|---|---|---|
| Allow list (`allow`) | addresses or prefixes, at most 1024 | The most specific layer that sets it decides it, but may only narrow: an entry outside what the layer above allows makes the merge invalid and closes the route |
| Deny list (`deny`) | addresses or prefixes, at most 1024 | Adds up across layers; a route cannot lift an address its gateway denies |
| Allow and deny groups (`allowGroups`, `denyGroups`) | names of IP groups, at most 32 each | Expanded into `allow` and `deny` and combined as those two rows say; each list holds at most 4096 entries once expanded |

- A refused request gets 403 before the WAF sees it. The filter chain is `[rbac, mxwaf, router]`, with the rules on each route's configuration; a route without an access policy is not restricted.
- **Unlike the WAF policy, the allow list has a floor.** What the platform allows on the gateway, a tenant's namespace or route policy can narrow but not widen; a policy that widens it is marked invalid in its status, naming the route it closed.
- **The client address** is the one Envoy derives (RBAC's `remote_ip`), never a forwarding header the client writes on its own. By default it is the connection's peer. With proxies in front of the gateway, such as a cloud load balancer, configure their address ranges: `trustedProxies` in the file configuration, the Gateway annotation `mxwaf.matrixplus.io/trusted-proxies` in Kubernetes (comma-separated, at most 64). Only when the peer is in those ranges does Envoy read `X-Forwarded-For`, from the right, past entries in the ranges, taking the first address outside them; a client that bypasses the proxies and connects directly is its own connection, whatever header it sends. There is no hop count: a hop count believes the header from any peer. A malformed annotation takes the whole gateway out of service. A Gateway without the annotation takes the trusted proxies of the installation's defaults (the settings page's Defaults, see management-api.md); an empty annotation trusts no proxy, whatever the installation sets. Before the installation's defaults were ever read, no Gateway is updated. The annotation takes the installation's defaults' rule: addresses or ranges without host bits, never /0, loopback, link-local, multicast or unspecified, and a range too wide is warned of in the Gateway's status.
- Prefixes must not have host bits set (`10.0.0.1/8` is refused as the likely typo it is), and IPv4 prefixes must not be written in IPv6-mapped form.
- **A route whose access policy has a problem is closed (503), not degraded.** A rejected WAF policy leaves the route on the layer below; doing that here would drop the deny entries of the rejected policy, so it is not done. The policy's status says that the routes it targets are closed.
- In the file configuration an explicit empty allow list (`"allow": []`) lets nobody through; the Kubernetes resource does not accept an empty list, since empty and absent are too easily confused there. To refuse everyone, deny `0.0.0.0/0` and `::/0`.
- A route's lists are repeated in every virtual host the route appears in, so the total of access entries in a port's route table is bounded (200,000). Over the bound, shared fairly by namespace, a namespace past its share has its routes closed (503), largest first, until the rest fits; the other routes are served and the gateway does not fail as a whole. A route's share counts the virtual hosts it is actually listed in: a wildcard route such as `*.example.com` is unaffected by unrelated hostnames elsewhere, but a route for any host (`*`) appears once in every virtual host on its port, so hostnames others add on that port raise its share and can get it closed. That is a matter of availability, never of letting traffic through; where it matters the Gateway owner separates tenants by port. the reason is shown in the route's status and in that of the policy deciding it (`RoutesClosed`).
- **IP groups (`IPGroup`)**: lists of addresses or prefixes kept per namespace (at most 1024 per group, with a one-line description), with the same rules for entries as the lists. A policy may refer to the groups of its own namespace and to the global groups in the control plane's namespace; a group of any other namespace is invalid. Setting `allowGroups` sets the allow list, even when the groups are empty (an allow list of empty groups lets nobody through); an empty deny group refuses no one. A group that does not exist, has a bad entry or is out of reach, or a cluster without the IPGroup CRD, makes the policy invalid and closes its routes (503), the status naming the group. The control plane rebuilds, by index, only the Gateways of the policies that name a changed group. The management API refuses to delete a group in use (409); deleting one with kubectl closes the routes (503) too, never lets traffic through. Through the management API only administrator accounts of all namespaces write global groups; with a token Kubernetes RBAC decides. Any signed-in caller can list the global groups' names, descriptions and entry counts, so as to refer to them; **a group named is a group seen**: the expanded addresses show in the referring routes' views and policy status, so keep out of global groups any address tenants should not know. A policy's list limit counts its normalised, deduplicated set; a merged deny list adds up the layers' counts, entries they share included, and the route table's access budget per port counts the same way (otherwise the limit or the budget would let a tenant test, one entry at a time, what a deny list hidden from them holds); past the limit the problem says only "more than 4096" and how many allow entries widen, never which. A less specific allow list is not secret from the tenants under it (widening it is refused, which can be probed range by range): keep addresses that must stay hidden in deny lists.
- **IP groups in the file configuration**: the file's top-level `ipGroups`, each with `name` (1 to 63 lower-case letters, digits and `-`), `description` (at most 256 characters) and `entries` (at most 1024), at most 64 groups; a gateway's or route's `access` names them in `allowGroups` and `denyGroups`, alongside `allow` and `deny`, expanded as the file is read. The rules are those above (an allow list of empty groups lets nobody through). A group that does not exist, a bad entry (in a group no list names too), a group named twice in one list, or a list over 4096 entries once expanded, **refuses the whole file**, as any other mistake in it does, and the configuration in effect stays. A change to a group is judged on the expanded lists: an address added to an allow group or taken from a deny group relaxes, and takes a reason.
- **Per-namespace bounds**: at most 64 IP groups and at most 64 access policies that name groups, and those policies' lists, groups expanded, take at most 65,536 entries in all (`MaxGroupEntriesPerNamespace`, about 8 policies at 4096+4096). Past them, the newest (by creation, then name) do not apply: a policy naming a group past the bound is invalid, a policy past a bound is invalid, and their routes answer 503, never let traffic through; the management API refuses to create past the first two (422). Why: every build reads the groups and expands the lists. A policy past the bound is not expanded; an expansion stops once it passes 4096 entries; a policy past the entry budget is counted and its lists are not kept; groups are cached by UID and generation, policies by UID, generation and the versions of the groups they name, so what has not changed is neither expanded nor checked again; merges are cached by the suffix of the chain of policies, sorted lists are merged in one pass, and prefix coverage is looked up in a bit trie, at most 128 steps a lookup. Measured (unit tests on one machine): 40 namespaces at every bound take about 5 ms a build once cached (memory below); 640 policies naming 32+32 groups take about 50 ms first and about 1 ms after; a namespace of 4096+4095 entries with one policy of one entry on each route takes about 17 ms at 1000 routes and 90 ms at 3000 (before the fix about 2.3 s and 6.9 s); 128 IPv6 prefix lengths at the namespace with 1000 routes of 1024 uncovered entries each take about 320 ms (before, about 2.5 s); one group change maps to its Gateways in 6 lists with 640 policies and 200 routes (before, 1922). Objects past the bounds are still read and sorted, so a ResourceQuota on each namespace's objects is still advisable. Deleting older objects that bring a group or policy past a bound within it (several at once included) rebuilds the Gateways concerned, and the management API's audit marks it as relaxing; so does fixing a repeated reference.
- **Memory**: merged deny lists are not copied per route: each layer's canonical list is shared, and a route's is put together only when written for the proxies, for the routes the budget keeps; a route's access rules are packed once for the whole gateway and shared by its ports; a route the budget closes keeps no lists. The budget on access rules has two levels: 200,000 entries a port and 400,000 a gateway (its ports added up), each shared by namespace, max-min fair (a namespace within an equal share loses no route, and what such namespaces leave is split among the others); a namespace past its share has its own largest routes closed (503), and tenants on other ports cannot close its routes. The control plane's cache drops IPGroups' and AccessPolicies' managedFields and `kubectl.kubernetes.io/last-applied-configuration`, and holds group entries in canonical form (a 49-character spelling becomes about 26); of each namespace it caches the entries of 64 groups at most (in order of arrival), the others' metadata only, read whole from the API server when a build or the management API needs them. The management API reads a group from the API server to show, edit or record it, as written. Go's heap limit is set to 85% of the container's memory limit (cgroup v2, else v1) when `GOMEMLIMIT` is not set, a log line saying so when no limit can be read. Interface definition checks run as children of the control plane, in its cgroup: each is given half of the container's limit less what the control plane has in use (Go's live heap and what it holds outside the heap, not garbage yet to be collected) and what checks running hold, at least 128 MiB, and Go's soft limit is lowered as much while it runs; with less than 128 MiB left the check is not run this time (as when the tool cannot run: routes naming the definition go without the context layer and it is tried again), counted in `mxwaf_controlplane_definition_checks_skipped_total{reason="memory"}` and logged. Measured (unit tests on one machine, 49-character entries, objects round-tripped through JSON with kubectl apply's annotation): 40 namespaces at every bound take about 143 MiB of objects and about 230 MiB with what is parsed and expanded; in the longest canonical spelling (43 characters), about 183 and 270 MiB, the builds peaking at about 298 MiB under a 326 MiB Go limit. 48 routes spread over 64 ports, all kept (393,216 entries), hold about 8 MiB, 41 MiB at the peak, and each more such gateway about 8 MiB. One namespace of 1000 full groups takes about 4 MiB of cache (the entries of 64 only; about 86 before). **The number of objects cached is not bounded**: the processing quotas (section 17) bound how many are in effect, the gateways, and the access rules of all gateways together, but without a ResourceQuota a single namespace's objects themselves stay whole in the cache. Optional bounds, all off by default: `quota.resourceQuota` makes a ResourceQuota in each namespace listed (every mxwaf CRD, HTTPRoutes, GRPCRoutes, TLSRoutes and TCPRoutes); `ipGroups.admission` makes a ValidatingAdmissionPolicy (Kubernetes 1.30 or later) refusing group entries longer than 50 characters; the alert `MxwafIPGroupEntriesHigh` watches `mxwaf_controlplane_ipgroup_entries` (1,000,000 entries, about 70 MiB, by default). Size the control plane's memory at about 4.6 MiB of objects for each namespace at every bound.
- At start the control plane reads the API server's OpenAPI document and refuses to run when the AccessPolicy CRD lacks `allowGroups` and `denyGroups` (an older one): through it a client that does not validate fields strictly would have the group fields dropped without a word, and a policy allowing by groups alone would restrict nobody. The API server takes a few seconds to publish a CRD just applied, so at start it looks again every 5 seconds, up to 6 times, its log saying what it waits for. It looks at start only: an older CRD applied while it runs is noticed at the next start (see the known limitations). So when upgrading, **apply the CRDs first, then upgrade the control plane**.
- A policy whose target matches no route reports `Accepted=False` with reason `TargetNotFound`. While a gateway's configuration cannot be built or delivered, the policies on it report reason `Pending`: the data plane still runs the old configuration, and new deny entries are not in effect.
- A trusted proxy range must not be `/0`, which would make every client a trusted proxy. A range that is merely too broad (one that also holds clients, such as a whole internal network) likewise lets those clients write their own address; this is not checked and is up to whoever configures it.

Limitations: requests refused by RBAC do not appear in the WAF's events; they show only in Envoy's `rbac` statistics and access logs. Listeners bind IPv4 only, so IPv6 prefixes only matter for addresses taken from a forwarding header. IPv4-mapped addresses are not accepted anywhere; should a trusted proxy write a mapped address into the forwarding header, IPv4 deny entries may not match it (an allow list still refuses). The list limit (4096 entries, groups expanded) applies after merging, so gateway-level entries take from a route's share. Envoy's RBAC compares the entries one by one, so a request's cost grows with long lists (on kind, one replica: with 4096 entries none of which match, p50 up by about 0.02 to 0.03 ms, p99 within noise; 8192 not measured). Working out policy status grows with gateways, policies and routes; a ResourceQuota on the number of policies per namespace is advisable. With trusted proxies configured, connections from them and all others go through two filter chains; see the table in section 7. Policy status is worked out over every gateway the control plane has built, so right after it starts a policy may briefly read as matching nothing. Verified on Envoy 1.39.4: allow and deny, taking the address from the trusted proxies' forwarding header, and an IPv4-mapped address refused by an allow list. Unverified: the memory taken by large lists.

Status: implemented; not verified on a cluster.

---

## 16. TLS 透传、TCP 与到后端的 TLS / TLS passthrough, TCP and TLS to backends

行为细节（监听器、路由、状态、一致性特性）在 [gateway-api.md](gateway-api.md) 第 8 节，这里只写控制面的读取与权限。

- **资源可选**：启动时分别探测 TLSRoute、TCPRoute、BackendTLSPolicy（Gateway API v1.6.3 标准通道，`v1`），缺哪个就不 watch、不列、不在 GatewayClass 的 `supportedFeatures` 里声明；缺 TLSRoute 或 TCPRoute 时对应协议的监听器 `Accepted=False`（`UnsupportedProtocol`），消息写明缺哪个资源。只认 `v1`：只装了别的版本等于没装。例外是 BackendTLSPolicy：装了但没有 `v1`（例如只有 `v1alpha3`）时控制面**拒绝启动**并写明原因，因为读不到的策略会让它指向的 Service 走明文。控制面每分钟用 discovery 再看一次这四种资源（GRPCRoute、TLSRoute、TCPRoute、BackendTLSPolicy）及其版本，和启动时不同就记日志、退出，由 Deployment 重启后按新的资源建缓存与 watch；所以后装或删掉 CRD 最多一分钟后生效，期间按启动时的样子运行。chart 不带 Gateway API 的 CRD。
- **BackendTLSPolicy 是安装级开关**：`--backend-tls-policy`（chart 的 `gateway.backendTLSPolicy`，默认开）。开着时控制面要读策略指向的 ConfigMap（`caCertificateRefs` 只能同命名空间，可在任何命名空间），所以多一个 ClusterRole `<release>-controlplane-backend-tls-ca`：ConfigMap 的 get、list、watch，没有 `resourceNames`。这些 ConfigMap 放在单独的缓存里，进缓存前去掉除 `ca.crt` 以外的一切（标签、注解、其他键都不留；超过 256 KiB 的值截到上限之外一个字节，仍按「太大」拒绝），只读策略点名的那几个。`make test` 的 RBAC 检查对这个 ClusterRole 单独放行：只能有一条规则，只能是 ConfigMap，只能 get、list、watch。开关开着时不论集群里有没有 BackendTLSPolicy 资源，chart 都渲染这个 ClusterRole（chart 不知道装了哪些 CRD）。同一个缓存也给 Gateway 的客户端证书校验（`spec.tls.frontend` 的 `ca.crt`）与 AuthPolicy（`jwks.json`、`ca.crt`）用，所以开关开着时总建这个缓存，并多留 `jwks.json` 一个键（超过 64 KiB 同样截断）；**这是控制面权限的扩大**：ConfigMap 不是 Secret，但它们名下的内容控制面都能读到（只保留这两个键）。关着时不渲染这个 ClusterRole、不建这个缓存，每个 BackendTLSPolicy `Accepted=False`（`Invalid`），它指向的端口不提供服务（回 500），**不退回明文**；客户端证书校验的端口不提供服务（`NoValidCACertificate`），从 ConfigMap 取 JWKS 的 AuthPolicy 无效（路由回 503）。见 [gateway-api.md](gateway-api.md) 第 11 节。
- **CA 只认 ConfigMap 的 `ca.crt`**：PEM 证书，单个与合计不超过 256 KiB、64 张；解析不了、混有私钥或其他块、块的前后或之间有空白以外的内容都算无效。`wellKnownCACertificates: System` 拒绝（`Invalid`）：网关镜像里有没有系统 CA、在哪个路径，没有核实，不赌一个可能不存在或为空的文件。
- **失败即关闭**：策略无效、CA 不可用、与 `appProtocol` 矛盾时，被指向端口的后端无效，它那一份回 500。TLSRoute、TCPRoute 的后端端口被 BackendTLSPolicy 指向时，这个后端拒连（路由状态写明）：网关不读转发的连接，校验不了后端，不原样转发。
- **改动不用重启代理**：改 CA（ConfigMap 的 `ca.crt`）、hostname、SAN 或删后重建策略，都会改集群，端点的版本随集群一起变。Envoy 对变了的 EDS 集群要等到再收到端点才换上，在此之前旧集群（连同旧 CA）继续服务、后续集群更新也被挡住；而缓存不会重发代理已有版本的端点。2026-11-04 实测（dev d262e33）正是这样：改 CA 后一直按旧 CA 校验，直到重启代理。修正后的行为在真实 Envoy 上**未验证**。

Behaviour (listeners, routes, status, conformance features) is in section 8 of [gateway-api.md](gateway-api.md); this section covers what the control plane reads and may read.

- **Optional resources**: TLSRoute, TCPRoute and BackendTLSPolicy (Gateway API v1.6.3 standard channel, `v1`) are each looked up at start; one missing is neither watched nor listed nor claimed in the GatewayClass's `supportedFeatures`, and without TLSRoute or TCPRoute listeners of that protocol are `Accepted=False` (`UnsupportedProtocol`), the message naming the resource. Only `v1` counts: a resource installed in another version alone is as good as missing. BackendTLSPolicy is the exception: installed without `v1` (`v1alpha3` alone, say) the control plane **refuses to start**, saying why, since policies it cannot read would leave their Services in plain text. Every minute the control plane looks at the four resources (GRPCRoute, TLSRoute, TCPRoute, BackendTLSPolicy) and their versions again through discovery; when they differ from what it started with, it logs why and exits, and the Deployment restarts it with caches and watches for the new set. A CRD installed or removed later thus takes effect within a minute, the control plane running as it started until then. The chart does not ship Gateway API's CRDs.
- **BackendTLSPolicy is an installation-wide switch**: `--backend-tls-policy` (the chart's `gateway.backendTLSPolicy`, on by default). On, the control plane reads the ConfigMaps policies name (`caCertificateRefs` are in the policy's namespace, which may be any), so it gets one more ClusterRole, `<release>-controlplane-backend-tls-ca`: get, list and watch on ConfigMaps, without `resourceNames`. They are held in a cache of their own and stripped of everything but `ca.crt` before they enter it (no labels, annotations or other keys; a value over 256 KiB is cut to one byte past the limit, so that it is still refused as too large); only those a policy names are read. The RBAC check of `make test` lets this ClusterRole through alone: one rule, ConfigMaps only, get, list and watch only. While the switch is on the chart renders this ClusterRole whether or not the cluster has the BackendTLSPolicy resource (the chart cannot tell which CRDs are installed). The same cache serves Gateways' client certificate validation (`ca.crt` for `spec.tls.frontend`) and AuthPolicies (`jwks.json`, `ca.crt`), so while the switch is on it is always made, and keeps one more key, `jwks.json` (cut past 64 KiB the same way); **this widens the control plane's permissions**: ConfigMaps are not Secrets, but the control plane can read those two keys of any of them. Off, neither the ClusterRole nor the cache exists, every BackendTLSPolicy is `Accepted=False` (`Invalid`), and the ports it targets are not served (500), **never reached in plain text instead**; ports with client certificate validation are not served (`NoValidCACertificate`), and AuthPolicies taking JWKS from a ConfigMap are invalid (their routes answer 503). See section 11 of [gateway-api.md](gateway-api.md).
- **The CA comes from a ConfigMap's `ca.crt` only**: PEM certificates, at most 256 KiB and 64 certificates each and together; one that does not parse, carries a key or another block, or has anything but whitespace before, between or after the blocks is invalid. `wellKnownCACertificates: System` is refused (`Invalid`): whether the gateway image has a system CA bundle, and at which path, is not verified, and trusting a file that may be missing or empty is not something to guess at.
- **Failing closed**: an invalid policy, an unusable CA, or an `appProtocol` that contradicts the policy makes the targeted port's backend invalid, and its share answers 500. A TLSRoute's or TCPRoute's backend port that a BackendTLSPolicy targets is refused (the route's status says so): the gateway does not read forwarded connections and cannot verify the backend, so it does not forward them as they are.
- **Changes need no proxy restart**: a new CA (the ConfigMap's `ca.crt`), hostname or SANs, or a policy deleted and created again, all change the cluster, and the endpoints' version changes with it. Envoy puts a changed EDS cluster in place only once endpoints come for it, the old cluster (and its CA) serving and further cluster updates held back until then, while the cache does not send again endpoints of a version the proxy has. Measured on 2026-11-04 (dev d262e33): after a CA change the old CA was trusted until the proxy restarted. The fixed behaviour is **not verified** on a real Envoy yet.

## 17. 处理配额 / Processing quotas

控制面替一个租户做的处理（转换、展开、快照）有上限：一个命名空间多建对象，只占用它自己的份额，挤不到别人。超出配额的按失败即拒绝处理（不生效，写状态），相关路由回 503 或不转发。对象本身在 API 服务器与控制面缓存里的存量不在这里管：处理配额限的是生效的份数，不限个数，也不限字节。这部分由 Kubernetes ResourceQuota 硬限个数（chart 的 `quota.resourceQuota` 可以代为生成，默认关），由控制面内存上限兜住字节。多租户请用 ResourceQuota 限每命名空间对象数。

- **网关数**：`--max-gateways`（默认 32）、`--max-gateways-per-namespace`（默认 4）同时限构建与代理，两者用同一个排名：建了配置的 Gateway 就是有代理的。排名按「第一次被接纳的时间」：控制面把这个时间写进 Gateway 的条件 `mxwaf.matrixplus.io/Admitted`（True，时间即接纳时间，不早于创建时间）。持有位置的排在前面，按这个时间；还没持有位置的排在后面；时间相同的先比创建时间，再按命名空间/名字（状态里的时间只到秒，升级时所有已在服务的 Gateway 几乎同时写上，这样调小名额时仍是先建的留下）。Gateway 离开接纳（换到别的 class、地址不支持、名字太长、超出名额、删除），控制面就去掉这个条件，它失去位置；回来时排到队尾。所以早建的 Gateway 不能靠「先停用再放回」挤掉已在服务的，后来者也不能。超额的 Gateway 不进快照、不转换，状态 `Accepted=False`、原因 `OverQuota`（`Programmed=False`、原因 `NoResources`），不列监听器。根本不能服务的（地址、名字长度）同样不构建，原因 `UnsupportedAddress` 或 `Invalid`，不算超额。没有 `--gateway-defaults` 时这两个参数也生效，0 为不限。前提：租户没有 `gateways/status` 写权限（RBAC 里 `resources: ["*"]` 也包括子资源），否则可以伪造这个条件，而效果最多回到按创建时间排名。
- **每命名空间处理配额**（安装级，`--quota-*`，Helm `quota.*`，0 为不限）：
  - **上限**：HTTPRoute、GRPCRoute、TLSRoute、TCPRoute 四类合计 512；AccessPolicy 256；WAFPolicy 256；BackendPolicy、GatewayPolicy、AuthPolicy、BackendTLSPolicy 各 128；IPGroup 沿用它自己的 64（第 15 节）。
  - **只计本控制器的**：只计挂在本控制器某个 Gateway 上的路由，以及目标 Service 被这类路由用到的 BackendTLSPolicy。挂在 Istio 等别家网关上的不计，与别家并行迁移时不会挤掉 mxwaf 的路由。
  - **排序**：按创建时间、再按名字排，每个命名空间最新的不生效（与 IP 组同一口径），状态 `OverQuota` 并写明原因。原来挂在别家网关上、不计数的旧路由，在那个网关切到 mxwaf 时开始计数，并按它的创建时间排在前面，见已知限制。
  - **超额对象怎么处理**：
    - 超额的路由不转换、不转发。
    - 超额的 WAF 策略按无效处理，并且它所指的路由回 503，不退回上层：配额不让租户要的保护变弱。
    - 超额的访问策略、认证策略不读内容，所指路由回 503。
    - 超额的 BackendTLSPolicy 不读内容，但仍占住它的端口，端口不服务，不会明文连后端。
    - 超额的 BackendPolicy、GatewayPolicy 不参与，目标回到默认值（与无效时相同）。
  - **内联条目预算**：一个命名空间的访问策略自己写的条目（allow 与 deny 合计）在配额内另有每命名空间 65,536 条的预算，与组条目同额。按同样的顺序，超出的最新策略不生效，路由回 503。
  - ReferenceGrant 不计入。
- **全部网关的访问规则合计**（`--max-access-entries`，Helm `quota.totalAccessEntries`）：
  - **上限**：0 按容器内存上限推导，取八分之一、每条按 24 字节算，384Mi 时为 2,097,152 条；读不到上限时也取这个数。
  - **固定份额**：每个网关的预算 = min(400,000, 合计 ÷ `--max-gateways`)，与别的网关有什么、有几个、谁先构建都无关，所以任何时刻合计都不会超出，接纳数变化也不用重建别的网关。代价是网关少时用不满合计：默认 32 个名额时每个网关 65,536 条，一个网关需要更多时调大 `quota.totalAccessEntries` 或调小 `maxGateways`。`--max-gateways` 为 0（不限网关数）时网关数本身没有上界，也就没有合计可言，每个网关取 min(400,000, 合计)。
  - **网关内按命名空间公平分配**：max-min 分配，按路由所在命名空间计成本，不论名单是哪一层写的；超份额的从它自己占用最多的路由起关（503，`OverBudget`），挤不到别的租户。网关所有者写的上层名单会让这个网关上的租户更快到份额，所有者本来就掌控这个网关。
- **缓存**：
  - **会裁剪的类型**：租户可写的 Gateway、各类路由、ReferenceGrant、BackendTLSPolicy、全部 mxwaf 策略、IPGroup，在控制面缓存里去掉 managedFields，去掉标签、finalizers、ownerReferences，注解只留控制面读的白名单（目前只有 `mxwaf.matrixplus.io/trusted-proxies`），`kubectl.kubernetes.io/last-applied-configuration` 也在去掉之列。控制面读的标签只有 Namespace、EndpointSlice 与 provisioner 自己的对象，都不在此列；删除中仍看 `deletionTimestamp`，不看 finalizers。
  - **为什么安全**：状态写的是 status 子资源，规格只按 `/spec` 打补丁，所以裁掉的内容不会被写回。
  - **整份缓存的类型**：Service 与 TLS Secret 仍整份缓存。provisioner 从缓存读出自己的 Service 后会整份更新；TLS Secret 的数据就是要用的内容。超出处理配额的对象在缓存里也是整份（IP 组除外，见第 15 节）。这几项都写进了已知限制。
- **可见**：
  - 指标 `mxwaf_controlplane_quota_used`、`_limit`、`_over`（按 `kind`、`object_namespace`）。
  - 告警 `MxwafQuotaNearLimit`（用到 80%）与 `MxwafQuotaExceeded`（有对象被排除）。不能服务的 Gateway 不算超额。
  - 管理接口 `/namespaces/{ns}/quota`（本命名空间）与 `/quota`（全部命名空间，含合计，只给全局管理员）。
  - `mxwaf-controlplane check-quota` 只读：按给定（或默认）配额列出会停止生效的对象，用的是构建所用的同一组函数（`controller.ReportQuota`）。它还会把每个 Gateway 像 follower 一样构建一次（不写任何东西），列出访问规则预算会关掉的路由。合计取 `--max-access-entries`，不给时取 384Mi 的默认值。

实测数据如下。测法：单机单测，`go test` 不带 `-race`；对象先经 JSON 往返，再按上面的规则裁剪；构建在 326 MiB 的 Go 上限下进行，即 384Mi 的 85%。

| 形状 | 缓存里的对象 | 构建常驻 | 构建峰值 |
|---|---|---|---|
| 32 个网关，各自想要满 40 万条（每个 48 条路由 × 8192 条、64 个端口），合计 2,097,152，每个 65,536 | — | 67 MiB（改前 274 MiB；后加访客页面后约 104 MiB，每个监听器约 9 KB 页面） | 约 129–131 MiB（改前 304 MiB；与构建顺序、一次加多少网关无关；加访客页面后约 195 MiB） |
| 40 个命名空间各占满配额，对象较小（每个 512 条路由、256 份 WAF 策略、256 份各 16 条的访问策略、BackendPolicy/GatewayPolicy/AuthPolicy 各 128，共 56,400 个对象；一个网关，路由表封顶 10,000 条） | 约 37 MiB | 约 50 MiB | 约 212–232 MiB |
| 最大对象（每个命名空间 256 条路由各带 64 KiB 注解，256 份访问策略各 1024 allow + 1024 deny、每条 64 字符，即 CRD 的上限）：1 个命名空间 | 约 41 MiB（注解不留） | 约 21 MiB（内联预算内的 32 份，含条目无效的诊断） | 约 232 MiB |
| 同上：4 个命名空间 | 约 165 MiB | 约 77 MiB | 约 384 MiB，超过 Go 上限（GC 约 290 次） |
| 64 条路由，各带约 1 MiB 合法标签（约 12,600 个） | 约 46 KiB（不带标签时 44 KiB：标签不留） | — | — |
| 一个命名空间 7170 个小对象（各类为配额的 4 倍，策略 8 倍） | 约 4 MiB | 约 1 MiB（只构建 512 条路由） | 约 25 MiB（正好在配额时约 11 MiB；多出的是列表的拷贝） |

峰值里多数是每次构建列出对象时的拷贝，随缓存里的对象数增长；超额对象不参与构建，但仍会被列出。按这些数字，默认 384Mi 能放下约 40 个对象较小的满配额命名空间。如果对象写到 schema 允许的最大，只放得下约 2–3 个：缓存里每个约 41 MiB，构建再常驻约 21 MiB；内联预算限住了构建的处理量，但限不住对象本身。spec 里没有 `maxLength` 的字符串字段仍按对象大小计（未逐个核对）。更多租户时，用 ResourceQuota 限对象个数，并按每个命名空间最坏约 60 MiB 加上 `controlplane.resources.limits.memory`（合计上限随之推导变大），或者调小 `quota.*`。

What the control plane does on a tenant's behalf (converting, expanding, building snapshots) is bounded: a namespace that makes more objects takes more of its own share, never anyone else's. What is past a quota fails closed (not applied, status written), and the routes concerned answer 503 or are not served. What the objects themselves take of the API server and of the control plane's cache is not bounded here: processing quotas bound how many are in effect, not how many there are, nor how large they are. Kubernetes ResourceQuotas bound the count (the chart's `quota.resourceQuota` can make them, off by default), and the control plane's memory limit bounds the bytes. For multiple tenants, bound each namespace's objects with a ResourceQuota.

- **Gateways**: `--max-gateways` (32 by default) and `--max-gateways-per-namespace` (4) bound builds and proxies alike, by one ranking: the Gateways with configuration built are those with proxies. The ranking goes by the time a Gateway was first admitted, which the control plane writes into its condition `mxwaf.matrixplus.io/Admitted` (True, its time the time of admission, never before creation). Those holding a place come first, by that time; those holding none come after; ties go by creation, then namespace/name (the status keeps seconds, and an upgrade writes every Gateway served at almost once: so the older stay when the bound is lowered). A Gateway that leaves (to another class, addresses not supported, too long a name, past the bound, deleted) has the condition taken away and loses its place; back, it comes at the end. So a Gateway made long ago cannot push out one being served by being parked and brought back, and nor can any newer one. A Gateway past the bounds is neither converted nor in a snapshot; its status says `Accepted=False` with reason `OverQuota` (`Programmed=False`, `NoResources`), with no listeners. One that cannot be served at all, for its addresses or the length of its name, is not built either, with reason `UnsupportedAddress` or `Invalid`, and is not counted as over a bound. Without `--gateway-defaults` both flags hold too, 0 for none. This assumes tenants cannot write `gateways/status` (in RBAC, `resources: ["*"]` takes in subresources too); one who can could forge the condition, and at most bring back the ranking by creation.
- **Per-namespace processing quotas** (installation-wide, `--quota-*`, Helm `quota.*`, 0 for none):
  - **Limits**: HTTPRoutes, GRPCRoutes, TLSRoutes and TCPRoutes together 512; AccessPolicies 256; WAFPolicies 256; BackendPolicies, GatewayPolicies, AuthPolicies and BackendTLSPolicies 128 each; IPGroups keep their own 64 (section 15).
  - **Only this controller's**: only routes attached to one of this controller's Gateways count, and only BackendTLSPolicies targeting a Service such routes send to. Those on another implementation's Gateways, such as Istio's, do not count, so moving from it alongside does not push mxwaf's routes out.
  - **Order**: by creation, then name, each namespace's newest are not applied (the IP groups' rule), their status saying `OverQuota` and why. Old routes on another implementation's Gateway, not counted, start to count when that Gateway moves to mxwaf, and rank by their creation, ahead; see the known limits.
  - **What happens to objects past a quota**:
    - A route past its quota is not converted or served.
    - A WAF policy past its quota is taken as invalid, and the routes it targets answer 503 rather than fall back to the layers above: a quota does not weaken what a tenant asked for.
    - An access or authentication policy past its quota is not read, and its routes answer 503.
    - A BackendTLSPolicy past its quota is not read but still claims its ports, which are not served: never reached in plain text.
    - A BackendPolicy or GatewayPolicy past its quota takes no part, and its target stays on the defaults (as with an invalid one).
  - **Inline entry budget**: within the quota, what a namespace's access policies write themselves (allow and deny together) has a budget of its own of 65,536 entries a namespace, the same as group entries. In the same order, the newest past it are not applied, and their routes answer 503.
  - ReferenceGrants are not counted.
- **The access rules of all gateways together** (`--max-access-entries`, Helm `quota.totalAccessEntries`):
  - **Limit**: 0 derives it from the container's memory limit, an eighth of it at 24 bytes an entry: 2,097,152 entries at 384Mi, and the same when no limit can be read.
  - **A fixed share**: each gateway's budget is min(400,000, the total ÷ `--max-gateways`). That does not depend on what other gateways hold, how many there are or which is built first, so the total holds at every moment, and no other gateway is built again when Gateways come or go. The price is a total not used up while gateways are few: 65,536 entries a gateway with the default 32 places; a gateway needing more takes a larger `quota.totalAccessEntries` or a smaller `maxGateways`. With `--max-gateways` at 0 (no bound on Gateways) their number has no bound, nor then does a total; each gateway gets min(400,000, the total).
  - **Shared fairly within a gateway**: max-min by namespace, a route's cost counted against the namespace it is in, whichever layer wrote its lists; one past its share loses its own routes it holds the most of first (503, `OverBudget`), and cannot push another tenant's out. A list the Gateway's owner writes over the routes brings that gateway's tenants to their share sooner; the owner controls that gateway in any case.
- **Cache**:
  - **Trimmed**: the kinds tenants write (Gateways, routes of every kind, ReferenceGrants, BackendTLSPolicies, every mxwaf policy, IPGroups) are cached without managedFields, and without labels, finalizers and owner references, and with only the annotations the control plane reads (`mxwaf.matrixplus.io/trusted-proxies`, for now); `kubectl.kubernetes.io/last-applied-configuration` goes with the rest. The labels read here are a Namespace's, an EndpointSlice's and the provisioner's own objects', none of them trimmed; being deleted is read from `deletionTimestamp`, not the finalizers.
  - **Why it is safe**: status goes to the status subresource and spec only by patches of `/spec`, so nothing trimmed is written back.
  - **Cached whole**: Services and TLS Secrets are still cached whole. The provisioner updates its own Services whole from the cache, and a TLS Secret's data is what is used. Objects past a processing quota are cached whole too (IP groups apart, section 15). All of these are in the known limits.
- **Seen**:
  - Metrics `mxwaf_controlplane_quota_used`, `_limit` and `_over` (by `kind`, `object_namespace`).
  - Alerts `MxwafQuotaNearLimit` (80% used) and `MxwafQuotaExceeded` (objects left out). A Gateway that cannot be served counts as over nothing.
  - Management API `/namespaces/{ns}/quota` (one namespace) and `/quota` (every namespace, with the totals, for global administrators alone).
  - `mxwaf-controlplane check-quota` only reads. It lists the objects the given (or default) quotas would leave out, by the functions builds use (`controller.ReportQuota`). It also builds each Gateway once as a follower would (writing nothing) and lists the routes the access budgets would close. The total is `--max-access-entries`, or the 384Mi default when not given.

Measured as follows: unit tests on one machine, `go test` without `-race`; objects round-tripped through JSON and trimmed as above; builds under a 326 MiB Go limit, which is 85% of 384Mi.

| Shape | Objects cached | Held by builds | Builds' peak |
|---|---|---|---|
| 32 gateways each asking for its own 400,000 entries (48 routes of 8192 over 64 ports each), a total of 2,097,152, 65,536 each | — | 67 MiB (274 MiB before; about 104 MiB with the visitor pages added later, some 9 KB a listener) | about 129–131 MiB (304 MiB before; whatever the order of building or how many are added at once; about 195 MiB with the visitor pages) |
| 40 namespaces at every quota with small objects (each 512 routes, 256 WAF policies, 256 access policies of 16 entries, 128 each of BackendPolicy, GatewayPolicy and AuthPolicy: 56,400 objects; one gateway, its route table at 10,000) | about 37 MiB | about 50 MiB | about 212–232 MiB |
| The largest objects (a namespace's 256 routes each with a 64 KiB annotation, its 256 access policies each of 1024 allow and 1024 deny of 64 characters, the CRD's maximum): one namespace | about 41 MiB (annotations not kept) | about 21 MiB (the 32 within the inline budget, the diagnostics of their invalid entries among it) | about 232 MiB |
| The same: four namespaces | about 165 MiB | about 77 MiB | about 384 MiB, past the Go limit (about 290 collections) |
| 64 routes each with about 1 MiB of valid labels (about 12,600) | about 46 KiB (44 KiB without them: labels are not kept) | — | — |
| One namespace of 7170 small objects (4 times each quota, 8 times for policies) | about 4 MiB | about 1 MiB (512 routes built) | about 25 MiB (about 11 MiB at the quotas; the rest is the lists' copies) |

Most of a peak is the copies a build lists of the objects, and they grow with what the cache holds; objects past a quota take no part in a build, but are still listed. By these figures the default 384Mi holds about 40 namespaces at every quota with small objects. With objects at the largest the schema allows it holds only about 2 or 3: each takes about 41 MiB in the cache and about 21 MiB more held by builds; the inline budget bounds what a build makes of them, but not the objects themselves. String fields of the specs without a `maxLength` still count at the object's size (not checked one by one). For more tenants, bound the objects' count with ResourceQuotas, and add about 60 MiB a namespace at worst to `controlplane.resources.limits.memory` (the derived total grows with it), or lower `quota.*`.
