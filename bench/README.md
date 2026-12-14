# 多网关对比压测 / Multi-gateway benchmark

每一节先中文、后英文，内容一致。这里只写方法，不写结果。

Each section is written in Chinese first, then English, with the same content. This describes the method only; there are no results here.

## 比什么 / What is compared

同一台机器、同一个集群、同一套后端，依次压：mxwaf（WAF 关、开）、Istio 入口网关、Envoy Gateway、Apache APISIX、Kong OSS。WAF 开的对照是 Istio + Coraza（coraza-proxy-wasm）与 APISIX + Coraza；Kong 开源版没有 WAF，Envoy Gateway 不在这一组，记为跳过。所有网关都通过 Gateway API（HTTPRoute、GRPCRoute）配置，路由完全相同，只有 GatewayClass 不同。

On one machine, one cluster and one set of backends, in turn: mxwaf (WAF off and on), the Istio ingress gateway, Envoy Gateway, Apache APISIX and Kong OSS. With the WAF on, the comparison is Istio + Coraza (coraza-proxy-wasm) and APISIX + Coraza; Kong OSS has no WAF and Envoy Gateway is not in that group, so they are recorded as skipped. Every gateway is configured through Gateway API (HTTPRoute, GRPCRoute) with identical routes; only the GatewayClass differs.

## 公平规则 / Fairness rules

- 数据面一个副本，CPU 与内存 requests 等于 limits（`scenarios/config.env`：默认 1 核、1 GiB，1 个 worker），工作线程或进程数等于 CPU 数，六方一致。
- 访问日志统一关。各家按官方性能建议设置，出处写在各自的 values 文件里。
- 一家装好、测完、卸干净，再装下一家。
- 资源预算：压测机 14 核，压测自己的 Pod 合计 requests 不超过 10 核、8 GiB。**数据面 1 核 1 worker，压力端 4 核**（fortio 与 ghz 轮流用，不同时占），明显强于被测代理，否则「最高吞吐」测到的是压测工具；另有 benchtool 0.5 核、后端 1 核、demo 与两版发布后端共 1.25 核。每次运行仍先用 fortio 绕过网关直打后端，测出「压力端加后端」的上限；网关结果到这个上限的 90% 以上，汇总标为「受压力端限制」，不当作网关的数字。**结论仅作相对比较。**
- 固定速率（开环）施压，避免协同遗漏（coordinated omission）：fortio 用 `-uniform -nocatchup`，实际速率低于目标 2% 以上的测量在汇总里标为无效。
- WAF 场景的请求带浏览器会带的请求头，否则规则集会把压测工具当扫描器，测到的是拦截而不是检查。
- TLS 用每次运行生成的测试 CA 签的证书，客户端校验证书，不跳过校验。

- One data-plane replica, CPU and memory requests equal to limits (`scenarios/config.env`: 1 core, 1 GiB and 1 worker by default), as many worker threads or processes as CPUs, the same for all six.
- Access logs off everywhere. Each gateway is set up as its official performance advice says; the sources are in its values files.
- One gateway is installed, measured and removed completely before the next.
- Resource budget: a 14-CPU test machine; the benchmark's own Pods request 10 CPUs and 8 GiB at most. **The data plane has 1 core and 1 worker, the load side 4 cores** (fortio and ghz take turns, never both), clearly stronger than the proxy under test, or the highest-throughput figures would measure the load tool; besides, benchtool 0.5, the backend 1, the demo and the two releases 1.25 together. Each run still first measures the ceiling of "load side plus backend" with fortio straight at the backend, bypassing any gateway; a gateway result at 90 % of it or more is flagged in the summary as limited by the load side, not as the gateway's number. **The conclusions are relative only.**
- Fixed-rate (open-loop) load to avoid coordinated omission: fortio runs with `-uniform -nocatchup`, and a measurement whose achieved rate falls more than 2 % short of its target is marked invalid in the summary.
- In the WAF scenarios requests carry the headers a browser sends; otherwise the rule set treats the load tool as a scanner and what is measured is blocking, not inspection.
- TLS uses a certificate signed by a test CA generated per run; clients verify it, nothing skips verification.

## 两档配置 / Two profiles

| 档 / Profile | 数据面 / Data plane | 压力端 / Load side | 场景 / Scenarios | 整机 requests 上限 / Node requests budget |
|---|---|---|---|---|
| `low`（默认 / default） | 1 核 1 worker / 1 core, 1 worker | 4 核 / 4 cores | 全部，含发布场景 / all, release scenarios included | 11.5 核 / CPUs |
| `normal` | 2 核 2 worker / 2 cores, 2 workers | 7 核 / 7 cores | http1、https、h2-grpc、bodies、resources | 12.5 核 / CPUs |

`normal` 档本想给压力端 8 核：14 核的压测机上，整机 requests 控制在 12.5 核以内，减去集群自身已请求的约 1.5 核、数据面 2 核、后端 1 核、一家控制面 0.5 核，只放得下 7 核。这一档不部署 demo 和两版发布后端。运行器在每家网关装好后核对整机 requests 加上压力端是否超出上限，超出就停。每个场景开跑前记录整机负载（节点 CPU 与最忙的 Pod、Docker 看到的容器 CPU、宿主机负载与 CPU 行），写在 `raw/<网关>-<场景>.load.json`。

The `normal` profile was meant to give the load side 8 CPUs: on the 14-CPU test machine, with the whole node's requests kept within 12.5 CPUs, less the cluster's own 1.5 or so, the data plane's 2, the backend's 1 and a control plane's 0.5, only 7 fit. It deploys neither the demo nor the two releases. After each gateway is installed the runner checks the node's requests plus the load side against the budget and stops when they pass it. Before each scenario it records the machine's load (node CPU and the busiest Pods, container CPU as Docker sees it, the host's load average and CPU line) in `raw/<gateway>-<scenario>.load.json`.

## 场景 / Scenarios

| 场景 / Scenario | 测什么 / What is measured |
|---|---|
| `http1` | HTTP/1.1 小响应（128 B），固定速率下的 p50/p99/p99.9，以及 p99 不超过上限（默认 10 ms）的最高速率 / small answers, p50/p99/p99.9 at fixed rates, and the highest rate keeping p99 within the bound (10 ms by default) |
| `https` | TLS 终结：长连接的延迟，以及每个请求新建连接（完整握手）时的速率与延迟 / TLS termination: latency on kept-alive connections, and rate and latency with a new connection (a full handshake) per request |
| `h2-grpc` | HTTP/2 over TLS 到 h2c 后端；一元 gRPC（ghz） / HTTP/2 over TLS to an h2c upstream; unary gRPC (ghz) |
| `bodies` | 64 KiB、1 MiB 的响应与请求体 / 64 KiB and 1 MiB answers and request bodies |
| `websocket` | 同时保持的连接数，每条连接的内存 / connections held at once, memory per connection |
| `routes` | 一次加 1000 条路由到最后一条可用的时间，以及之后的转发延迟 / time from adding 1000 routes to the last one answering, and latency afterwards |
| `config-change` | 稳定负载下新增路由、修改正在被压的路由：收敛时间与期间的错误 / under steady load, a new route and a change to the loaded route: convergence time and errors meanwhile |
| `waf` | WAF 关与开的延迟对比；demo 业务混合流量（含少量攻击）下每类请求的拦截情况 / latency with the WAF off and on; per entry of the demo shop's mix (with a small share of attacks), how many were blocked |
| `resources` | 空闲与固定速率下数据面的 CPU、内存，换算成每千 RPS 的 CPU / the data plane's CPU and memory idle and at fixed rates, as CPU per 1000 RPS |

### 发布场景 / Release scenarios

两版后端 blue、green（`scenarios/manifests/release-backends.yaml`），响应头 `X-Bench-Version` 带版本号；`benchtool rollout` 按固定时间表发请求，逐个记下哪一版应答、何时应答、连接是否被断。`-s release` 跑整组。

Two releases of the upstream, blue and green (`scenarios/manifests/release-backends.yaml`), whose answers carry their version in `X-Bench-Version`; `benchtool rollout` sends requests on a fixed schedule and records which release answered each, when, and whether connections were cut. `-s release` runs the group.

| 场景 / Scenario | 测什么 / What is measured |
|---|---|
| `release-bluegreen`（R1） | 固定速率压测中把 HTTPRoute 的 backendRef 从 blue 改成 green：期间的非 2xx 与连接错误（重置、关闭、超时），从改动到首个 green、末个 blue 应答的时间，长连接（keep-alive 池与 200 条 WebSocket）是否被断 / under fixed-rate load the HTTPRoute's backendRef changes from blue to green: non-2xx and connection errors (reset, closed, timeout) meanwhile, time from the change to the first green and the last blue answer, and whether long-lived connections (the keep-alive pool and 200 WebSockets) are cut |
| `release-weights`（R2） | 权重 90/10 → 50/50 → 0/100，每步的实际比例与误差 / weights 90/10, 50/50, 0/100: the actual split and its error at each step |
| `release-header`（R3） | `x-canary: true` 走 green，其余走 blue：误分流数 / `x-canary: true` to green, the rest to blue: misrouted answers |
| `release-session`（R4） | 灰度加会话保持：200 个带 cookie 的会话，同一会话出现两个版本即为断开 / canary with session affinity: 200 cookie sessions; a session answered by both releases is a break |
| `release-mirror`（R5） | 主流量 blue、镜像到 green：开镜像前后主请求的延迟，镜像到达率（green 收到数 / blue 应答数，取自后端的统计端口）/ answers from blue, mirrored to green: latency of the main requests without and with the mirror, and the share of mirrored requests that arrived (green received / blue answered, from the backends' stats port) |
| `release-waf`（R6） | WAF 开，R1 的切换中混入攻击：切换前、中、后每个攻击都必须被拦，漏拦数按放过它的版本统计（mxwaf，以及有 WAF 的对手）/ the WAF on, attacks mixed into R1's switch: every attack must be blocked before, during and after it, misses counted by the release that let them through (mxwaf, and the competitors with a WAF) |
| `release-argo` | Argo Rollouts 加 Gateway API 插件驱动的金丝雀（10% → 50% → 100%），测法同 R1 / a canary driven by Argo Rollouts with the Gateway API plugin (10%, 50%, 100%), measured like R1 |

会话保持说明：Gateway API 路由级的 `sessionPersistence` 在实验通道，集群只装了标准通道，所以 R4 用一个同时选中两版的 Service（按 Pod 数对半分）加各家自己的 cookie 亲和策略（`gateways/<名字>/session.yaml`：mxwaf BackendPolicy、Istio DestinationRule、Envoy Gateway BackendTrafficPolicy、APISIX BackendTrafficPolicy、Kong KongUpstreamPolicy），客户端自带 cookie。

On session affinity: Gateway API's route-level `sessionPersistence` is in the experimental channel and the cluster has the standard channel only, so R4 uses one Service over both releases (an even split by Pod count) with each gateway's own cookie affinity (`gateways/<name>/session.yaml`: mxwaf BackendPolicy, Istio DestinationRule, Envoy Gateway BackendTrafficPolicy, APISIX BackendTrafficPolicy, Kong KongUpstreamPolicy); the client brings its cookie.

**Argo Rollouts 不由压测安装**，借用集群里已有、停在 0 副本的控制器，默认不跑，`ARGO_ROLLOUTS=1` 才跑（`lib/argo.sh`）。脚本只做三件事：把它的 Deployment 从原副本数扩到 1、结束后恢复；往它的 ConfigMap `argo-rollouts-config` 加 Gateway API 插件（版本与各架构的 SHA-256 钉死，见 `VERSIONS.md`），改前备份、改后按备份原样恢复并比对；在 `bench-demo` 建给它的 ServiceAccount 用的 Role 与 RoleBinding。不改它的 CRD 和其他对象。以下情况拒绝开始：控制器在运行（副本数不为 0）、`bench-demo` 以外存在 Rollout（醒来的控制器会去处理它们）、ConfigMap 里已有流量路由插件（合并交给人）、控制器版本低于插件要求（v1.10.0）。不管哪一步失败，网关的清理都会先把控制器还回去。

**Argo Rollouts is not installed by the benchmark**: it borrows a controller already in the cluster and stopped at 0 replicas, and is off unless `ARGO_ROLLOUTS=1` (`lib/argo.sh`). The script does three things only: it scales the controller's Deployment from its replicas to 1 and back afterwards; it adds the Gateway API plugin (version and per-architecture SHA-256 pinned, see `VERSIONS.md`) to its ConfigMap `argo-rollouts-config`, backed up first and restored from the backup afterwards, then compared; and it creates a Role and RoleBinding in `bench-demo` for its ServiceAccount. Its CRDs and other objects are not touched. It refuses to start when the controller is running (replicas not 0), when Rollouts exist outside `bench-demo` (a woken controller would act on them), when the ConfigMap already lists traffic router plugins (merging is left to a human), or when the controller is older than the plugin needs (v1.10.0). Whatever step fails, the gateway's cleanup returns the controller first.

CPU 与内存取自 kubelet 的统计接口（不需要 metrics-server），每次测量前后各取一次，只算数据面 Pod；控制面（istiod、各家控制器、mxwaf 控制面）不计入。

CPU and memory come from the kubelet's statistics API (no metrics-server needed), taken before and after each measurement, for the data-plane Pods only; control planes (istiod, the controllers, mxwaf's control plane) are not counted.

## 目录 / Layout

```
backend/     压测后端：HTTP/1.1 与 h2c、WebSocket 回显、gRPC 回显，响应大小与延迟可配
             the upstream: HTTP/1.1 and h2c, WebSocket echo, gRPC echo, configurable size and delay
demo/        多服务模拟业务（登录、分页列表、上传、WebSocket、gRPC），mix.json 是混合流量
             a multi-service demo shop (login, paginated list, upload, WebSocket, gRPC); mix.json is its traffic mix
tools/       benchtool：WebSocket 长连接、配置收敛探测、按版本计数的发布压测
             WebSocket connections, convergence probe, release load counted per version
gateways/    每家网关的安装脚本与 values，charts.lock 钉 chart 摘要
             each gateway's install script and values; charts.lock pins chart digests
scenarios/   场景脚本、清单模板、参数（config.env）/ scenario scripts, manifest templates, parameters
lib/         运行器的公共函数、清单检查、结果汇总 / the runner's shared functions, manifest check, summary
run.sh       运行器 / the runner
VERSIONS.md  版本、许可证、来源、已知问题 / versions, licences, sources, known issues
```

## 复现 / How to reproduce

前提：Docker Desktop 自带的 Kubernetes（上下文 `docker-desktop`，运行器只用这个上下文），给虚拟机至少 12 核（默认值下压测 Pod 合计约 9 核，另有集群自身与各家控制面）；已装 Gateway API v1.6.3 标准通道 CRD（运行器先检查，不对就停）；本机有 `kubectl`、`helm`、`jq`、`envsubst`、`python3`、`openssl`、`docker`（开跑前用 `docker buildx imagetools inspect` 核对 `gateways/images.lock` 里的镜像摘要）。

Prerequisites: Docker Desktop's Kubernetes (context `docker-desktop`; the runner uses no other), with at least 12 cores for its VM (the benchmark's Pods take about 9 by default, plus the cluster itself and the control planes); Gateway API v1.6.3 standard-channel CRDs installed (checked first; the runner stops otherwise); `kubectl`, `helm`, `jq`, `envsubst`, `python3`, `openssl` and `docker` on this machine (before a run, `docker buildx imagetools inspect` checks the image digests in `gateways/images.lock`).

```sh
docker build -t mxwaf-bench:dev bench/
docker build -t mxwaf-bench-ghz:0.121.0 bench/tools/ghz   # 官方镜像只有 amd64 / the official image is amd64 only
# APISIX 的 WAF 场景另需 / APISIX's WAF scenario also needs:
docker build -f bench/gateways/apisix/Dockerfile.coraza -t mxwaf-bench-apisix-coraza:3.19.0-coraza-0.6.0 bench/gateways/apisix

bench/run.sh -g istio -s http1          # 先单家单场景试一遍 / try one gateway and scenario first
bench/run.sh -p normal -g istio         # 正常档 / the normal profile
bench/run.sh -o /path/outside/the/repo  # 全部 / everything
```

- mxwaf 不由运行器安装：一个集群只有一套控制面，运行器用已装的 release（`MXWAF_RELEASE`、`MXWAF_NAMESPACE`，默认都是 `mxwaf`），要求它的 chart 版本与当前检出的一致；用压测的资源参数 `helm upgrade`（同时把访问日志、追踪、压缩、PROXY 协议、自动扩缩容关掉，与其他几家一致），结束后 `helm rollback` 回到原来的修订版。代理参数对整个安装生效，**升级期间同一安装下的其他网关代理也会滚动**。
- 每家网关装在 `bench-<名字>`，后端与 demo 在 `bench-demo`，压测工具在 `bench-load`。
- Coraza 的 WAF 场景要 CRS 4.30.0 的检出：默认读仓库的 `third_party/coreruleset`（`scripts/fetch-crs.sh` 拉取并核对提交），在 worktree 里跑时用 `MXWAF_CRS_DIR` 指过去；提交不对就停。
- 装之前和卸之后各取一次集群级对象清单（CRD 及 Gateway API CRD 的版本、通道与 generation，Webhook，准入策略，ClusterRole 与绑定，GatewayClass，IngressClass），不一致就失败；装之前先用 `helm template` 渲染，任何会创建或替换 Gateway API CRD 或其准入策略的渲染结果都直接拒绝。各家 chart 的 CRD 安装一律跳过，厂商自己的 CRD 单独应用、卸后按名单删除（见 `VERSIONS.md`）。
- 结果写在输出目录下按时间命名的子目录：`raw/` 是各工具的原始 JSON 与测量参数，`summary.md`、`summary.csv` 是汇总表。输出目录默认 `$MXWAF_BENCH_OUT`，否则 `~/.local/share/mxwaf-bench`，不能在仓库内。

- mxwaf is not installed by the runner: a cluster has one control plane, so the installed release is used (`MXWAF_RELEASE`, `MXWAF_NAMESPACE`, both `mxwaf` by default), and its chart version must be the checkout's. The runner `helm upgrade`s it with the benchmark's resources (turning access logs, tracing, compression, the PROXY protocol and the autoscaler off, as for the others) and `helm rollback`s it to the revision it found. Proxy parameters hold for the whole installation, so **the other Gateways' proxies of that installation roll during the upgrade too**.
- Each gateway goes into `bench-<name>`, the backends and demo into `bench-demo`, the load tools into `bench-load`.
- Coraza's WAF scenario needs a CRS 4.30.0 checkout: `third_party/coreruleset` of the repository by default (`scripts/fetch-crs.sh` fetches it and checks the commit), or `MXWAF_CRS_DIR` when running from a worktree; any other commit stops the run.
- Before installing and after removing, the runner lists the cluster-wide objects (CRDs, with the Gateway API CRDs' bundle version, channel and generation; webhooks; admission policies; ClusterRoles and bindings; GatewayClasses; IngressClasses) and fails if the lists differ. Before installing it renders each chart with `helm template` and refuses any render that would create or replace a Gateway API CRD or its admission policy. Every chart's CRD installation is skipped; the vendor's own CRDs are applied separately and removed by name afterwards (see `VERSIONS.md`).
- Results go to a timestamped directory under the output directory: `raw/` holds each tool's raw JSON and the measurement's parameters, `summary.md` and `summary.csv` the tables. The output directory is `$MXWAF_BENCH_OUT`, else `~/.local/share/mxwaf-bench`, and may not be inside the repository.

## 局限 / Limitations

- **笔记本单机**（压测机 14 核，压力端 4 核，数据面 1 核 1 worker）：网关、后端、压测工具共用一台机器的 CPU，压测工具占的 CPU 会挤压网关；上限测量用来确认压力端没有先到顶。数字**只作同一次运行内的相对比较**，不代表任何一家在独立机器上的绝对性能。
- fortio 与 ghz 本质上是按连接闭环的：固定速率加足够的连接数近似开环，网关慢到拖住压测工具时，汇总把这次测量标为无效，而不是给出偏乐观的延迟。
- 配置收敛时间是探测 Pod 的时钟减去本机时钟（同一台机器，Docker Desktop 虚拟机与宿主机同步时间），含 `kubectl` 调用本身的开销，精度约几十毫秒。
- **WAF 场景测的是开 WAF 的代价**，mix 的拦截数只是辅证，**不是检出对比**。同一套 CRS 下的检出对比见独立的同台评测（Coraza Go、ModSecurity，都用 CRS 4.30.0），不由这里的数字得出。
- 三家用同一套规则与设置：CRS 4.30.0（与 mxwaf 同一提交）、拦截与检测 PL 1、入站阈值 5、请求体检查前 1 MiB、不查响应体（mxwaf 在 `gateways/mxwaf/waf-on.yaml` 写死 Balanced 档，Coraza 用 `gateways/coraza/setup.conf`）。mxwaf 另带安装默认的 `mxwaf-defaults.conf`（几条误报排除），与装机实得一致。
- coraza-proxy-wasm 只能读它内置的 CRS 4.14.0，所以 4.30.0 由 `gateways/coraza/crs430.py` 改写成内联指令：`@pmFromFile X.data` 换成数据本身（条目都不含空格的用 `@pm`；含空格的用转义后的字面量正则，因为 `@pm` 按空格切分）。**这是改写规则文本**：匹配的输入集合不变（脚本自检：规则 id 集合、数据内容哈希、正则与 pm 的逐条行为对照），但 8 个数据文件走正则而不是 Aho-Corasick，开销可能略有不同；请求阶段涉及的只有 930120、930121（lfi-os-files）与 913100（scanners-user-agents）。生成的配置约 1 MB，按服务端应用（`kubectl apply --server-side`）。
- 开 WAF 后先探测规则集：`GET /.cursor/mcp.json` 应被 930140（4.30.0 的 PL1 规则）拦；Coraza 另发带 `X-Mxwaf-Bench-Probe: crs430` 的请求，只有 `setup.conf` 里的标记规则会回 418，证明加载的是内联指令。任一不过，这家的拦截数记为不可比（`meta/<网关>.crs430-probe.json`），只比代价。930140 在 4.14.0 里是否存在本地没有核实，标记规则是主证据。wasm 里的 Coraza 能否完整加载 4.30.0 **未验证**，正式压测时由这两条探针确认。
- APISIX 的 Wasm 只实现了部分接口，请求体检查不可靠，它的请求体类拦截无论如何都不可比。
- APISIX、Kong 两套安装配置已按 chart 模板与 CRD 结构核对，但**还没在集群上跑过**；正式压测前先各跑一次单场景确认 Gateway 能就绪。
- 发布场景的切换时间是本机时钟，应答时间是压测 Pod 的时钟，精度同上。各家对 RequestMirror、会话亲和策略的支持程度不同，不支持时结果里会是错误或全部落在一版上，如实记录。

- **One laptop** (a 14-CPU test machine, 4 CPUs of load, a data plane of 1 core and 1 worker): the gateway, the backends and the load tools share one machine's CPUs, what the load tools take is taken from the gateway, and the ceiling measurement confirms the load side did not top out first. The numbers are **only for relative comparison within one run**, not the absolute performance of anyone on dedicated machines.
- fortio and ghz are closed loops per connection at heart: a fixed rate over enough connections approximates an open loop, and when the gateway is slow enough to hold the tool back, the summary marks the measurement invalid instead of reporting an optimistic latency.
- Convergence time is the probe Pod's clock minus this machine's (one machine; Docker Desktop keeps its VM's clock in step with the host), including the cost of the `kubectl` call itself: precise to a few tens of milliseconds.
- **The WAF scenario measures what turning the WAF on costs**; the mix's block counts are supporting evidence only, **not a detection comparison**. Detection on the same CRS is compared in the separate side-by-side evaluation (Coraza Go and ModSecurity, both on CRS 4.30.0), not from these numbers.
- The three run the same rules and settings: CRS 4.30.0 (mxwaf's commit), blocking and detection paranoia level 1, inbound threshold 5, the first 1 MiB of a request body inspected, response bodies not (mxwaf's level Balanced is written out in `gateways/mxwaf/waf-on.yaml`; Coraza's settings are `gateways/coraza/setup.conf`). mxwaf also carries the installation's default `mxwaf-defaults.conf` (a few false-positive exclusions), as an installation gets it.
- coraza-proxy-wasm reads only the CRS 4.14.0 it embeds, so `gateways/coraza/crs430.py` turns 4.30.0 into inline directives: each `@pmFromFile X.data` becomes the data itself (`@pm` when no entry contains a space; an escaped-literal regular expression otherwise, as `@pm` splits on spaces). **This rewrites rule text**: the set of matching inputs is unchanged (the script checks the rule ids, a hash of each data list, and the regular expressions against pm entry by entry), but 8 data files go through a regular expression instead of Aho-Corasick and may cost a little differently; in the request phases only 930120, 930121 (lfi-os-files) and 913100 (scanners-user-agents). The result is about 1 MB and is applied server-side (`kubectl apply --server-side`).
- With the WAF on, the rule set is probed first: `GET /.cursor/mcp.json` must be blocked by 930140 (a CRS 4.30.0 paranoia-level-1 rule); on Coraza, a request with `X-Mxwaf-Bench-Probe: crs430` must get 418, which only the marker rule of `setup.conf` answers, showing the inline directives are the ones loaded. A gateway that fails either has its block counts recorded as not comparable (`meta/<gateway>.crs430-probe.json`) and is compared on cost only. Whether 930140 exists in 4.14.0 was not checked locally; the marker rule is the main evidence. Whether the Coraza inside the Wasm module loads all of 4.30.0 is **not verified**; the two probes settle it at the first real run.
- APISIX implements only part of the Wasm interface and request bodies are not reliably inspected, so its request-body blocks are not comparable in any case.
- The APISIX and Kong setups have been checked against their charts' templates and CRD schemas but **not yet run on a cluster**; run one scenario for each first and check that the Gateway becomes ready.
- In the release scenarios the change is timed by this machine's clock and the answers by the load Pod's, with the same precision. Support for RequestMirror and for cookie affinity differs between gateways; where it is missing the result shows errors or every answer from one release, recorded as it is.

## 安全 / Security

后端与 demo 只用于压测，但同样当作暴露在攻击下的服务来写：不读文件系统、不执行命令、不发出站请求；所有参数有上限（响应大小、延迟、请求体、分页、上传、WebSocket 帧）；上传内容只计数不保存。demo 登录的密码、APISIX 的管理密钥每次运行随机生成，只存在于输出目录的 `secrets/`（权限 700，结束时删除密钥）与集群 Secret 里，仓库里没有任何口令。

The backend and the demo are for benchmarking only, but are written as services exposed to attack: no file system reads, no command execution, no outbound requests; every parameter is bounded (answer size, delay, request body, page size, upload, WebSocket frame); uploads are counted, never stored. The demo's login password and APISIX's admin key are generated per run and exist only in the output directory's `secrets/` (mode 700, keys deleted at the end) and in cluster Secrets; there is no credential in the repository.
