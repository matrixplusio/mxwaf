# 压测所用版本 / Versions used by the benchmark

每一节先中文、后英文，内容一致。核对日期 2026-11-04。

Each section is written in Chinese first, then English, with the same content. Checked on 2026-11-04.

2026-11-04 复核：镜像摘要改为用 `docker buildx imagetools inspect` 从注册表读取（`gateways/images.lock`，运行器每次开跑前比对）；插件与 ghz 的发布文件下载到本机自算 SHA-256；两个 Go 二进制用 `govulncheck -mode binary` 扫过；APISIX 的 CVE 逐条查了 CVE 记录。

Re-checked on 2026-11-04: image digests are now read from the registries with `docker buildx imagetools inspect` (`gateways/images.lock`, compared by the runner before every run); the plugin's and ghz's release files were downloaded and their SHA-256 computed locally; both Go binaries were scanned with `govulncheck -mode binary`; APISIX's CVEs were looked up one by one in the CVE records.

## 怎么核对的 / How they were checked

- **chart**：从官方仓库 `helm pull` 下来，sha256 记在 `gateways/charts.lock`，运行器每次拉取都比对；用本目录的 values 跑 `helm template`，由 `lib/manifests.py` 确认不渲染任何 Gateway API CRD 或其准入策略（同时确认 chart 默认值**会**渲染，检查是咬得住的）。
- **版本号、发布日期、许可证、维护状态、已知漏洞**：查官方发布页、官方文档与安全公告（网页查证）。标「未验证」的没有在官方来源上找到明确说法。
- **镜像摘要**：用 `docker buildx imagetools inspect` 从注册表读（清单列表 / 索引的摘要，覆盖所有架构），记在 `gateways/images.lock`；运行器开跑前逐个比对，标签被改指就停。

- **Charts**: pulled with `helm pull` from the official repositories, their sha256 kept in `gateways/charts.lock` and checked by the runner on every pull; rendered with `helm template` and this directory's values, with `lib/manifests.py` confirming that no Gateway API CRD or admission policy is rendered (and that the charts' defaults **do** render them, so the check bites).
- **Versions, release dates, licences, maintenance, known vulnerabilities**: from the official release pages, documentation and security advisories (checked on the web). "Unverified" marks what no official source states plainly.
- **Image digests**: read from the registries with `docker buildx imagetools inspect` (the digest of the manifest list or index, covering every architecture) and kept in `gateways/images.lock`; the runner compares each before a run and stops when a tag has moved.

## 网关 / Gateways

| 组件 / Component | 版本 / Version | chart | 许可证 / Licence | 来源 / Source |
|---|---|---|---|---|
| mxwaf | 本仓库 / this repository | `deploy/helm/mxwaf` | AGPL-3.0 | — |
| Istio | 1.31.3（2026-10-21） | `base`、`istiod` 1.31.3 | Apache-2.0 | https://github.com/istio/istio/releases ，https://istio.io/latest/news/releases/1.31.x/announcing-1.31.3/ |
| Envoy Gateway | v1.9.3（2026-10-26） | `oci://docker.io/envoyproxy/gateway-helm`、`gateway-crds-helm` v1.9.3 | Apache-2.0 | https://gateway.envoyproxy.io/news/releases/notes/v1.9.3/ |
| Apache APISIX | 3.19.0 | `apisix` 2.18.2（https://charts.apiseven.com） | Apache-2.0 | https://github.com/apache/apisix/releases |
| apisix-ingress-controller | 2.2.0 | `apisix-ingress-controller` 1.4.1 | Apache-2.0 | https://github.com/apache/apisix-ingress-controller/releases/tag/2.2.0 |
| Kong Operator | 2.3.4 | `kong-operator` 1.4.3（https://charts.konghq.com） | Apache-2.0 | https://github.com/Kong/kong-operator |
| Kong Gateway OSS（数据面 / data plane） | 3.9.4 | — | Apache-2.0 | https://github.com/Kong/kong/releases |
| coraza-proxy-wasm | 0.6.0 | — | Apache-2.0 | https://github.com/corazawaf/coraza-proxy-wasm/releases |

### 与 Gateway API v1.6.3 的关系，CRD 怎么跳过 / Gateway API v1.6.3, and how CRDs are skipped

| 组件 | 官方支持的 Gateway API | chart 默认会装的 | 怎么关 | 厂商自己的 CRD |
|---|---|---|---|---|
| Istio 1.31 | 一致性 v1.6.0（未见 v1.6.3 的明确说法，按补丁版本兼容推断） | 不装 Gateway API CRD | 无需关；`base` 没有 `crds/` 目录 | `base` 以模板渲染 15 个 `*.istio.io` CRD，随 release 装、卸后由运行器按名单删 |
| Envoy Gateway v1.9 | v1.6.1 | crds 子 chart：Gateway API v1.6.1 **实验通道** CRD + 准入策略 `safe-upgrades.gateway.networking.k8s.io` | `crds.enabled=false` + `--skip-crds` | `gateway-crds-helm` 以 `crds.gatewayAPI.enabled=false`、`crds.envoyGateway.enabled=true` 渲染，8 个 `gateway.envoyproxy.io` CRD |
| apisix-ingress-controller 2.2 | 一致性改到 v1.6.0；不在 Gateway API 官方实现列表上 | 模板渲染 Gateway API v1.6.0 标准通道 CRD | `crds.gatewayAPI.enabled=false` | chart `crds/` 里 12 个 `apisix.apache.org` CRD，从渲染结果单独应用 |
| Kong Operator 2.3 | 1.0–1.6（一致性 v1.6.2）。KIC 3.5 只到 1.3，所以不用 KIC | 子 chart `gwapi-standard-crds` 1.6.2（默认开）、`gwapi-experimental-crds`（默认关），都在 `crds/` | 两个都设 `enabled=false` + `--skip-crds` | 子 chart `ko-crds` 以模板渲染 73 个 `*.konghq.com` CRD，带 `helm.sh/resource-policy: keep`，卸后由运行器按名单删 |

| Component | Gateway API officially supported | What the chart installs by default | How it is turned off | The vendor's own CRDs |
|---|---|---|---|---|
| Istio 1.31 | conformance v1.6.0 (no statement found for v1.6.3; compatibility inferred from the patch level) | no Gateway API CRDs | nothing to do; `base` has no `crds/` | `base` renders 15 `*.istio.io` CRDs as templates, installed with the release and removed by name by the runner |
| Envoy Gateway v1.9 | v1.6.1 | the crds subchart: Gateway API v1.6.1 **experimental** CRDs and the admission policy `safe-upgrades.gateway.networking.k8s.io` | `crds.enabled=false` and `--skip-crds` | `gateway-crds-helm` rendered with `crds.gatewayAPI.enabled=false`, `crds.envoyGateway.enabled=true`: 8 `gateway.envoyproxy.io` CRDs |
| apisix-ingress-controller 2.2 | conformance moved to v1.6.0; not on the official implementations list | Gateway API v1.6.0 standard CRDs, as templates | `crds.gatewayAPI.enabled=false` | 12 `apisix.apache.org` CRDs in the chart's `crds/`, applied separately from the render |
| Kong Operator 2.3 | 1.0 to 1.6 (conformance v1.6.2). KIC 3.5 stops at 1.3, so KIC is not used | subcharts `gwapi-standard-crds` 1.6.2 (on by default) and `gwapi-experimental-crds` (off), both in `crds/` | both `enabled=false` and `--skip-crds` | subchart `ko-crds` renders 73 `*.konghq.com` CRDs as templates with `helm.sh/resource-policy: keep`; removed by name by the runner |

### 镜像 / Images

| 镜像 / Image | 摘要 / Digest | 架构 / Architectures |
|---|---|---|
| `docker.io/istio/pilot:1.31.3` | `sha256:6ad1e816c4d4767ba3f30a6286a96d121851ddb23d33e20736758acb5f3f4ea9` | amd64, arm64 |
| `docker.io/istio/proxyv2:1.31.3` | `sha256:eb74eacea98d3fb1e239ea84016085155478586a554158676b9b67d960151084` | amd64, arm64 |
| `docker.io/envoyproxy/gateway:v1.9.3` | `sha256:192fc9bdadb6d2462e8cf7bd702ce3dd9648f3310c6038787448a1f509b7cd9f` | amd64, arm64 |
| `docker.io/envoyproxy/envoy:distroless-v1.39.6`（v1.9.3 发布说明建议替换默认的 v1.39.5：后者仍信任已被吊销的 eMudhra 中间 CA / advised by the v1.9.3 notes over the default v1.39.5, which still trusts the compromised eMudhra intermediate CAs） | `sha256:1cac8b3a2f72d5a0918f54d7b49e68aae0b0ba325c2d50c8a9a3fff7a4d1f994` | amd64, arm64 |
| `docker.io/apache/apisix:3.19.0-ubuntu` | `sha256:bb4958b943949b3543353481eff1333e10b3323c6095dd0af4406de2b8cf738e` | amd64, arm64 |
| `docker.io/apache/apisix-ingress-controller:2.2.0` | `sha256:5c5efa4c7f2aa60e21d20fefc0388ad52faaefb71b840ee1e11ece303cd8ed86` | amd64, arm64 |
| `docker.io/kong/kong-operator:2.3.4` | `sha256:8df3fcbf33ae6aed4524df44e6e8018b5d8a32099eac1b45efc7a58a81796cc3` | amd64, arm64 |
| `docker.io/library/kong:3.9.4` | `sha256:ad6cc0c8cca5b66b3cdab3bde7bc7ca973d4d820dd2c6651a7e3042f5428a76a` | amd64, arm64/v8 |
| `ghcr.io/corazawaf/coraza-proxy-wasm:0.6.0` | `sha256:d66f944831428ea27039207fa4019bea55f9ea0a876d7b0dc8cc7c9e385fa4b1` | 仅 amd64（Wasm 模块与架构无关）/ amd64 only (the Wasm module is the same on every architecture) |
| 同上，linux/amd64 清单 / the same, its linux/amd64 manifest | `sha256:65d6009b9da2e8965e592a08b74a86725435fc01aa39c756dce0bd5ea64b3f4e` | Istio 的 WasmPlugin 用它：Istio 拿拉到的清单摘要比对，写索引摘要会不匹配，然后拒绝全部流量（实测）/ used by Istio's WasmPlugin: Istio compares the digest of the manifest it pulls, so the index digest does not match and it denies all traffic (observed) |

`library/kong:3.9.4` 的摘要在 2026-11-14 换过：标签不变，Docker 官方镜像在 2026-11-11 换新的 `ubuntu:noble` 底层重建（`docker buildx imagetools inspect`：带 bashbrew 注解，`org.opencontainers.image.source` 为 `github.com/Kong/docker-kong.git#8b2c2238ca06…:ubuntu`，版本仍是 3.9.4）。新摘要暂按这些证据接受，**测 Kong 之前还要再从官方注册源独立核一次**。原摘要为 `sha256:c1f5fbb8…dd5`。

The digest of `library/kong:3.9.4` changed on 2026-11-14: same tag, rebuilt by Docker Official Images on 2026-11-11 on a new `ubuntu:noble` base (`docker buildx imagetools inspect`: bashbrew annotations, `org.opencontainers.image.source` `github.com/Kong/docker-kong.git#8b2c2238ca06…:ubuntu`, still version 3.9.4). The new digest is accepted on that evidence for now and **is to be checked again, independently, against the official registry before Kong is measured**. The previous digest was `sha256:c1f5fbb8…dd5`.

2026-11-21 再查：注册源上这个标签又指向了 `sha256:0bf9f096…`，来源未核，**锁里仍是 `sha256:ad6cc0c8…`**，2026-11-15 的 Kong 结果用的就是这一版。再测 Kong 前先核新摘要的来源再改锁。运行器只核本轮 `-g` 用到的镜像（`images.lock` 第三列），所以这件事不挡其他网关的测试。

Checked again on 2026-11-21: the tag now points at `sha256:0bf9f096…` in the registry, provenance not checked, so **the lock still says `sha256:ad6cc0c8…`**, the build the 2026-11-15 Kong results used. Check the new digest's provenance and update the lock before Kong is measured again. The runner checks only the images of the run's `-g` gateways (the third column of `images.lock`), so this does not stop runs of the other gateways.

chart 的 OCI 清单摘要（`helm pull` 输出）/ OCI manifest digests of the charts (as printed by `helm pull`)：`gateway-helm` v1.9.3 `sha256:be1b8f163a338f94e7d6532336c08d6856fc70a0b790ac14a2826a54d23e0dd3`，`gateway-crds-helm` v1.9.3 `sha256:a7e5267358e3d46e90b9e1a626f75a2ea206662c520de440cab2a7704e8cd6fd`。

## 压测工具 / Load tools

| 工具 / Tool | 版本 / Version | 许可证 / Licence | 镜像摘要 / Image digest | 来源 / Source |
|---|---|---|---|---|
| fortio | 1.76.0（2026-10-11） | Apache-2.0 | `fortio/fortio:1.76.0@sha256:3dd31ddeb4f962a1dae8cc2a0bce62c408ac830c8435bbea51b1e0fd4c8f7181`（OCI 索引，amd64、arm64 等，imagetools 读取 / OCI index with amd64, arm64 and more, read with imagetools） | https://github.com/fortio/fortio/releases |
| ghz | 0.121.0（2025-12） | Apache-2.0 | 官方镜像 `ghcr.io/bojand/ghz:0.121.0@sha256:53c0c9b7…` **只有 linux/amd64**（单一清单，不是索引），在 arm64 节点上会被模拟执行，压测工具反成瓶颈，所以不用。改为 `bench/tools/ghz/Dockerfile` 用发布包构建：`ghz-linux-arm64.tar.gz` `sha256:02a40abcfc10b98eab5b693511abe044f5a3410d77bcc86c9a3a0eeb615eb77a`、`ghz-linux-x86_64.tar.gz` `sha256:9ae3b93f2c46dac9136e29e81b4a1de8d4e56f092a6fe46884a25c9c83cb2324`（本机下载自算，与发布页附带的 `.sha256` 文件一致；构建时 `ADD --checksum` 校验）。The official image is **linux/amd64 only** (a single manifest, not an index) and would run emulated on an arm64 node, making the load tool the bottleneck, so it is not used; `bench/tools/ghz/Dockerfile` builds from the release tarballs instead (hashes computed locally, matching the `.sha256` files the release publishes; checked by `ADD --checksum` at build) | https://github.com/bojand/ghz/releases |
| benchtool、backend、demo | 本仓库 / this repository | AGPL-3.0 | 本地构建 `bench/Dockerfile` / built locally | — |

Go 依赖：`bench/go.mod` 只用控制面 `controlplane/go.mod` 里已有、同版本的模块（grpc、protobuf、x/net 及其间接依赖），没有新增。

Go dependencies: `bench/go.mod` uses only modules already in the control plane's `controlplane/go.mod`, at the same versions (grpc, protobuf, x/net and what they need); nothing new.

## Argo Rollouts 与插件 / Argo Rollouts and its plugin

Argo Rollouts 本身不安装、不定版本：借用集群里已有的控制器，脚本运行时读它的镜像标签，低于 v1.10.0 就拒绝。

Argo Rollouts itself is neither installed nor pinned: the controller already in the cluster is borrowed, and the script reads its image tag at run time, refusing anything older than v1.10.0.

| 组件 / Component | 版本 / Version | 许可证 / Licence | 校验和 / Checksum | 来源 / Source |
|---|---|---|---|---|
| rollouts-plugin-trafficrouter-gatewayapi（新依赖 / new dependency） | v0.17.0（标为 Latest，发布于 9 月 1 日，页面未显示年份 / marked Latest, released 1 September, year not shown） | Apache-2.0 | linux-arm64 `sha256:5221279f7bf2c9b2c0ff6ed7ff12718ecce1d4892f1ff5e5224bb723cfd0fd92`，linux-amd64 `sha256:1904ca787d33107c140521899d61fff030ee75d99908bd175fca5a4647759061`（发布页资产列表 / the release's asset list） | https://github.com/argoproj-labs/rollouts-plugin-trafficrouter-gatewayapi/releases/tag/v0.17.0 |

- 发布说明：「Requires Argo Rollouts v1.10.0 or later」。插件支持 HTTPRoute、GRPCRoute（v1）与 TCPRoute、TLSRoute（v1alpha2），所需权限照官方安装文档的命名空间级 Role 写（https://rollouts-plugin-trafficrouter-gatewayapi.readthedocs.io/en/latest/installation/）。
- 插件由控制器启动时按 ConfigMap 里的地址下载，并按 `sha256` 校验；没有下载到集群。**两个架构的文件已下载到本机自算 SHA-256，与上表钉的值一致。**
- 维护：v0.15.0（6 月）、v0.16.0（7 月）、v0.17.0（9 月 1 日）三个月内三个版本，仓库未归档，活跃。
- 已知漏洞：没有自己的安全公告。`govulncheck -mode binary` 扫 linux-arm64 文件（Go 1.26.7）：15 条，全在依赖与标准库（net/http、crypto/tls、crypto/x509、html/template 等 Go 1.26.9–1.26.10 修复的；grpc v1.80.0 的 GO-2026-6061、-6348、-6443；x/net v0.56.0 的 GO-2026-6617 等），二进制模式无法判断是否调用到。插件跑在借来的 Argo Rollouts 控制器里，只有 `bench-demo` 的 Role 权限，只读写 HTTPRoute、GRPCRoute 与读 Service；压测结束即删。

- Release notes: "Requires Argo Rollouts v1.10.0 or later". The plugin handles HTTPRoute and GRPCRoute (v1) and TCPRoute and TLSRoute (v1alpha2); the permissions follow the namespace-scoped Role of the official installation page.
- The controller downloads the plugin at start from the address in the ConfigMap and checks it against `sha256`; nothing has been downloaded to the cluster. **Both architectures' files were downloaded here and their SHA-256 computed: they match the pinned values above.**
- Maintenance: v0.15.0 (June), v0.16.0 (July), v0.17.0 (1 September), three releases in three months; not archived; active.
- Known vulnerabilities: no advisory of its own. `govulncheck -mode binary` on the linux-arm64 file (Go 1.26.7): 15, all in dependencies and the standard library (net/http, crypto/tls, crypto/x509, html/template and others fixed in Go 1.26.9 to 1.26.10; grpc v1.80.0's GO-2026-6061, -6348, -6443; x/net v0.56.0's GO-2026-6617 and more); binary mode cannot tell whether they are reached. The plugin runs inside the borrowed Argo Rollouts controller with a Role in `bench-demo` only (HTTPRoute and GRPCRoute read and write, Service read), removed when the run ends.

**2026-11-04 起 gRPC 负载改用 `benchtool grpc`（本仓库，固定速率开环），不再用 ghz 测量**：ghz 的 JSON 报告逐条列出每个请求，每秒几千次时超出 Pod 日志能装下的大小（实测被截断），且它按 worker 闭环发送。ghz 镜像构建步骤保留，供手工对照。

**From 2026-11-04 the gRPC load is `benchtool grpc` (this repository, fixed-rate open loop), and ghz no longer measures**: ghz's JSON report lists every request, which at a few thousand per second outgrows what a Pod log holds (it was cut off), and it sends in a closed loop per worker. The ghz image build stays for manual comparison.

## 维护状态与已知问题 / Maintenance and known issues

- **Istio 1.31.3**：活跃，1.31 约 2027-02 停止支持。最新公告 ISTIO-SECURITY-2026-008 影响到 1.31.2，1.31.3 已修。
- **Envoy Gateway v1.9.3**：活跃，v1.9 于 2027-02-14 停止支持。v1.9.3 修了 GHSA-8vc2-jrm4-835w、GHSA-47vj-9r25-wv5j 等；安全公告只看了第一页，没有逐条打开。
- **APISIX 3.19.0**：活跃。2026-10 的一批 CVE 逐条查了 CVE 记录（cveawg.mitre.org），**都不影响 3.19.0**：-78242 影响 3.17.0、3.18.0 已修；-82806 为 2.3.0 至 3.7.0 之前；-94212（saml-auth 冒充）与 -94220（feishu-auth、dingtalk-auth 会话固定）为 3.17.0 至 3.18.0；-94250（batch-requests 内存耗尽）为 1.3.0 至 3.18.0；-94269（路径规范化导致授权错配）为 2.14.1 至 3.18.0，记录写明 3.19.0 修复；-94276 在 3.19.0 已修。controller 2.2.0 列了三项安全修复，没有 CVE 编号。
- **Kong**：Kong Operator 2.3.4 活跃。**OSS 数据面只到 3.9.x**（3.10 起为企业版镜像；这一结论来自社区讨论，官方未明说，未验证），**3.9 的支持在 2026-12-12 结束**。Kong Operator 搭配 OSS 镜像运行未验证（官方示例用企业版镜像）。3.9.4 未见已知漏洞。
- **coraza-proxy-wasm 0.6.0**：发布已一年多，维护者提示 TinyGo 构建「可能导致内存泄漏与整体性能下降」；内置 CRS 4.14.0；压测不用它，改由 `gateways/coraza/crs430.py` 把与 mxwaf 同一提交的 CRS 4.30.0 写成内联指令（见 README「局限」）。APISIX 只实现了部分 proxy-wasm 接口，请求体检查不可靠（上游有未关的问题）。
- **ghz 0.121.0**：维护稀疏（2024-05 之后只有 2025-12 这一个版本），没有安全公告。`govulncheck -mode binary` 扫发布的 linux-arm64 二进制（Go 1.23.0 构建；grpc v1.56.3、x/net v0.38.0、x/crypto v0.36.0）：**106 条**，标准库与这些依赖都有（如 grpc 的 GO-2026-6061、-6348、-6441、-6443，x/net 的 GO-2026-6860、-6866）。它只作为客户端连我们自己的网关，跑在没有 ServiceAccount 令牌、限了资源的压测 Pod 里，结束即删，不接触生产数据；风险接受为压测工具专用。若要降低，可从源码用新版依赖重编（属于改动第三方代码，未做）。
- **fortio 1.76.0**：活跃，没有发布过安全公告。

- **Istio 1.31.3**: active; 1.31 reaches end of life about 2027-02. The latest bulletin, ISTIO-SECURITY-2026-008, affects up to 1.31.2; 1.31.3 is fixed.
- **Envoy Gateway v1.9.3**: active; v1.9 ends 2027-02-14. v1.9.3 fixes GHSA-8vc2-jrm4-835w, GHSA-47vj-9r25-wv5j and more; only the first page of advisories was read, not each one opened.
- **APISIX 3.19.0**: active. The October 2026 CVEs were each looked up in the CVE records (cveawg.mitre.org), and **none affects 3.19.0**: -78242 affects 3.17.0 and is fixed in 3.18.0; -82806 is 2.3.0 to before 3.7.0; -94212 (saml-auth impersonation) and -94220 (session fixation in feishu-auth and dingtalk-auth) are 3.17.0 to 3.18.0; -94250 (batch-requests memory exhaustion) is 1.3.0 to 3.18.0; -94269 (path normalisation causing an authorisation mismatch) is 2.14.1 to 3.18.0, its record saying 3.19.0 fixes it; -94276 is fixed in 3.19.0. Controller 2.2.0 lists three security fixes without CVE numbers.
- **Kong**: Kong Operator 2.3.4 is active. **The OSS data plane stops at 3.9.x** (3.10 onwards are enterprise images; this comes from community discussions, not an official statement, so it is unverified), and **support for 3.9 ends 2026-12-12**. Running Kong Operator with the OSS image is unverified (the official examples use the enterprise image). No known vulnerability in 3.9.4.
- **coraza-proxy-wasm 0.6.0**: released over a year ago; its maintainers warn that the TinyGo build "might lead to memory leaks and overall performance degradation". It embeds CRS 4.14.0; the benchmark does not use it: `gateways/coraza/crs430.py` hands it CRS 4.30.0, mxwaf's commit, as inline directives (see the README's limitations). APISIX implements only part of the proxy-wasm interface, and request bodies are not reliably inspected (an open upstream issue).
- **ghz 0.121.0**: sparsely maintained (after 2024-05 only this release, 2025-12), no advisory. `govulncheck -mode binary` on the released linux-arm64 binary (built with Go 1.23.0; grpc v1.56.3, x/net v0.38.0, x/crypto v0.36.0): **106**, in the standard library and those dependencies (grpc's GO-2026-6061, -6348, -6441, -6443, x/net's GO-2026-6860, -6866 among them). It only acts as a client of our own gateway, in a load Pod without a ServiceAccount token and with limited resources, removed afterwards, touching no production data; the risk is accepted for a benchmark tool. Rebuilding it from source with newer dependencies would lower it (that changes third-party code; not done).
- **fortio 1.76.0**: active, no security advisory ever published.
