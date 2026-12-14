# 网关压测 / Gateway load test

每一节先中文、后英文，内容一致。

Each section is written in Chinese first, then English, with the same content.

`bench.sh` 在本机 Docker 里起网关和规则集的测试后端，用 `hey` 对同一个网关镜像的两种配置交替各压两轮：`plain.yaml` 只转发，`waf.yaml` 加上 mxwaf 过滤器（拦截模式、1 级检测、整套规则集）。Envoy 4 个工作线程，`hey` 16 个并发连接。只建、只删它自己的容器和网络（名字都以 `mxwaf-bench` 开头）。

`bench.sh` starts the gateway and the rule set's test backend on the local Docker, and loads two configurations of one gateway image with `hey`, alternating, twice each: `plain.yaml` only forwards, `waf.yaml` adds the mxwaf filter (block mode, paranoia level 1, the full rule set). Envoy runs 4 workers, `hey` 16 concurrent connections. It creates and removes only its own containers and network (all named `mxwaf-bench…`).

```sh
deploy/bench/bench.sh            # 15 秒、16 连接 / 15 s, 16 connections
deploy/bench/bench.sh 30s 32
deploy/bench/fetch-coraza.sh     # 加上对照组 / add the comparison
```

`fetch-coraza.sh` 取回 Coraza 的 Envoy 插件 coraza-proxy-wasm 0.6.0（Apache-2.0，SHA-256 钉死），之后 `bench.sh` 多压一种配置 `coraza.yaml`：同一个 Envoy，过滤器换成这个插件，拦截模式，规则集是插件里打包的 CRS 4.14.0（插件在 Wasm 沙箱里读不了外部文件，换不成 4.30.0），响应体不检查。这就是「入口 + Wasm 版 WAF」的做法。

`fetch-coraza.sh` fetches Coraza's Envoy plugin coraza-proxy-wasm 0.6.0 (Apache-2.0, SHA-256 pinned), after which `bench.sh` loads one more configuration, `coraza.yaml`: the same Envoy with that plugin as the filter, block mode, the rule set built into the plugin, CRS 4.14.0 (inside the Wasm sandbox the plugin cannot read outside files, so it cannot be given 4.30.0), response bodies not inspected. This is the "ingress plus a Wasm WAF" setup.

请求带浏览器会带的请求头。不带的话，规则集会把压测工具当成扫描器（数字主机名、没有 `Accept`、GET 带 `Content-Type: text/html`），测到的是拦截而不是检查。每一行都打印状态码分布，压测前先看是不是都是 200。

The requests carry the headers a browser sends. Without them the rule set treats the load tool as a scanner (a numeric Host, no `Accept`, `Content-Type: text/html` on a GET), and what is measured is blocking, not inspection. Every line prints the distribution of status codes; check that it is all 200 before reading the numbers.

## 结果 / Results

2026-10-14，Apple M4 Max，Docker Desktop，一次运行。机器同时在跑别的项目的几十个容器，负载 3 到 7，绝对数只当量级看。mxwaf 是 0.1 之前的版本（`dev` 350ea99），0.1 的默认值改过之后没有用这个脚本重测，带请求体的用例在 0.1 上更慢。

| 请求 | 只转发 每秒 / 中位数 | mxwaf 每秒 / 中位数 |
|---|---|---|
| GET，2 个查询参数 | 14500–14800 / 1.0–1.1 ms | 8400–8900 / 1.6–1.7 ms |
| 表单 POST，20 个字段 × 50 B | 14400 / 1.1 ms | 4400–4800 / 3.7–3.8 ms |
| JSON POST，100 个字段 × 1 KB | 2740–2830 / 6.1–6.2 ms | 420–470 / 34–39 ms |

读法：

- 与只转发相比，mxwaf 在小请求上保留约六成吞吐、中位数多约 0.6 毫秒；带请求体时差距仍大：20 个字段的表单约三分之一，100 KB 的 JSON 约六分之一。
- 16 个并发连接、4 个工作线程，延迟里包含排队。单个请求本身的检查耗时见 `docs/design/engine.md` 第 9a 节。
- 没有测「Istio 入口」本身；这里的「只转发」是同一个 Envoy 不加过滤器，代表入口转发的上限。与其他 WAF 的对照用 `fetch-coraza.sh` 自行压测。

2026-10-14, Apple M4 Max, Docker Desktop, one run. The machine was running a few dozen containers of other projects at the same time (load 3 to 7), so the absolute figures are only an order of magnitude. mxwaf is a version before 0.1 (`dev` 350ea99); it has not been measured again with this script since the 0.1 defaults changed, and the cases with a body are slower on 0.1.

| Request | Forwarding only: per second / median | mxwaf: per second / median |
|---|---|---|
| GET, 2 query arguments | 14500–14800 / 1.0–1.1 ms | 8400–8900 / 1.6–1.7 ms |
| Form POST, 20 fields × 50 B | 14400 / 1.1 ms | 4400–4800 / 3.7–3.8 ms |
| JSON POST, 100 fields × 1 KB | 2740–2830 / 6.1–6.2 ms | 420–470 / 34–39 ms |

How to read it:

- Against forwarding only, mxwaf keeps about six tenths of the throughput on small requests, adding about 0.6 ms to the median; with bodies the gap is still large: about a third for a form of 20 fields, about a sixth for a 100 KB JSON body.
- With 16 concurrent connections over 4 workers, the latency includes queueing. The inspection time of a single request is in section 9a of `docs/design/engine.md`.
- The Istio ingress itself was not measured; "forwarding only" here is the same Envoy without a filter, which stands for the upper bound of ingress forwarding. To compare with another WAF, run the load test yourself with `fetch-coraza.sh`.

## 只供压测的开关 / Load-test-only switches

控制面的环境变量 `MXWAF_BENCH_ONLY`，逗号分隔，默认不设，**只用于压测，不是配置项**：`filters`（监听器上没有路由配了访问规则、CORS、gRPC-Web 时不挂这三个过滤器）、`request-id`（没有 WAF 模块、访问日志、链路追踪的监听器上 Envoy 不生成请求 ID）、`waf`（Gateway 的所有路由都只是关闭、没有请求体上限、没有「无可用策略」、没有人机验证时不挂 WAF 模块；这时关闭路由的放行不再计数）。每项只在不会少执行任何路由配置的监听器上生效；写错的值让网关配置构建失败。打开后过滤器链跟着路由变：第一次加上这些功能会改监听器、排空连接，**排空期间旧连接上新加的访问规则或 WAF 不生效**，压测期间不要改路由。

`MXWAF_BENCH_ONLY` on the control plane, comma-separated and unset by default, **is for load tests only, not a setting**: `filters` (no RBAC, CORS or gRPC-Web filter on a listener none of whose routes configures them), `request-id` (Envoy generates no request id on a listener without the WAF module, access logs or tracing), `waf` (no WAF module on a Gateway whose routes are all simply off, with no body limit, no missing policy and no challenge; passes on routes that are off are then not counted). Each applies only to a listener where no route's configuration goes unenforced; a misspelt value makes the gateway's configuration fail to build. With it on the filter chain follows the routes: adding the first such feature changes the listener and drains its connections, and **during the drain, access rules or WAF just added are not enforced on the old connections**, so do not change routes during a run.

## 检测评测工具 / Detection evaluation tool

`cmp/semantic-eval/` 直接调用引擎（不经 Envoy），对每条请求给出三个裁决：规则单独、语义层单独（`parse-only.conf` 只留选请求体解析器的规则）、拦截模式下的最终裁决（CRS 加 `deploy/crs/mxwaf-defaults.conf`，PL1、阈值 5、检查 1 MiB，语义层拦截）。输入每行一条请求（方法、目标、请求体、头，均为十六进制），输出每行一条结果，位置以十六进制记录，从不记录取值。它不在工作区内，产品构建不包含它。用法见 `src/main.rs` 文件头；样本集需自行准备，并核对其许可证。

`cmp/semantic-eval/` calls the engine directly (no Envoy) and gives three verdicts per request: the rules alone, the semantic layer alone (`parse-only.conf` keeps only the rules that pick a body parser), and the final verdict in blocking mode (CRS plus `deploy/crs/mxwaf-defaults.conf`, PL1, threshold 5, 1 MiB inspected, semantic layer blocking). Input is one request per line (method, target, body and headers, all hex); output is one line per request, with locations in hex and never a value. It is outside the workspace and not part of the product build. Usage is at the top of `src/main.rs`; bring your own samples and check their licences.
