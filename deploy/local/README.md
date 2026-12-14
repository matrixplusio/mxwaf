# 本地端到端测试 / Local end-to-end run

每一节先中文、后英文，内容一致。

Each section is written in Chinese first, then English, with the same content.

---

## 这是什么 / What this is

把真正的网关（上游 Envoy 加 mxwaf 模块）起在本机的 Kubernetes 集群里，旁边放 OWASP 核心规则集自己的测试后端，然后用规则集官方的回归工具 go-ftw 对它发请求。引擎内的回归测试（`crates/engine/tests/crs_regression.rs`）直接调用引擎；这里测的是整条链路：Envoy 怎么解析请求、模块怎么取请求头和请求体、裁决怎么变成响应。

这不是部署模板。只有一个监听器、一条路由、一个 Pod。

It starts the real gateway (upstream Envoy with the mxwaf module) in a local Kubernetes cluster next to the OWASP Core Rule Set's own test backend, and sends it requests with go-ftw, the rule set's official regression tool. The regression test inside the engine (`crates/engine/tests/crs_regression.rs`) calls the engine directly; this one covers the whole path: how Envoy parses a request, how the module reads headers and bodies, how a decision becomes a response.

It is not a deployment template. There is one listener, one route and one pod.

---

## 用法 / Usage

需要 Docker、kubectl，以及一个本地集群，且集群能直接使用本机构建的镜像（Docker Desktop 自带的集群可以）。规则集要先取回：`scripts/fetch-crs.sh`。

Docker, kubectl and a local cluster that can use locally built images are required (the cluster that ships with Docker Desktop can). Fetch the rule set first: `scripts/fetch-crs.sh`.

```sh
deploy/local/e2e.sh build                       # 构建镜像 / build the images
deploy/local/e2e.sh run --show-failures-only    # 跑全部用例 / run every case
deploy/local/e2e.sh run -i '^942100'            # 只跑一条规则的用例 / one rule's cases
deploy/local/e2e.sh log                         # 网关日志 / the gateway's log
deploy/local/e2e.sh down                        # 删除命名空间 / delete the namespace
MXWAF_E2E_ENVOY=envoy.json deploy/local/e2e.sh build   # 换用另一份 Envoy 配置，例如控制面导出的 / start with another Envoy configuration, such as one the control plane exported
```

脚本只操作名为 `docker-desktop` 的集群上下文（用 `MXWAF_E2E_CONTEXT` 改）和 `mxwaf-test` 这一个命名空间，不依赖当前上下文。`run` 的退出码就是 go-ftw 的退出码。

The script only acts on the cluster context named `docker-desktop` (change it with `MXWAF_E2E_CONTEXT`) and on the single namespace `mxwaf-test`; it does not depend on the current context. The exit code of `run` is go-ftw's.

---

## 里面有什么 / What is inside

| 文件 / File | 作用 / Purpose |
|---|---|
| `../Dockerfile` | 网关镜像：Envoy 加模块，自带规则集 / the gateway image: Envoy plus the module, with the rule set |
| `Dockerfile` | 在网关镜像上加标记规则、测试配置与用例 / adds the marker rule, the test configuration and the cases |
| `envoy.yaml` | Envoy 配置与模块的设置 / Envoy configuration and the module's settings |
| `marker.conf` | go-ftw 用来定位日志的标记规则 / the marker rule go-ftw locates log lines with |
| `ftw.yaml`、`overrides.yaml` | go-ftw 的配置与平台差异 / go-ftw settings and platform overrides |
| `e2e.yaml` | 命名空间与 Pod / the namespace and the pod |

Pod 里四个容器共用一个网络：网关、测试后端、跑一次就退出的 go-ftw、把网关日志文件转给 `kubectl logs` 的 tail。go-ftw 靠读网关日志判断哪些规则命中，所以网关与它共享一个日志卷，并且只开一个工作线程、日志立即落盘。

模块的设置与规则集上游自己跑回归时一致（规则集仓库的 `tests/docker-compose.yml`）：只观测不拦截、四级检测全开、响应体检查打开。`signal_log full` 让每个信号单独写一行并带上匹配到的内容，这是 go-ftw 需要的；这些行引用请求原文，不适合生产环境。

The pod's four containers share one network: the gateway, the test backend, go-ftw (which runs once and exits) and a `tail` that hands the gateway's log file to `kubectl logs`. go-ftw decides which rules matched by reading the gateway's log, so the two share a log volume, and the gateway runs one worker and flushes its log at once.

The module's settings are the ones the rule set's upstream uses for its own regression (`tests/docker-compose.yml` in the rule set's repository): observe only, all four paranoia levels, response bodies inspected. `signal_log full` writes one line per signal with what it matched, which go-ftw needs; those lines quote the request and are not meant for production.
