# 快速上手 / Quick start

每一节先中文、后英文，内容一致。

Each section is written in Chinese first, then English, with the same content.

---

## 1. 前置条件 / Prerequisites

- Kubernetes 1.30 以上，已装 Gateway API 的标准 CRD（v1.1 以上，含 GRPCRoute；只有 HTTPRoute 也能用，GRPCRoute 不服务）。TLS 透传、TCP 与到后端的 TLS 要 v1.6.3 标准通道的 `tlsroutes`、`tcproutes`、`backendtlspolicies`（只认 `v1`；缺了对应功能不服务；BackendTLSPolicy 只有非 `v1` 版本时控制面拒绝启动；后装或删掉 CRD 后一分钟内控制面自行退出重启，按新的资源运行）；建议直接装 v1.6.3 标准通道全套（`kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.3/standard-install.yaml`）。chart 不带这些 CRD，集群里往往已经有了。
- Helm 3.12 以上（Helm 4 也可以）。NetworkPolicy 需要 CNI 支持才生效。
- 控制面与网关镜像（`mxwaf-controlplane`、`mxwaf-gateway`），生产中按摘要引用。
- cert-manager，以及一个给 xDS 双向 TLS 用的、只在集群内用的 CA（见第 2 节）。**对外的域名证书不适合**。控制面给每个 Gateway 的代理各签一张客户端证书，所以 cert-manager 是必需的。

- Kubernetes 1.30 or later, with the standard Gateway API CRDs installed (v1.1 or later, with GRPCRoute; HTTPRoute alone works, and GRPCRoutes are then not served). TLS passthrough, TCP and TLS to backends need `tlsroutes`, `tcproutes` and `backendtlspolicies` of the v1.6.3 standard channel (`v1` only; without them those features are not served; with BackendTLSPolicy installed in another version alone the control plane refuses to start; after a CRD is installed or removed, the control plane exits within a minute and restarts with the new set); installing the whole v1.6.3 standard channel is simplest (`kubectl apply --server-side -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.3/standard-install.yaml`). The chart does not ship them; clusters often have them already.
- Helm 3.12 or later (Helm 4 works). NetworkPolicies take effect only with a CNI that enforces them.
- The control-plane and gateway images (`mxwaf-controlplane`, `mxwaf-gateway`), referenced by digest in production.
- cert-manager, and a CA used inside the cluster only for the mutual TLS of xDS (section 2). **A public domain certificate will not do**. The control plane has a client certificate issued for each Gateway's proxies, so cert-manager is required.

## 2. xDS 证书 / xDS certificates

控制面只把一个 Gateway 的配置发给持有这个 Gateway 证书的代理：证书通用名是 `gw-<命名空间/名字的哈希>`，代理声称的「命名空间.名字」算出的哈希要与它一致；通用名直接写「命名空间.名字」的旧证书也接受。代理由控制面为每个 Gateway 自动创建（见 `docs/design/provisioning.md`），它们的客户端证书由 cert-manager 从你给的 Issuer 签发。下面以安装在命名空间 `mxwaf`、release 名 `mxwaf` 为例。

The control plane gives a proxy the configuration of the one Gateway whose certificate it holds: the common name is `gw-<hash of namespace/name>`, and the namespace.name the proxy claims must hash to it; a former certificate whose common name is that namespace.name is accepted too. The control plane makes each Gateway's proxies itself (see `docs/design/provisioning.md`), and cert-manager issues their client certificates from the Issuer you give. The example below installs into namespace `mxwaf` with release name `mxwaf`.

**这套 CA 只能给 MXWAF 自己用**：网关的客户端证书，以及控制面和挑战服务的服务端证书（只带 server auth 用途）。控制面把它签出的任何**客户端**证书都当作通用名写的、或通用名哈希对应的那个 Gateway；同一个 CA 还给别的东西签客户端证书，拿到证书的人就能读到任意 Gateway 的配置（包括它引用的证书私钥）。只带 server auth 用途、或没写用途的证书都冒充不了网关：控制面只认 EKU 里明写 client auth 的证书（有测试）。

**This CA must sign nothing but MXWAF's own certificates**: the gateways' client certificates, and the control plane's and challenge service's server certificates (with the server-auth usage only). The control plane takes any **client** certificate it signs as the Gateway its common name spells, or whose hash it is; a CA that signs other client certificates lets whoever holds one of them read any Gateway's configuration, the private keys of the certificates it refers to included. A certificate with the server-auth usage only, or without usages, cannot pass for a gateway: the control plane accepts only certificates whose extended key usage says client auth (tested).

准备一个命名空间级、专用 CA 的 Issuer（ClusterIssuer 会被拒绝），在 values 里写 `xds.certManager.enabled: true` 与 `issuerRef`，并限制谁能在这个命名空间里创建 Certificate：能在这里建 Certificate 的人就能冒充任意 Gateway。

Provide a namespaced Issuer of a dedicated CA (a ClusterIssuer is refused), set `xds.certManager.enabled: true` and `issuerRef` in the values, and restrict who may create Certificates in that namespace: whoever can create one there can pass for any Gateway.

```sh
# CA 的私钥只放在本机安全的位置，不进仓库 / keep the CA key somewhere safe, never in a repository
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -subj "/CN=mxwaf-xds-ca" -keyout ca.key -out ca.crt
kubectl create namespace mxwaf
kubectl -n mxwaf create secret tls mxwaf-xds-ca --cert=ca.crt --key=ca.key
kubectl -n mxwaf apply -f - <<'YAML'
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: { name: mxwaf-xds-ca }
spec:
  ca: { secretName: mxwaf-xds-ca }
YAML
```

**续期不用重启**：Secret 更新后，控制面在距上次检查满 10 秒后的下一次握手用上新证书与新 CA；代理监视证书目录，Kubernetes 替换它时重新读取（在 Envoy 1.39.4 上实测过两侧）。已经建立的 xDS 连接不受影响。新文件读不进来或不配套时，控制面继续用原来的并记一条错误日志；代理拒绝这次更新、沿用原来的（Envoy 的 SDS 行为，未单独实测）。`ca.crt` 由 cert-manager 写，所以换 CA 会有一次短暂的 xDS 断连（代理期间沿用已有配置）。**因 CA 泄露而换 CA 时**，换掉之后还要重启控制面：已经建立的连接不会因为 CA 换了而断开，会继续收到配置，其中包括 Gateway 监听器的证书私钥。

**Renewal needs no restart**: once the Secrets are updated, the control plane uses the new certificate and CA at its first handshake 10 seconds or more after its last check; the proxies watch their certificate directory and read it again when Kubernetes replaces it (both sides tested on Envoy 1.39.4). Established xDS connections are not affected. When the new files cannot be read or do not belong together, the control plane keeps the ones in use and logs an error; the proxies reject the update and keep theirs (Envoy's SDS behaviour, not separately tested). `ca.crt` is written by cert-manager, so changing the CA means a short xDS disconnection (the proxies keep their configuration meanwhile). **When the CA is changed because it leaked**, also restart the control plane afterwards: established connections are not cut by a CA change and keep receiving configuration, the private keys of the Gateway's listener certificates included.

控制面与挑战服务只认 EKU 里明写 clientAuth 的网关证书。服务端证书不能用通配符名字。服务端证书写进 `<release>-xds-server`（`xds.serverSecret` 可改名）；每个 Gateway 的客户端证书写进 `<代理名>-xds`，Gateway 删除后这个 Secret 留在命名空间里（cert-manager 不删，控制面也没有删 Secret 的权限），由运维删除：`kubectl -n mxwaf get secret -l app.kubernetes.io/managed-by=mxwaf-controlplane`，指标 `mxwaf_controlplane_orphaned_secrets` 计数。

The control plane and the challenge service accept gateway certificates only with clientAuth in their extended key usage. Server certificates must not use wildcard names. The server certificate goes to `<release>-xds-server` (renamed with `xds.serverSecret`); each Gateway's client certificate to `<proxy name>-xds`, a Secret that stays in the namespace once the Gateway is gone (cert-manager does not delete it, and the control plane may not delete Secrets), for an operator to delete: `kubectl -n mxwaf get secret -l app.kubernetes.io/managed-by=mxwaf-controlplane`; the metric `mxwaf_controlplane_orphaned_secrets` counts them.

## 3. 安装 / Install

**0.1 不发布预构建镜像，要自己构建并推送到你的镜像仓库。** values 的默认镜像名（`mxwaf-controlplane`、`mxwaf-gateway`）不带仓库前缀，直接装会拉不下来。先构建两个镜像、推到你的仓库，再在下面的 values 里按仓库地址（生产用摘要）引用。网关镜像自带规则集，构建前先 `scripts/fetch-crs.sh`。把 `REGISTRY` 换成你自己的仓库（这里用占位，不是真实地址）：

**0.1 ships no prebuilt images; build them yourself and push to your own registry.** The default image names in the values (`mxwaf-controlplane`, `mxwaf-gateway`) carry no registry prefix, so a plain install cannot pull them. Build the two images, push them to your registry, and refer to them by that address (by digest in production) in the values below. The gateway image carries the rule set, so run `scripts/fetch-crs.sh` first. Replace `REGISTRY` with your own registry (a placeholder here, not a real address):

```sh
REGISTRY=registry.example.com/mxwaf
VERSION=$(cat VERSION)

scripts/fetch-crs.sh
# 网关镜像（上游 Envoy + WAF 模块 + 规则集）/ gateway image (upstream Envoy + WAF module + rule set)
docker build -f deploy/Dockerfile --target gateway \
  --build-context crs=third_party/coreruleset \
  --build-arg VERSION="$VERSION" -t "$REGISTRY/mxwaf-gateway:$VERSION" .
# 控制面镜像（构建目录是 controlplane/）/ control-plane image (build context is controlplane/)
docker build -f controlplane/Dockerfile --build-context repo=. \
  --build-arg VERSION="$VERSION" -t "$REGISTRY/mxwaf-controlplane:$VERSION" controlplane

docker push "$REGISTRY/mxwaf-gateway:$VERSION"
docker push "$REGISTRY/mxwaf-controlplane:$VERSION"
```

把自己环境的值写在本地的 values 文件里（例如 `values.local.yaml`），不要提交：

Keep your environment's values in a local file (`values.local.yaml`, say), not in a repository:

```yaml
images:
  controlplane: registry.example.com/mxwaf-controlplane@sha256:...
  gateway: registry.example.com/mxwaf-gateway@sha256:...
xds:
  certManager:
    enabled: true
    issuerRef: { kind: Issuer, name: mxwaf-xds-ca }
```

```sh
helm install mxwaf deploy/helm/mxwaf -n mxwaf -f values.local.yaml
```

chart 只装控制面。每建一个本 GatewayClass 的 Gateway，控制面就在 `mxwaf` 命名空间里为它建一套代理（Deployment、Service、客户端证书、PDB），Service 的端口取自 Gateway 被接受的监听器。代理的参数（副本数、资源、Service 类型等）在 values 的 `gateway.*` 下，对所有 Gateway 一样。

The chart installs the control plane only. For each Gateway of this GatewayClass, the control plane makes a set of proxies in namespace `mxwaf` (a Deployment, a Service, a client certificate, a PDB); the Service's ports are those of the Gateway's accepted listeners. The proxies' parameters (replicas, resources, Service type and so on) are under `gateway.*` in the values, the same for every Gateway.

## 4. 建 Gateway 与路由 / Gateway and route

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: { name: edge, namespace: infra }
spec:
  gatewayClassName: mxwaf
  listeners:
    - name: http
      port: 80
      protocol: HTTP
      allowedRoutes: { namespaces: { from: All } }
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

HTTPS 监听器引用已有的证书 Secret 即可（`listeners[].tls.certificateRefs`），见 `docs/design/controlplane.md` 第 14 节。

An HTTPS listener refers to an existing certificate Secret (`listeners[].tls.certificateRefs`); see section 14 of `docs/design/controlplane.md`.

## 5. 打开拦截 / Turn blocking on

出厂默认是「观察 + 均衡」：检查并记录，但不拦截。在 Gateway 上挂一条策略改成拦截（策略要和 Gateway 在同一个命名空间）：

The factory default is observe and balanced: requests are inspected and recorded, not blocked. Attach a policy to the Gateway to block (the policy lives in the Gateway's namespace):

```yaml
apiVersion: mxwaf.matrixplus.io/v1alpha1
kind: WAFPolicy
metadata: { name: system, namespace: infra }
spec:
  targetRef: { group: gateway.networking.k8s.io, kind: Gateway, name: edge }
  mode: Block
```

## 5a. 按接口定义校验（可选）/ Checking against an interface definition (optional)

上下文层按 OpenAPI 3.0 / 3.1 定义（JSON）校验请求。定义由平台提供：放进**网关代理所在命名空间**（本 release 的命名空间）里一个 `immutable` 的 ConfigMap，加上注解 `mxwaf.matrixplus.io/openapi-for: <Gateway 命名空间>/<Gateway 名>`（多个用逗号分隔），列进 values，再在策略里引用。控制面把它挂进注解里写的那些 Gateway 的代理。改定义时建一个新名字的 ConfigMap 并改列表（这些代理会滚动）。

The context layer checks requests against an OpenAPI 3.0 or 3.1 definition (JSON). Definitions are the platform's: put one in an `immutable` ConfigMap in **the proxies' namespace** (this release's), annotated `mxwaf.matrixplus.io/openapi-for: <Gateway namespace>/<Gateway name>` (several comma separated), list it in the values, and name it in a policy. The control plane mounts it into the proxies of the Gateways the annotation names. To change it, create a ConfigMap under a new name and change the list (those proxies roll).

```sh
kubectl -n mxwaf create configmap shop-api-v1 --from-file=shop.json=./shop-openapi.json \
  --dry-run=client -o yaml \
  | yq '.immutable = true | .metadata.annotations."mxwaf.matrixplus.io/openapi-for" = "infra/edge"' \
  | kubectl apply -f -
```

```yaml
# values.local.yaml
gateway:
  openapi:
    configMaps: [shop-api-v1]
```

```yaml
apiVersion: mxwaf.matrixplus.io/v1alpha1
kind: WAFPolicy
metadata: { name: shop-api, namespace: shop }
spec:
  targetRef: { group: gateway.networking.k8s.io, kind: HTTPRoute, name: shop }
  context:
    mode: Record          # 先观察误报，再改 Block / watch false positives first, then Block
    definition: { configMap: shop-api-v1, key: shop.json, base: /api }
```

`context.mode: Block` 只在策略本身的 `mode` 是 `Block` 时才拦；观察模式下上下文层同样只记录。

定义编译不过时网关会拒收整个监听器的配置（Gateway 的 `Programmed` 变成 `False` 并写明原因），控制面下发前只做最小预检，所以先在测试环境试（`Record` 同样要编译定义）。

`context.mode: Block` blocks only when the policy's own `mode` is `Block`; in observe mode the context layer only records too.

A definition that does not compile makes the gateway refuse the whole listener configuration (the Gateway's `Programmed` turns `False`, saying why), and the control plane checks only the basics before delivering, so try it in a test environment first (`Record` compiles the definition too).

## 6. 验证 / Check

```sh
kubectl -n infra get gateway edge          # Programmed=True, ADDRESS
kubectl -n shop get httproute shop -o yaml # Accepted=True, ResolvedRefs=True
ADDR=$(kubectl -n infra get gateway edge -o jsonpath='{.status.addresses[0].value}')
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: shop.example.com' -A 'Mozilla/5.0' -H 'Accept: */*' "http://$ADDR/"
# 200
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: shop.example.com' -A 'Mozilla/5.0' -H 'Accept: */*' \
  "http://$ADDR/?q=1%27%20union%20select%20password%20from%20users--"
# 403（第 5 节的策略生效后 / once the policy of section 5 is in effect）
```

第二个请求在观察模式下是 200，只记录；第 5 节的策略生效后才是 403。按路由或命名空间调整，同样用 WAFPolicy（`docs/design/controlplane.md`）。

In observe mode the second request gets 200 and is only recorded; it is 403 once the policy of section 5 is in effect. Per-route or per-namespace settings are WAFPolicies too (`docs/design/controlplane.md`).

## 7. 卸载 / Uninstall

**先删掉本 GatewayClass 的所有 Gateway，等它们的代理被回收，再卸载 chart。** 代理由控制面建、由控制面删；先卸 chart 的话控制面没了，代理（Deployment、Service、证书等）会留下并按最后一份配置继续转发，没有人再更新它们。

**Delete every Gateway of this GatewayClass first, wait for their proxies to go, then uninstall the chart.** The control plane makes and removes the proxies; uninstall the chart first and, with the control plane gone, the proxies (Deployment, Service, certificate and so on) stay and keep forwarding on their last configuration, with nothing to update them.

```sh
kubectl get gateway -A -o jsonpath='{range .items[?(@.spec.gatewayClassName=="mxwaf")]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}'
# 逐个删除上面列出的 Gateway / delete each Gateway listed above, e.g.:
kubectl -n infra delete gateway edge
kubectl -n mxwaf get deploy,svc,pdb,certificate,networkpolicy,hpa -l app.kubernetes.io/managed-by=mxwaf-controlplane   # 等到为空 / wait until empty
helm uninstall mxwaf -n mxwaf
# CRD 不随 chart 删除，以免连带删掉所有策略；确定不要了再删：
# CRDs stay, so that uninstalling does not delete every policy with them; remove them deliberately:
kubectl delete crd wafpolicies.mxwaf.matrixplus.io accesspolicies.mxwaf.matrixplus.io \
  authpolicies.mxwaf.matrixplus.io backendpolicies.mxwaf.matrixplus.io \
  ipgroups.mxwaf.matrixplus.io
```

卸载后命名空间里还留着这些，重装时接着用；确定不要了再删：内置 PostgreSQL 的数据卷（PVC）与它的口令 `<release>-eventstore-db`，首个管理员的 `<release>-controlplane-ui-admin`，两步验证钥匙 `<release>-controlplane-totp-key`（删了它，开过两步验证的账号都要重置），登录规则 `<release>-controlplane-login-security`（ConfigMap），界面状态 `<release>-controlplane-ui-state`（ConfigMap），流量统计的 `<release>-controlplane-traffic-key`，人机验证的 `<release>-challenge-keys` 与 `<release>-challenge-tls`（开了人机验证时），控制面选主用的 Lease `mxwaf-controlplane`（名字固定，不随 release），各 Gateway 的 `<代理名>-xds`（第 2 节），cert-manager 为 chart 签发的 `<release>-xds-server`、`<release>-eventstore-tls`、`<release>-eventstore-pg-tls`（证书对象随 chart 删除，cert-manager 默认不删它写的 Secret），以及你自己建的 CA、Issuer 与证书。GatewayClass 也保留（第 8 节）。

These stay in the namespace after an uninstall, and a reinstall picks them up; delete them deliberately: the bundled PostgreSQL's volume (PVC) and its passwords `<release>-eventstore-db`, the first administrator's `<release>-controlplane-ui-admin`, the two-step verification key `<release>-controlplane-totp-key` (deleted, every account using two-step verification needs a reset), the sign-in rules `<release>-controlplane-login-security` (a ConfigMap), the UI state `<release>-controlplane-ui-state` (a ConfigMap), the traffic statistics' `<release>-controlplane-traffic-key`, the challenge's `<release>-challenge-keys` and `<release>-challenge-tls` (with the challenge on), the control plane's leader-election Lease `mxwaf-controlplane` (a fixed name, whatever the release), each Gateway's `<proxy name>-xds` (section 2), the `<release>-xds-server`, `<release>-eventstore-tls` and `<release>-eventstore-pg-tls` cert-manager issued for the chart (the Certificates go with the chart; cert-manager does not delete the Secrets it wrote by default), and the CA, Issuer and certificates you made. The GatewayClass stays too (section 8).

升级时 Helm 不更新 `crds/` 里的 CRD，要先自己应用，否则新字段会被 API server 当作未知字段丢掉：

Helm does not upgrade the CRDs in `crds/`; apply them first, or the API server drops new fields as unknown:

```sh
kubectl apply --server-side --force-conflicts -f deploy/helm/mxwaf/crds/
helm upgrade mxwaf deploy/helm/mxwaf -n mxwaf -f values.local.yaml
```

## 8. 现在的限制 / Current limits

- 一个控制面服务这个 GatewayClass 下的所有 Gateway，并为每个 Gateway 建代理，所以只装一次。只装网关的 release（`controlplane.enabled: false`）不再支持。最多为 `controlplane.maxGateways`（默认 32）个 Gateway 建代理，按第一次被接纳的时间先到先得，已在服务的不会被挤掉；其余的不建代理也不生成配置，`Accepted=False`，原因 `OverQuota`；一个命名空间最多 `controlplane.maxGatewaysPerNamespace`（默认 4）个。
- 代理以非 root 身份直接监听监听器的端口，靠 Pod 的 sysctl `net.ipv4.ip_unprivileged_port_start=0` 绑定 1024 以下的端口。禁止这个 sysctl 的集群上，代理 Pod 起不来。开启时的 `gateway.metrics.port` 和 `gateway.events.kafka.metricsPort` 是代理自己的，监听器不能用（监听器状态 `PortUnavailable`）。
- GatewayClass 卸载时保留（其他 release 还在用），不要了再手动删。
- 一个集群只支持一个控制面。装了第二个（比如两个 release 都开着控制面）时，GatewayClass 的状态里条件 `mxwaf.matrixplus.io/SingleControlPlane` 变成 False，写明两个控制面所在的命名空间，两边各记一条错误日志，但都继续服务；这时路由与策略的状态会被两边互相覆盖，删掉其中一个即可。告警不写进 Gateway 和路由的状态：两边写得不一样，会互相覆盖个不停。在别的控制面停掉约 3 分钟后，告警自动消失。多于两个时只报出其中一个。
- 控制面的 ClusterRole 能读全集群的 Secret（RBAC 不能按 Secret 类型限制；控制面只缓存 TLS 类型的）。
- 控制面默认一个副本。多副本时重连的代理可能退回较旧的配置（包括较弱的 WAF 模式），`controlplane.replicas` 大于 1 时安装提示会警告（见 `docs/known-limits.md`）。
- 代理内存按容器内存上限分配：连接数默认由它推导（`gateway.maxConnections: 0`），检查中留住的请求体受模块内存上限（默认十分之一）约束，用尽时请求放行并记录。上限是全局的，不按来源：少数来源可以占满连接与检查名额，让其他人的请求不经检查放行。**0.1 请在网关前按来源限制并发连接**。HTTP/2 一个连接承载多个流，内存保护（`gateway.memoryGuard`）是最后的兜底。
- 本指南只覆盖 Kubernetes（Helm）。非容器环境的文件配置在 0.1 为实验性、未验证（没有虚机上的 Envoy 安装说明与示例，界面与事件存储也不随它提供），勿用于生产。
- 0.1 是预览版，不推荐用作生产环境的防护；其余限制见 `docs/known-limits.md`。

- One control plane serves every Gateway of the class and makes each one's proxies, so install it once. Releases with a gateway alone (`controlplane.enabled: false`) are no longer supported. At most `controlplane.maxGateways` (32 by default) Gateways get proxies, by when each was first admitted (one being served is never pushed out); the others get neither proxies nor configuration, `Accepted=False` with reason `OverQuota`; one namespace has at most `controlplane.maxGatewaysPerNamespace` (4 by default).
- The proxies run as non-root and listen on the listeners' own ports, binding those below 1024 through the pod sysctl `net.ipv4.ip_unprivileged_port_start=0`. On a cluster that forbids this sysctl the proxy pods do not start. When on, `gateway.metrics.port` and `gateway.events.kafka.metricsPort` are the proxies' own and refused to listeners (listener status `PortUnavailable`).
- The GatewayClass is kept on uninstall (other releases use it); remove it by hand when it is no longer wanted.
- One control plane per cluster is supported. With a second one (two releases with the control plane enabled, say), the GatewayClass's condition `mxwaf.matrixplus.io/SingleControlPlane` turns False naming the namespaces of both, each logs an error once, and both keep serving; route and policy status are then overwritten by both in turn. Remove one. The warning is kept out of Gateway and route status: written differently by the two, it would be rewritten without end. It clears about 3 minutes after the other control plane stops. With more than two, one other is named.
- The control plane's ClusterRole reads Secrets cluster-wide (RBAC cannot narrow by Secret type; the control plane caches TLS ones only).
- The control plane runs one replica by default. With several, a reconnecting proxy can go back to older configuration (a weaker WAF mode included); installing with `controlplane.replicas` above 1 warns of it (see `docs/known-limits.md`).
- The proxy's memory is shared out by the container's memory limit: the connection limit is derived from it by default (`gateway.maxConnections: 0`), and request bodies held for inspection are bounded by the module's memory ceiling (a tenth by default), past which requests pass and are recorded. These limits are global, not per source: a few sources can take the connections and the inspection room, letting others' requests through uninspected. **For 0.1, limit concurrent connections per source in front of the gateway.** An HTTP/2 connection carries several streams; the memory guard (`gateway.memoryGuard`) is the last backstop.
- This guide covers Kubernetes (Helm) only. The file-based configuration for non-container environments is experimental and unverified in 0.1 (there is no Envoy-on-a-VM install guide or example, and the UI and event store do not come with it); not for production.
- 0.1 is a preview and is not recommended for protecting production; the other limits are in `docs/known-limits.md`.

## 9. 事件存储与界面 / Event store and UI

事件存储与管理接口、界面默认都关。事件存储把安全事件（拦截、命中但只记录、判断不了而放行）存进 PostgreSQL，默认保留 7 天，过期即删；普通请求只计数。要全量或更长保留，把事件发到 Kafka（`gateway.events.kafka`），接到自己的存储。

The event store, the management API and the UI are all off by default. The event store keeps security events (blocked, found but only recorded, passed unjudged) in PostgreSQL, 7 days by default, deleted once past; ordinary requests are only counted. For every event, or for longer, send events to Kafka (`gateway.events.kafka`) and on to a store of your own.

```yaml
# values.local.yaml（在第 3 节的基础上 / on top of section 3）
eventStore:
  enabled: true
  retention: 168h            # 1h–8760h
  # 证书由 xds.certManager 的 Issuer 签发；也可以给自己的 / issued from xds.certManager's Issuer, or give your own:
  # tls: { secretName: mxwaf-eventstore-tls }
  postgres:
    # tlsSecret: mxwaf-eventstore-pg-tls
    storage: 20Gi
  # 外接数据库 / an external database:
  # external: { secretName: my-eventstore-dsn }
gateway:
  events:
    store: { enabled: true }
controlplane:
  events: { sidecar: true }  # 网关的事件 sidecar 要它 / the gateways' events sidecar needs it
  api:
    enabled: true
    certSecret: mxwaf-api-tls
    ui: { enabled: true }
```

两份 TLS 证书分别给名字 `<release>-eventstore.<命名空间>.svc` 和 `<release>-eventstore-pg.<命名空间>.svc`，由 xDS 的 CA 签发（每个 Gateway 的代理用自己的客户端证书向事件存储证明身份）。外接数据库的 Secret 里放 `writer-dsn` 与 `reader-dsn`，都要 `sslmode=verify-full`。各项的含义与默认值见 `deploy/helm/mxwaf/values.yaml` 的注释和 `docs/design/events.md`。

The two TLS certificates are for the names `<release>-eventstore.<namespace>.svc` and `<release>-eventstore-pg.<namespace>.svc`, issued by the xDS CA (each Gateway's proxies prove who they are to the event store with their own client certificate). An external database's Secret holds `writer-dsn` and `reader-dsn`, both with `sslmode=verify-full`. What each value means, and its default, is in the comments of `deploy/helm/mxwaf/values.yaml` and in `docs/design/events.md`.

界面在管理接口的端口上，用账号密码登录（见 `docs/design/ui-accounts.md`）。首个管理员是 `admin`，初始口令在 Secret `<release>-controlplane-ui-admin` 的 `password` 里，首次登录必须改。开界面必须开事件存储：账号存在它的 PostgreSQL 里。账号只能看自己被授权的命名空间。命令行和自动化照旧用 Kubernetes 令牌（`Authorization: Bearer`）调管理接口。

The UI is on the management API's port and is signed into with accounts (see `docs/design/ui-accounts.md`). The first administrator is `admin`, with the initial password in the Secret `<release>-controlplane-ui-admin` under `password`, to be changed at the first sign-in. The UI needs the event store: accounts are kept in its PostgreSQL. An account sees only the namespaces it is given. The command line and automation call the management API with Kubernetes tokens (`Authorization: Bearer`) as before.

```sh
kubectl -n mxwaf get secret mxwaf-controlplane-ui-admin -o jsonpath='{.data.password}' | base64 -d
kubectl -n mxwaf port-forward svc/mxwaf-controlplane 9443:9443
# 浏览器打开 https://localhost:9443/ ，用 admin 登录 / open https://localhost:9443/ and sign in as admin
```

**访问方式决定登录限流怎么算。** 登录失败按来源地址计数、锁定。直连 Service 或 `port-forward` 时来源就是对端地址（`port-forward` 下所有人共用一个，只适合一个人用）。**经 Ingress、负载均衡或其他反向代理访问时，必须把代理的地址段配进 `controlplane.api.trustedProxies`**：否则所有人的来源都是代理，共用一份限流，任何人连错 10 次就把所有人对那个账号锁 15 分钟。配了以后只信这些代理在 `X-Forwarded-For` 最右边加的那一项。**只填代理自己的地址，不要填 Pod 网段或任何含客户端的网段**：可信网段里的每个地址都能随意冒充来源。管理员被锁或忘了口令：`kubectl -n mxwaf exec deploy/mxwaf-controlplane -- mxwaf-controlplane accounts unlock admin`（或 `accounts reset-password admin`，新口令从标准输入读）。

**How the UI is reached decides how sign-in limits count.** Failed sign-ins are counted, and locked, by source address. Reaching the Service directly or through `port-forward`, the source is the peer (with `port-forward` everyone shares one, so it suits one person). **Through an Ingress, a load balancer or another reverse proxy, put the proxies' address ranges in `controlplane.api.trustedProxies`**: otherwise everyone's source is the proxy, all share one limit, and ten wrong passwords from anyone lock everyone out of that account for 15 minutes. With it set, only the last entry of `X-Forwarded-For`, the one those proxies add, is believed. **List the proxies' own addresses only, never the pod network or any range with clients in it**: every address in a trusted range can name any source it likes. An administrator locked out, or without the password: `kubectl -n mxwaf exec deploy/mxwaf-controlplane -- mxwaf-controlplane accounts unlock admin` (or `accounts reset-password admin`, the new password on standard input).

- **关掉事件存储不会删数据**：内置 PostgreSQL 的数据卷（PVC）保留，重新开启会接上旧数据。不要了就手工删除这个 PVC。
- 默认写入预算较紧（所有网关合计约 28 KB/s，算术值，未实测），误报多的流量会超出，超出部分丢弃并计数；达到容量后丢弃新事件并告警，不删旧事件，等保留期腾出空间才恢复。
- 默认推荐先在观察模式下用事件页看误报，再逐个路由改成拦截。

- **Turning the event store off deletes nothing**: the bundled PostgreSQL's volume (PVC) stays, and turning it on again picks up the old data. Delete the PVC by hand when it is no longer wanted.
- The default write budget is tight (about 28 KB/s for all gateways together, arithmetic, not measured); traffic with many false positives goes past it, and what goes past is dropped and counted. At the size limit new events are dropped with an alert, old ones are not deleted, and writing resumes when retention frees room.
- Watch false positives on the events pages in observe mode first, then switch routes to blocking one at a time.
