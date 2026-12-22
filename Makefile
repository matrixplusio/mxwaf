# 统一入口 / Single entry point.
#
#   make hooks     安装 git 钩子 / install the git hooks
#   make test      提交前的完整闸门 / the full gate before a commit is merged
#   make fmt       格式化 / format the code

.PHONY: hooks fmt fmt-check lint unit go-unit leakscan size-check vuln corpus inventory inventory-check chart-check version-check test ui-check eval-check

# 钩子装进 .git/hooks 而不是改 core.hooksPath：改了它会顶掉使用者全局配置的钩子。
# Hooks are linked into .git/hooks instead of setting core.hooksPath, which
# would replace any hooks the user has configured globally.
hooks:
	@d="$$(git rev-parse --git-common-dir)/hooks"; mkdir -p "$$d"; \
	for h in pre-commit pre-push; do ln -sf "$$(pwd)/.githooks/$$h" "$$d/$$h"; done; \
	echo "hooks installed: pre-commit, pre-push"

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

lint:
	cargo clippy --all-targets -- -D warnings

# 测试语料钉在固定提交上；缺失时测试会失败而不是跳过。
# The test corpus is pinned to a commit; tests fail rather than skip when it is missing.
corpus:
	@./scripts/fetch-crs.sh
	@./scripts/fetch-libinjection.sh

unit: corpus
	cargo test

# 控制面的 Go 单测：跨语言契约（如信号分类）在这里，root 闸门不跑它就漏。
# PostgreSQL 测试无 DSN 时自行跳过。-count=1 不吃缓存，才看得到 Rust 改动。
# The control-plane Go unit tests: cross-language contracts (such as signal
# classification) live here, and the root gate missed them before. The
# PostgreSQL tests skip themselves without a DSN. -count=1 defeats the cache
# so a change on the Rust side is actually seen.
go-unit: corpus
	@cd controlplane && go test -count=1 ./...

# 对仓库里所有已跟踪文件做内容扫描。
# Content scan over every tracked file.
leakscan:
	@bash -c '. .githooks/leakscan.sh; \
	  git ls-files | leakscan_paths && \
	  git ls-files -z | xargs -0 awk '"'"'{print FILENAME "\t" $$0}'"'"' | leakscan_lines' \
	  && echo "leakscan: clean"

# 依赖漏洞扫描。没装 cargo-audit 时明确失败，不静默通过。
# Dependency vulnerability scan. Fails loudly when cargo-audit is not installed.
vuln:
	@meta="$$(cargo metadata --format-version 1 --locked)" || { echo "vuln: cargo metadata failed; Cargo.lock out of date?" >&2; exit 1; }; \
	if [ "$$(printf '%s' "$$meta" | grep -o '"source":"registry' | wc -l | tr -d ' ')" = "0" ]; then \
	  echo "vuln: no third-party dependencies"; \
	elif cargo audit --version >/dev/null 2>&1; then cargo audit; \
	else echo "vuln: third-party dependencies present but cargo-audit is not installed" >&2; exit 1; fi

# 控制面内置的规则清单：默认三行规则（镜像里的路径）对应的那份，由 mxwaf-rules 生成。
# 改了 mxwaf-defaults.conf 或升级规则集，要重新生成并提交；闸门检查两者一致。
# The rule inventory built into the control plane: the one for the default
# three rule lines (with their paths in the gateway image), written by
# mxwaf-rules. Regenerate and commit it after changing mxwaf-defaults.conf or
# upgrading the rule set; the gate checks that the two agree.
CRS_DIR ?= third_party/coreruleset
INVENTORY := controlplane/inventory/default.json
# 写到 $(1)。生成器失败、或者路径没有全部换成镜像里的路径，都让目标失败，
# 而不是留下空文件或本机路径。
# Writes $(1). A failing generator, or a path not replaced by the image's,
# fails the target instead of leaving an empty file or a local path behind.
define gen-inventory
mkdir -p target && cargo run -q --release -p mxwaf-rules -- inventory "$(CRS_DIR)/crs-setup.conf.example" deploy/crs/mxwaf-setup.conf "$(CRS_DIR)/rules" deploy/crs/mxwaf-defaults.conf > target/inventory.raw
sed -e 's|"path":"$(CRS_DIR)/crs-setup.conf.example"|"path":"/etc/mxwaf/crs/crs-setup.conf"|' \
    -e 's|"path":"$(CRS_DIR)/rules"|"path":"/etc/mxwaf/crs/rules"|' \
    -e 's|"path":"deploy/crs/mxwaf-setup.conf"|"path":"/etc/mxwaf/crs/mxwaf-setup.conf"|' \
    -e 's|"path":"deploy/crs/mxwaf-defaults.conf"|"path":"/etc/mxwaf/crs/mxwaf-defaults.conf"|' target/inventory.raw > $(1)
test "$$(grep -c '^{"path":"/etc/mxwaf/crs/' $(1))" = 4 && test "$$(grep -c '^{"path":' $(1))" = 4 \
  || { echo "inventory: the source paths were not all replaced by the gateway image's" >&2; rm -f $(1); exit 1; }
endef

inventory: corpus
	$(call gen-inventory,target/inventory.json)
	mv target/inventory.json $(INVENTORY)

inventory-check: corpus
	@$(call gen-inventory,target/inventory-check.json)
	@cmp -s target/inventory-check.json $(INVENTORY) \
	  || { echo "inventory-check: $(INVENTORY) is out of date; run make inventory" >&2; exit 1; }
	@echo "inventory-check: up to date"

# Helm chart 里复制了生成的 CRD 与 ClusterRole（chart 读不到目录外的文件），检查它们没有走样。
# The Helm chart carries copies of the generated CRDs and ClusterRole (a chart
# cannot read files outside its directory); check they have not drifted.
CHART := deploy/helm/mxwaf
# What every installation must set: the Issuer of the proxies' certificates.
CHART_REQUIRED := xds.certManager.enabled=true,xds.certManager.issuerRef.name=ca
STORE_SET := $(CHART_REQUIRED),eventStore.enabled=true,eventStore.postgres.existingSecret=pg,controlplane.events.sidecar=true,gateway.events.store.enabled=true,gateway.metrics.enabled=true
chart-check:
	@mkdir -p target
	@for f in controlplane/config/crd/*.yaml; do cmp -s "$$f" "$(CHART)/crds/$$(basename "$$f")" \
	  || { echo "chart-check: $(CHART)/crds/$$(basename "$$f") differs from $$f" >&2; exit 1; }; done
	@test "$$(ls controlplane/config/crd/*.yaml | wc -l)" = "$$(ls $(CHART)/crds/*.yaml | wc -l)" \
	  || { echo "chart-check: the chart's CRDs are not exactly the generated ones" >&2; exit 1; }
	@cmp -s controlplane/config/rbac/role.yaml $(CHART)/files/role.yaml \
	  || { echo "chart-check: $(CHART)/files/role.yaml differs from the generated ClusterRole" >&2; exit 1; }
	@# The proxy defaults the chart renders must be ones the control plane starts with.
	@helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),gateway.metrics.enabled=true -s templates/gateway.yaml > target/gateway-defaults.yaml \
	  || { echo "chart-check: the proxy defaults do not render" >&2; exit 1; }
	@sed -n '/^  defaults.json: |$$/,/^[^ ]/p' target/gateway-defaults.yaml | sed -e '1d' -e '/^[^ ]/d' -e 's/^    //' > target/gateway-defaults.json
	@cd controlplane && go run ./cmd/mxwaf-controlplane check-gateway-defaults ../target/gateway-defaults.json \
	  || { echo "chart-check: the control plane refuses the proxy defaults the chart renders" >&2; exit 1; }
	@# The same with every operational setting on.
	@helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),gateway.accessLog.enabled=true,gateway.tracing.enabled=true,gateway.tracing.otlp.service=obs/collector:4317,gateway.tracing.otlp.tls.caConfigMap=collector-ca,gateway.compression.enabled=true,gateway.proxyProtocol.enabled=true,gateway.proxyProtocol.trustedProxies[0]=10.0.0.0/8,gateway.autoscaling.enabled=true \
	    --set-json gateway.tracing.samplingPercent=2.5 -s templates/gateway.yaml > target/gateway-defaults-ops.yaml \
	  || { echo "chart-check: the proxy defaults do not render with the operational settings on" >&2; exit 1; }
	@sed -n '/^  defaults.json: |$$/,/^[^ ]/p' target/gateway-defaults-ops.yaml | sed -e '1d' -e '/^[^ ]/d' -e 's/^    //' > target/gateway-defaults-ops.json
	@cd controlplane && go run ./cmd/mxwaf-controlplane check-gateway-defaults ../target/gateway-defaults-ops.json \
	  || { echo "chart-check: the control plane refuses the proxy defaults with the operational settings on" >&2; exit 1; }
	@! helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),gateway.proxyProtocol.enabled=true -s templates/gateway.yaml >/dev/null 2>&1 \
	  || { echo "chart-check: the PROXY protocol renders without trusted proxies" >&2; exit 1; }
	@helm template t $(CHART) --namespace x --set $(CHART_REQUIRED) | grep -q 'resources: \["horizontalpodautoscalers"\]' \
	  || { echo "chart-check: the control plane may not manage HorizontalPodAutoscalers" >&2; exit 1; }
	@# No ConfigMap permission may go beyond the names listed (GatewayClass parameters among them).
	@helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),gatewayClass.parameters.serviceType=ClusterIP,gatewayClass.parameters.replicas=1,gatewayClass.parameterConfigMaps[0]=t-conformance-parameters,gateway.openapi.configMaps[0]=defs,controlplane.api.enabled=true,controlplane.api.certSecret=api,controlplane.api.ui.enabled=true,controlplane.api.ui.adminSecret=admin,controlplane.api.ui.totpKeySecret=totp,eventStore.enabled=true,eventStore.postgres.existingSecret=pg,gateway.tracing.enabled=true,gateway.tracing.otlp.service=obs/collector:4317,gateway.tracing.otlp.tls.caConfigMap=collector-ca,controlplane.auth.oidcAllowedHosts[0]=idp.example.com,challenge.enabled=true > target/rbac.yaml \
	  || { echo "chart-check: the chart does not render with every ConfigMap permission on" >&2; exit 1; }
	@cd controlplane && go build -o ../target/rbaccheck ./tools/rbaccheck
	@target/rbaccheck < target/rbac.yaml \
	  || { echo "chart-check: a ConfigMap permission is not limited by resourceNames" >&2; exit 1; }
	@# The check must bite: names taken away must fail it (exit 1), and nothing to check must too.
	@sed 's/resourceNames:/resourceNamesGone:/' target/rbac.yaml | target/rbaccheck 2>/dev/null; test $$? -eq 1 \
	  || { echo "chart-check: the ConfigMap permission check passes rules without names" >&2; exit 1; }
	@target/rbaccheck < /dev/null 2>/dev/null; test $$? -eq 2 \
	  || { echo "chart-check: the ConfigMap permission check passes empty input" >&2; exit 1; }
	@# No Secret may be written but those named (the control plane's keys); it must bite.
	@sed 's/resources: \["wafpolicies", "accesspolicies", "authpolicies", "ipgroups"\]/resources: ["secrets"]/; s/apiGroups: \["mxwaf.matrixplus.io"\]/apiGroups: [""]/' target/rbac.yaml | target/rbaccheck 2>/dev/null; test $$? -eq 1 \
	  || { echo "chart-check: the Secret write check passes a rule that writes any Secret" >&2; exit 1; }
	@grep -q 'name: t-tracing-ca-reader' target/rbac.yaml && grep -q '"collector-ca"' target/rbac.yaml \
	  || { echo "chart-check: the tracing CA ConfigMap role does not render" >&2; exit 1; }
	@# The pages' look: its one ConfigMap, a Role by that name with no create, the flags and the challenge service's mount.
	@grep -q 'name: t-controlplane-appearance' target/rbac.yaml && grep -q -- '--appearance-configmap=t-controlplane-appearance' target/rbac.yaml \
	  && grep -q -- '--audit-retention=4320h' target/rbac.yaml && grep -q -- '--audit-max-rows=1000000' target/rbac.yaml && grep -q -- '--audit-max-signin-rows=100000' target/rbac.yaml && grep -q -- '--appearance-file=/etc/mxwaf/appearance/appearance.json' target/rbac.yaml \
	  && grep -A3 '"t-controlplane-appearance"\]' target/rbac.yaml | grep -q 'verbs: \["get", "list", "watch", "update", "patch"\]' \
	  || { echo "chart-check: the appearance ConfigMap, its Role, its flags or the challenge mount do not render" >&2; exit 1; }
	@grep -A12 'name: t-controlplane-defaults$$' target/rbac.yaml | grep -q 'helm.sh/resource-policy: keep' \
	  || { echo "chart-check: the defaults ConfigMap is not kept on uninstall and rollback" >&2; exit 1; }
	@grep -q 'name: t-controlplane-defaults' target/rbac.yaml && grep -q -- '--defaults-configmap=t-controlplane-defaults' target/rbac.yaml \
	  && grep -A3 '"t-controlplane-defaults"\]' target/rbac.yaml | grep -q 'verbs: \["get", "list", "watch", "update", "patch"\]' \
	  || { echo "chart-check: the defaults ConfigMap, its Role or its flag do not render" >&2; exit 1; }
	@# The sign-in rules: their ConfigMap, kept, a Role by that name with no create, the flags; the key from the Secret given, never generated in the output.
	@grep -A12 'name: t-controlplane-login-security$$' target/rbac.yaml | grep -q 'helm.sh/resource-policy: keep' \
	  && grep -q -- '--login-security-configmap=t-controlplane-login-security' target/rbac.yaml && grep -q -- '--totp-key-file=/etc/mxwaf/totp/key' target/rbac.yaml \
	  && grep -A3 '"t-controlplane-login-security"\]' target/rbac.yaml | grep -q 'verbs: \["get", "list", "watch", "update", "patch"\]' \
	  && grep -A3 'name: totp-key$$' target/rbac.yaml | grep -q 'secretName: "totp"' && ! grep -q 'name: t-controlplane-totp-key' target/rbac.yaml \
	  || { echo "chart-check: the sign-in rules' ConfigMap, its Role, its flags or the key's mount do not render" >&2; exit 1; }
	@! helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),controlplane.api.enabled=true,controlplane.api.certSecret=api,controlplane.api.ui.enabled=true,controlplane.api.ui.adminSecret=admin,eventStore.enabled=true,eventStore.postgres.existingSecret=pg -s templates/controlplane.yaml >/dev/null 2>&1 \
	  || { echo "chart-check: the UI renders without a cluster and without controlplane.api.ui.totpKeySecret" >&2; exit 1; }
	@# The API's roles for callers' own tokens: both rendered, nothing by wildcard, no Secrets, no RBAC, and bound to no one.
	@helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),controlplane.api.enabled=true,controlplane.api.certSecret=api --show-only templates/api-roles.yaml > target/api-roles.yaml
	@[ "$$(grep -c '^  name: t-controlplane-api-' target/api-roles.yaml)" = 2 ] \
	  && ! grep -E '^ *(- )?(apiGroups|resources|verbs):' target/api-roles.yaml | grep -qE '\*|secrets|rbac|serviceaccounts|escalate|bind|impersonate' \
	  && ! grep -A8 'kind: ClusterRoleBinding\|kind: RoleBinding' target/rbac.yaml | grep -q 'name: t-controlplane-api-' \
	  || { echo "chart-check: the API's reader and editor roles do not render as they should (both, unbound, no wildcard, no Secrets, no RBAC)" >&2; exit 1; }
	@# Alerting: its ConfigMap and Secret, a Role by those names with no create, the flags; sending only when enabled.
	@grep -q -- '--alerting-configmap=t-controlplane-alerting' target/rbac.yaml && grep -q -- '--alerting-secret=t-controlplane-alerting' target/rbac.yaml \
	  && ! grep -q -- '- --alerting$$' target/rbac.yaml \
	  && grep -A2 'resources: \["secrets"\]' target/rbac.yaml | grep -A1 '"t-controlplane-alerting"\]' | grep -q 'verbs: \["get", "list", "watch", "update", "patch"\]' \
	  || { echo "chart-check: the alerting ConfigMap, Secret, Role or flags do not render" >&2; exit 1; }
	@helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),alerting.enabled=true,alerting.allowedHosts[0]=open.feishu.cn,alerting.allowedHosts[1]=smtp.example.com:465 -s templates/controlplane.yaml \
	  | grep -q -- '"--alerting-allowed-hosts=open.feishu.cn,smtp.example.com:465"' \
	  || { echo "chart-check: alerting.enabled does not render its flags" >&2; exit 1; }
	@! helm template t $(CHART) --namespace x --set $(CHART_REQUIRED) --set-string alerting.enabled=true -s templates/controlplane.yaml >/dev/null 2>&1 \
	  || { echo "chart-check: alerting.enabled as a string renders" >&2; exit 1; }
	@! helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),gateway.proxyProtocol.enabled=true,gateway.proxyProtocol.trustedProxies[0]=10.0.0.0/8,gateway.service.type=NodePort -s templates/gateway.yaml >/dev/null 2>&1 \
	  || { echo "chart-check: the PROXY protocol renders with a NodePort Service" >&2; exit 1; }
	@grep -q '"t-conformance-parameters"' target/rbac.yaml && grep -q '"t-gatewayclass-parameters"' target/rbac.yaml \
	  || { echo "chart-check: the class parameter ConfigMaps are not in the Role" >&2; exit 1; }
	@# Class error pages land as their own keys; a status the gateway may not dress over is refused.
	@helm template t $(CHART) --namespace x --set $(CHART_REQUIRED) --set-json 'gatewayClass.parameters={"http":{"extraMethods":["PROPFIND"],"http10":true},"errorPages":{"503.html":"<p>x</p>"}}' -s templates/gatewayclass.yaml | grep -q 'errorPage.503.html: "<p>x</p>"' \
	  || { echo "chart-check: the class error pages do not render" >&2; exit 1; }
	@! helm template t $(CHART) --namespace x --set $(CHART_REQUIRED) --set-json 'gatewayClass.parameters={"errorPages":{"403.html":"x"}}' -s templates/gatewayclass.yaml >/dev/null 2>&1 \
	  || { echo "chart-check: an error page for 403 renders" >&2; exit 1; }
	@# BackendTLSPolicy's cluster-wide read of ConfigMaps is rendered only while it is on.
	@grep -q 'name: t-controlplane-backend-tls-ca' target/rbac.yaml && grep -q -- '--backend-tls-policy=true' target/rbac.yaml \
	  || { echo "chart-check: the BackendTLSPolicy CA ConfigMap role or flag does not render" >&2; exit 1; }
	@helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),gateway.backendTLSPolicy=false > target/rbac-off.yaml \
	  || { echo "chart-check: the chart does not render with gateway.backendTLSPolicy=false" >&2; exit 1; }
	@! grep -q 'backend-tls-ca' target/rbac-off.yaml && grep -q -- '--backend-tls-policy=false' target/rbac-off.yaml \
	  || { echo "chart-check: gateway.backendTLSPolicy=false still reads ConfigMaps cluster-wide" >&2; exit 1; }
	@# The wizard's route writes: only with the UI, and never a delete.
	@grep -A1 'resources: \["httproutes"\]' target/rbac.yaml | grep -q 'verbs: \["get", "create", "patch"\]' \
	  || { echo "chart-check: the UI's route writes do not render" >&2; exit 1; }
	@! grep -A1 'resources: \["httproutes"\]' target/rbac-off.yaml | grep -q '"create"' \
	  || { echo "chart-check: route writes render without the UI" >&2; exit 1; }
	@# rbaccheck refuses any rule that may delete HTTPRoutes; it must bite.
	@sed 's/verbs: \["get", "create", "patch"\]/verbs: ["get", "create", "patch", "delete"]/' target/rbac.yaml | target/rbaccheck 2>/dev/null; test $$? -eq 1 \
	  || { echo "chart-check: the route delete check passes a rule that deletes" >&2; exit 1; }
	@helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),alerts.enabled=true,gateway.metrics.enabled=true,controlplane.metrics.enabled=true \
	    --api-versions monitoring.coreos.com/v1/PrometheusRule -s templates/alerts.yaml > target/alerts.yaml \
	  || { echo "chart-check: the alert rules do not render" >&2; exit 1; }
	@for a in MxwafRoutesUninspected MxwafRoutesOverNamespaceQuota MxwafGatewayWAFTotalExceeded MxwafRoutesRefused MxwafEngineErrors MxwafEventsLost MxwafAuditLogTrimmed MxwafAuditLogCopyDropped MxwafAppearanceNotApplied MxwafIPGroupEntriesHigh MxwafQuotaNearLimit MxwafQuotaExceeded; do \
	  grep -q "alert: $$a" target/alerts.yaml || { echo "chart-check: alert $$a does not render" >&2; exit 1; }; done
	@# Object bounds Kubernetes enforces: off by default; the ResourceQuota in the namespaces listed, every kind; the admission policy only where served.
	@! helm template t $(CHART) --namespace x --set $(CHART_REQUIRED) | grep -q 'name: mxwaf-objects\|ipgroup-entries' \
	  || { echo "chart-check: the ResourceQuota or IP group admission policy renders by default" >&2; exit 1; }
	@helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),quota.resourceQuota.enabled=true,quota.resourceQuota.namespaces[0]=shop -s templates/resourcequota.yaml > target/resourcequota.yaml \
	  && grep -q 'count/ipgroups.mxwaf.matrixplus.io: "64"' target/resourcequota.yaml && grep -q 'count/httproutes.gateway.networking.k8s.io: "512"' target/resourcequota.yaml \
	  && test "$$(grep -c '^    count/' target/resourcequota.yaml)" = 13 \
	  || { echo "chart-check: the ResourceQuota does not render every kind" >&2; exit 1; }
	@! helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),quota.resourceQuota.enabled=true -s templates/resourcequota.yaml >/dev/null 2>&1 \
	  || { echo "chart-check: the ResourceQuota renders without namespaces" >&2; exit 1; }
	@! helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),ipGroups.quota.enabled=true >/dev/null 2>&1 \
	  || { echo "chart-check: the old ipGroups.quota renders instead of failing" >&2; exit 1; }
	@! helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),quota.routes=-1 >/dev/null 2>&1 \
	  || { echo "chart-check: a negative quota renders" >&2; exit 1; }
	@helm template t $(CHART) --namespace x --set $(CHART_REQUIRED) -s templates/controlplane.yaml | grep -q -- '--quota-routes=512' \
	  || { echo "chart-check: the processing quotas' flags do not render" >&2; exit 1; }
	@! helm template t $(CHART) --namespace x --set $(CHART_REQUIRED),ipGroups.admission.enabled=true -s templates/ipgroups.yaml >/dev/null 2>&1 \
	  || { echo "chart-check: the IP group admission policy renders without ValidatingAdmissionPolicy" >&2; exit 1; }
	@# promtool checks the expressions where it is installed; this is not required of everyone.
	@if command -v promtool >/dev/null 2>&1; then \
	  sed -n '/^spec:/,$$p' target/alerts.yaml | sed -e '1d' -e 's/^  //' > target/alerts.rules.yaml; \
	  promtool check rules target/alerts.rules.yaml || exit 1; \
	else echo "chart-check: promtool not installed, alert expressions not checked"; fi
	@# The event store with its defaults renders with statistics off and on,
	@# and its volume only grows with them on (a StatefulSet's volume is fixed).
	@for on in false true; do \
	  helm template t $(CHART) --namespace x --set $(STORE_SET),controlplane.traffic.enabled=$$on \
	    -s templates/eventstore.yaml > target/eventstore-$$on.yaml \
	    || { echo "chart-check: the event store does not render with its defaults, traffic $$on" >&2; exit 1; }; done
	@grep -q -- '- -traffic$$' target/eventstore-true.yaml && ! grep -q -- '- -traffic$$' target/eventstore-false.yaml \
	  || { echo "chart-check: the event store takes summaries only while statistics are on" >&2; exit 1; }
	@grep -q 'storage: "20Gi"' target/eventstore-false.yaml && grep -q 'storage: "24Gi"' target/eventstore-true.yaml \
	  || { echo "chart-check: the event store's default volume is not 20Gi off and 24Gi on" >&2; exit 1; }
	@echo "chart-check: in step"

# 版本号只有一个来源：根目录 VERSION（语义化版本）。chart 的 version、appVersion、
# 默认镜像标签与 Cargo 工作区的版本必须与它一致，发布时只改 VERSION 再跑这个检查。
# One source of the version: VERSION at the root (semantic versioning). The
# chart's version and appVersion, the default image tags and the Cargo
# workspace version must match it;
# a release changes VERSION and this check points at what else to change.
version-check:
	@v="$$(cat VERSION)" || exit 1; \
	  printf '%s\n' "$$v" | grep -Eqx '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?' \
	    || { echo "version-check: VERSION is not a semantic version: $$v" >&2; exit 1; }; \
	  grep -qx "version: $$v" $(CHART)/Chart.yaml || { echo "version-check: $(CHART)/Chart.yaml version is not $$v" >&2; exit 1; }; \
	  grep -qx "appVersion: \"$$v\"" $(CHART)/Chart.yaml || { echo "version-check: $(CHART)/Chart.yaml appVersion is not $$v" >&2; exit 1; }; \
	  for img in controlplane gateway; do grep -qx "  $$img: mxwaf-$$img:$$v" $(CHART)/values.yaml \
	    || { echo "version-check: $(CHART)/values.yaml image $$img is not tagged $$v" >&2; exit 1; }; done; \
	  grep -qx "version = \"$$v\"" Cargo.toml || { echo "version-check: Cargo.toml workspace version is not $$v" >&2; exit 1; }; \
	  echo "version-check: $$v everywhere"

# 已跟踪文件不得超过 1 MiB：编译产物、数据集、镜像不进仓库（最大的源文件约 0.2 MiB）。
# No tracked file over 1 MiB: build outputs, data sets and images stay out
# (the largest source file is about 0.2 MiB).
# 按 git 记录的对象大小判断，不读工作区、不经 shell：文件名不会被当成命令，
# 带引号或换行的文件名也躲不过去（git 会给它们加引号）。git 失败时目标失败。
# Sizes come from git's objects, not the work tree, and no file name goes
# through a shell: a name cannot run as a command, and one with quotes or
# newlines cannot slip past (git quotes it). A failing git fails the target.
size-check:
	@list="$$(git ls-files --format='%(objectsize) %(path)')" || exit 1; \
	  big="$$(printf '%s\n' "$$list" | awk '$$1 > 1048576')"; \
	  if [ -n "$$big" ]; then echo "size-check: tracked files over 1 MiB:" >&2; echo "$$big" >&2; exit 1; fi
	@echo "size-check: clean"

# Needs `npm ci` in ui/ first; not part of `test` until the UI joins dev.
ui-check:
	cd ui && { [ -d node_modules ] || npm ci --ignore-scripts; } && npm run build && npm test

# 评测工具在工作区之外，产品构建不含它：引擎接口一变它会悄悄编不过，所以在这里编、查，并跑它的脚本测试。
# The evaluation tools are outside the workspace and not part of the product
# build: a change to the engine's interface would break them unnoticed, so
# they are built and linted here, and their scripts tested.
EVAL := deploy/bench/cmp/semantic-eval
eval-check:
	cargo fmt --manifest-path $(EVAL)/Cargo.toml -- --check
	cargo clippy --manifest-path $(EVAL)/Cargo.toml --locked --target-dir target/semantic-eval -- -D warnings
	python3 -I $(EVAL)/test_tools.py

test: fmt-check lint unit go-unit inventory-check chart-check version-check leakscan size-check vuln ui-check eval-check
	@echo "all checks passed"
