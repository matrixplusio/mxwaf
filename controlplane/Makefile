# 控制面的闸门 / Gate for the control plane.
#
#   make test      提交前的完整闸门 / the full gate before a commit is merged
#   make fmt       格式化 / format the code

.PHONY: fmt fmt-check vet unit vuln generate generate-check test

fmt:
	gofmt -w .

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:" >&2; echo "$$out" >&2; exit 1; fi

vet:
	go vet ./...

unit:
	go test -race -count=1 ./...

# 依赖漏洞扫描。govulncheck 钉在固定版本上，由 go 自己取回并校验；
# 取不到或扫描出问题都会失败，不静默通过。
# Dependency vulnerability scan. govulncheck is pinned to a version that go
# fetches and verifies itself; a failed fetch or a finding fails the gate.
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.9.0

vuln:
	go run $(GOVULNCHECK) ./...

# 从 Go 类型生成 CRD 清单与拷贝方法。生成工具钉在固定版本上。
# Generates the CRD manifests and deep-copy methods from the Go types, with a
# pinned generator.
CONTROLLER_GEN := sigs.k8s.io/controller-tools/cmd/controller-gen@v0.22.0

generate:
	go run $(CONTROLLER_GEN) object crd paths=./api/... output:crd:dir=./config/crd
	go run $(CONTROLLER_GEN) rbac:roleName=mxwaf-controlplane paths=./controller/... output:rbac:dir=./config/rbac

# 清单和类型对不上时失败：装进集群的是清单，校验规则在类型里。
# Fails when the manifests are out of step with the types: the manifest is
# what gets installed, the validation rules live in the types.
generate-check: generate
	@if [ -n "$$(git status --porcelain -- api config)" ]; then \
	  echo "generated files are stale or uncommitted; run 'make generate' and commit:" >&2; \
	  git status --porcelain -- api config >&2; exit 1; fi

test: fmt-check vet unit vuln generate-check
	@echo "all checks passed"
