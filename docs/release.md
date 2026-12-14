# 发布与验证 / Releases and verification

每一节先中文、后英文，内容一致。

Each section is written in Chinese first, then English, with the same content.

---

## 1. 怎么发布 / How a release is made

推送 `v<版本>` 标签时，`.github/workflows/release.yml` 运行。标签必须与根目录 `VERSION` 一致，否则不发布。

1. 先核对：标签是 `v` 加 `VERSION`、提交在 main 上、这个提交的 CI 全部通过、这个版本还没发布过（按镜像仓库的状态码判断，只有 404 才算没发布）。
2. 每种架构（amd64、arm64）在各自的 GitHub 机器上构建网关与控制面镜像，推成 `ghcr.io/matrixplusio/<镜像>:build-<版本>-<架构>`（`build-`、`staging-` 开头的名字不会和任何版本号撞上）。
3. 两种架构合成一个多架构清单，先挂在 `staging-<版本>` 下；SBOM 也全部先生成好。
4. 用 cosign 无密钥签名这个清单及其下的各架构镜像（按构建时记下的摘要签，不按标签），把 SBOM 以 cosign attestation 的形式签名附上。
5. 最后才让 `<版本>` 标签指向签过名的清单：把清单原样的字节放到这个标签下（摘要不可能变），再核对一次；之前再按状态码确认一次没发布过。
6. 在 GitHub Release 里写下两个清单的摘要与源提交，作为长期的发布记录（流水线的日志会过期）。

这些核对写在被打标签的那个提交自己的流水线里，能推标签的人也能改它们，所以它们只防失误。**真正的边界是谁能创建、删除、移动 `v*` 标签**：首次发布前必须在仓库上配好 ruleset 限定这件事（现在的设置未核实），以及验证方把签名钉到发布记录里的提交与摘要上。镜像标签本身任何有写权限的人都能移动，所以只按摘要部署、按下面的方法验签。

签名身份是这个流水线在这个标签上的 GitHub OIDC 令牌，没有要保管的私钥；签名记录写进 Sigstore 的公开透明日志（Rekor），无法删除。流水线只用 GitHub 自动给的 `GITHUB_TOKEN`；写权限只给发布用的两个 job，合并请求触发不到它。

Pushing a `v<version>` tag runs `.github/workflows/release.yml`. The tag must match `VERSION` at the repository root, or nothing is published.

1. First it checks that the tag is `v` and `VERSION`, that the commit is on main, that the commit's CI passed, and that the version has not been published (by the registry's status code: only 404 counts as not published).
2. Each architecture (amd64, arm64) builds the gateway and control-plane images on a GitHub machine of its own and pushes them as `ghcr.io/matrixplusio/<image>:build-<version>-<arch>` (names starting `build-` or `staging-` can never meet a version).
3. The two are joined into one multi-architecture manifest, first under `staging-<version>`; every SBOM is made beforehand too.
4. cosign signs that manifest and each architecture's image under it without a key (by the digests the build recorded, not by tag), and attaches the SBOMs as signed cosign attestations.
5. Only then does the `<version>` tag point at the signed manifest: the manifest's own bytes are put under the tag (so its digest cannot change) and checked once more; right before, the version is checked again not to be published.
6. A GitHub Release records the two manifests' digests and the source commit, for good (the run's logs expire).

These checks live in the tagged commit's own workflow, and whoever can push a tag can change them, so they catch mistakes only. **The boundary is who may create, delete and move `v*` tags**: a ruleset on the repository must restrict this before the first release (current settings unverified), and verifiers pin signatures to the commit and digests in the release record. Image tags can be moved by anyone with write access, so deploy by digest and verify as below.

The signing identity is this workflow's GitHub OIDC token at that tag, so there is no private key to keep; signatures are recorded in Sigstore's public transparency log (Rekor) and cannot be removed. The workflow uses only the `GITHUB_TOKEN` GitHub provides; only the two publishing jobs can write, and no pull request can trigger them.

---

## 2. 怎么验 / How to verify

用 cosign 3.x（流水线用的是 v3.1.3，下面的命令在这个版本上核对过参数；2.x 能否读到 v3 写的签名未验证）。身份要精确到**这个版本的标签**、本仓库、由推送触发：一个宽泛的正则会接受任何 `v` 标签、任何提交签出来的东西。发布记录里写着源提交与清单摘要，可以再用 `--certificate-github-workflow-sha` 钉到那个提交。

Use cosign 3.x (the workflow uses v3.1.3, on which the flags below were checked; whether 2.x reads signatures v3 writes is unverified). Pin the identity to **this version's tag**, this repository and a push trigger: a loose expression would accept whatever any `v` tag on any commit signed. The release record gives the source commit and the manifest's digest; `--certificate-github-workflow-sha` pins the commit too.

```sh
V=0.1.0
IMAGE=ghcr.io/matrixplusio/mxwaf-gateway:$V
cosign verify "$IMAGE" \
  --certificate-identity "https://github.com/matrixplusio/mxwaf/.github/workflows/release.yml@refs/tags/v$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository matrixplusio/mxwaf \
  --certificate-github-workflow-trigger push
```

SBOM 有两份：每种架构的镜像各一份（镜像里有什么），多架构清单上一份（源码里 Cargo.lock 与 go.sum 列的依赖；网关的 Rust 共享库不记录自己的依赖，从镜像里看不出来；镜像里带的 CRS 规则集不在其中，它钉在 `scripts/fetch-crs.sh` 的提交上）。按版本标签取到的是清单上那份；各架构的那份要按它的摘要取（`docker buildx imagetools inspect "$IMAGE"` 列出各平台的摘要）。同一摘要上有多份时下面的命令只看第一份：

There are two SBOMs: one on each architecture's image (what the image holds), and one on the multi-architecture manifest (the dependencies Cargo.lock and go.sum list; the gateway's Rust shared library records none of its own, so the image does not show them; the CRS rule set in the image is not among them, pinned instead by the commit in `scripts/fetch-crs.sh`). The version tag gives the manifest's; each architecture's is read by its digest (`docker buildx imagetools inspect "$IMAGE"` lists the platforms' digests). With several on one digest, the command below shows the first only:

```sh
cosign verify-attestation --type spdxjson "$IMAGE" \
  --certificate-identity "https://github.com/matrixplusio/mxwaf/.github/workflows/release.yml@refs/tags/v$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  | head -n 1 | jq -r '.payload | @base64d | fromjson | .predicate'
```

部署时按摘要引用镜像（`repository@sha256:...`），不按标签：标签可以被移动。每个版本只发布一次：流水线发现版本标签已存在就停下，不会覆盖。

Deploy images by digest (`repository@sha256:...`), not by tag: a tag can be moved. Each version is published once: the workflow stops when the version's tag exists already, rather than replace it.

---

## 3. 未验证 / Unverified

发布流水线还没有真正跑过（还没推送过标签）。第一次发布时要核对：两种架构的机器都能构建；`imagetools create --metadata-file` 在 runner 的 buildx 上可用；按摘要重打版本标签后摘要不变（流水线会核对，不一致就失败）；签名与 SBOM 按上面的命令验得过。第一次发布时 GHCR 上还没有这两个包，按状态码检查「没发布过」时 token 端点与清单接口会怎么回答没有核实（不是 404 就会让发布停下）。

中途失败时：**优先在 Actions 里只重跑失败的 job**（`Re-run failed jobs`），它用同一组构建摘要，结果相同。只有构建本身失败、还没签过名时，才可以删掉标签重推（会重新构建出不同的摘要）；一旦签过名，签名记录已在 Rekor 里，重新构建会让同一版本有两套都验得过的镜像，这时应当换一个版本号。

The release workflow has not run yet (no tag has been pushed). At the first release, check that both architectures build; that `imagetools create --metadata-file` works with the runner's buildx; that re-tagging by digest keeps the digest (the workflow checks and fails otherwise); and that signatures and SBOMs verify with the commands above. At the first release GHCR has neither package yet; how the token endpoint and the manifest API answer the not-published check then is unverified (anything but 404 stops the release).

After a failure part way: **re-run only the failed jobs** in Actions (`Re-run failed jobs`), which use the same build digests and give the same result. Delete and push the tag again only when the build itself failed and nothing was signed (it builds other digests); once something was signed, the signature is in Rekor, and rebuilding would give one version two sets that both verify: use another version number instead.
