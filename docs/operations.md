# 运维：备份与恢复 / Operations: backup and recovery

> 中文在前，英文在后，内容相同。没有在运行实例上实跑验证过的步骤标「未验证」。
> Chinese first, then English, the same content. Steps not actually run against a live instance are marked "unverified".

下面的 `<release>`、`<ns>` 换成你的 Helm release 名与命名空间。内置事件存储打开（`eventStore.enabled=true`、未配 `eventStore.external`）时适用；用外接数据库时按你自己数据库的办法备份。
Replace `<release>` and `<ns>` below with your Helm release name and namespace. This applies with the bundled event store on (`eventStore.enabled=true`, no `eventStore.external`); with an external database, back it up your own way.

## 一个卷里有两样东西 / One volume holds two things

内置 PostgreSQL 是单副本 StatefulSet `<release>-eventstore-pg`（Pod `<release>-eventstore-pg-0`），数据在 PVC `data-<release>-eventstore-pg-0`，库名 `mxwaf`。这个库里有两样东西：

- **安全事件**：`public` 模式（角色 `mxwaf_store` 写、`mxwaf_reader` 读）。丢了只是丢历史事件。
- **界面账号**：`mxwaf_ui` 模式（角色 `mxwaf_ui`）。**丢了没人能登录界面**（见下面「丢卷与界面锁死」）。

口令在 Secret `<release>-eventstore-db`（带 `helm.sh/resource-policy: keep`，升级与卸载都保留）。首个管理员的初始口令在 `--ui-admin-password-file` 指向的 Secret（Helm 生成一次、保留）。**备份数据卷时连这两个 Secret 一起备份**：没有口令，恢复出来的库连不上、账号也重建不出来。

The bundled PostgreSQL is a single-replica StatefulSet `<release>-eventstore-pg` (pod `<release>-eventstore-pg-0`), its data on the PVC `data-<release>-eventstore-pg-0`, the database named `mxwaf`. That database holds two things:

- **Security events**: the `public` schema (role `mxwaf_store` writes, `mxwaf_reader` reads). Losing it loses past events only.
- **UI accounts**: the `mxwaf_ui` schema (role `mxwaf_ui`). **Lose it and nobody can sign in** (see "A lost volume and a locked-out console" below).

Passwords are in the Secret `<release>-eventstore-db` (`helm.sh/resource-policy: keep`, kept across upgrades and uninstalls). The first administrator's initial password is in the Secret named by `--ui-admin-password-file` (generated once by Helm, kept). **Back those two Secrets up with the volume**: without the passwords a restored database cannot be reached and the account cannot be rebuilt.

## 1. 备份 / Backup

超级用户 `postgres` 只通过 Pod 内的 Unix socket 做 peer 认证（没有网络口令），所以 `pg_dump` 从 Pod 里跑。`pg_dump` 不改数据库，是只读的。整库一份，含两个模式：

The superuser `postgres` authenticates by peer over the pod's Unix socket only (no network password), so run `pg_dump` from inside the pod. `pg_dump` does not change the database; it is read-only. One dump of the whole database, both schemas:

```sh
# 自定义格式，便于按模式恢复 / custom format, so a schema can be restored on its own
kubectl exec -n <ns> <release>-eventstore-pg-0 -c postgres -- \
  pg_dump -h /var/run/postgresql -U postgres -Fc mxwaf > mxwaf-$(date +%Y%m%d).dump

# 口令与首管口令 Secret 一并备份（含敏感值，离线妥善保存）
# the password Secrets too (they hold secrets; keep the files safe and offline)
kubectl get secret -n <ns> <release>-eventstore-db -o yaml > eventstore-db-secret.yaml
# 首个管理员口令 Secret 名见 values 的 eventStore/ui 配置（--ui-admin-password-file 指向的那个）
# the first-admin password Secret is the one --ui-admin-password-file points at (see values)
# 两步验证钥匙：丢了它，开过两步验证的账号都要重置 / the two-step verification key: lost, every account using it needs a reset
kubectl get secret -n <ns> <release>-controlplane-totp-key -o yaml > mxwaf-totp-key-secret.yaml

# 控制面的设置：全局默认、页面外观、告警设置；告警渠道密钥另存为敏感文件
# the control plane's settings: defaults, page look, alerting; the alerting secrets apart, as sensitive
kubectl get -n <ns> configmap <release>-controlplane-defaults <release>-controlplane-appearance <release>-controlplane-alerting <release>-controlplane-login-security -o yaml > mxwaf-settings.yaml
kubectl get -n <ns> secret <release>-controlplane-alerting -o yaml > mxwaf-alerting-secret.yaml

# 策略与路由：以你们的 GitOps 仓库或 Velero 为准，这条只是兜底
# policies and routes: your GitOps repository or Velero first; this is a fallback
kubectl get wafpolicies,accesspolicies,ipgroups,authpolicies,gateways,httproutes -A -o yaml > mxwaf-objects.yaml
```

| 内容 / What | 在哪 / Where | 丢了会怎样 / Lost, then |
|---|---|---|
| 账号、审计副本、事件、流量汇总 / accounts, the audit copy, events, traffic summaries | 内置 PostgreSQL / the bundled PostgreSQL | 账号要重建，审计与事件丢失 / accounts rebuilt, audit and events lost |
| 数据库与首个管理员口令 / database and first-admin passwords | Secret `<release>-eventstore-db` 等 / and the like | 恢复出来的库连不上 / the restored database cannot be reached |
| 全局默认、页面外观、告警设置与渠道密钥 / defaults, page look, alerting and its secrets | ConfigMap 与 Secret `<release>-controlplane-{defaults,appearance,alerting}` | 回到内置默认，告警停发 / built-in defaults, no alerts |
| 解封记录、等候室持有、界面状态（可选）/ releases, waiting-room holds, UI state (optional) | ConfigMap `…-behavior-releases`、`…-waiting-rooms`、`…-ui-state` | 解封失效、排队重排 / releases lost, queues reordered |
| 各类密钥（可选）/ keys (optional) | Secret `…-oidc-key`、`…-traffic-key`、人机验证密钥 / challenge keys | 自动重新生成：会话、统计连续性、在途的人机令牌失效 / made again: sessions, statistics continuity, challenge tokens in flight end |
| 策略与路由 / policies and routes | Kubernetes 对象 / objects | 防护配置没了 / protection gone |

备份件含账号哈希与事件内容，当敏感数据对待：加密存放、限制访问、不要提交进任何仓库。按你的保留要求定期跑（cron / `CronJob`）。2026-11-28 在本机测试集群上实跑过：`pg_dump` 与上面几条 `kubectl get` 都按原样可用（数据库约 4 MB，账号 3、审计 257、事件 11 万余条）。

A backup holds account hashes and event contents; treat it as sensitive data — store it encrypted, limit access, never commit it to any repository. Run it on your retention schedule (cron or a `CronJob`). Run on a local test cluster on 2026-11-28: `pg_dump` and the `kubectl get` commands above work as written (a database of about 4 MB: 3 accounts, 257 audit records, over 110,000 events).

## 2. 恢复 / Restore

恢复到一个**全新的空卷**上，让初始化脚本先用保留的 Secret 口令建好角色与 `mxwaf_ui` 模式，再灌数据：

Restore onto a **fresh, empty volume**, letting the init script create the roles and the `mxwaf_ui` schema from the kept Secret passwords first, then load the data:

```sh
# 1) 确认口令 Secret 在（keep 策略下它本就还在）；不在就先 apply 备份的那份
#    make sure the password Secret is present (the keep policy leaves it); if not, apply the backed-up one
kubectl apply -n <ns> -f eventstore-db-secret.yaml

# 2) 换一个新空卷：删 StatefulSet 的 PVC 后，重建 Pod 会按模板建新卷并跑初始化
#    swap in a new empty volume: delete the PVC, and the recreated pod makes a new one from the
#    template and runs init. 这会丢掉卷上现有数据，确认后再做 / this drops the volume's current data
kubectl delete pvc -n <ns> data-<release>-eventstore-pg-0
kubectl delete pod -n <ns> <release>-eventstore-pg-0
kubectl rollout status -n <ns> statefulset/<release>-eventstore-pg

# 3) 灌回数据。初始化已按同名建好角色，属主照备份恢复；不要加 --no-owner：
#    那样表与 mxwaf_ui 模式都归 postgres，界面登录与事件写入都会失败
#    load the data. Init made the roles by the same names, so ownership comes back as backed up;
#    no --no-owner: with it the tables and the mxwaf_ui schema belong to postgres, and sign-in
#    and event writes both fail
kubectl exec -i -n <ns> <release>-eventstore-pg-0 -c postgres -- \
  pg_restore -h /var/run/postgresql -U postgres --clean --if-exists -d mxwaf < mxwaf-YYYYMMDD.dump

# 4) 重启事件存储与控制面，让它们重新连库
#    restart the event store and the control plane, to connect again
kubectl rollout restart -n <ns> deploy/<release>-eventstore deploy/<release>-controlplane

# 5) 设置放回去。导出的文件带着版本号，apply 会冲突，用 replace --force（删掉重建）
#    the settings back. The export carries resource versions, so apply conflicts: replace --force
#    (delete and make again)
kubectl replace --force -f mxwaf-settings.yaml
kubectl replace --force -f mxwaf-alerting-secret.yaml
```

2026-11-28 在本机测试集群上实跑过整套恢复：删卷、重建、`pg_restore --clean --if-exists`（退出码 0）、重启、放回设置之后，账号、审计、事件的行数与备份前一致，管理员能登录，表与模式的属主是 `mxwaf_store`、`mxwaf_ui`，事件照常写入，删掉的外观 ConfigMap 用 `replace --force` 放回、内容不变。只恢复事件而不动账号时，用 `pg_restore -n public`；只恢复账号用 `-n mxwaf_ui`（这两种**未验证**）。恢复期间界面与事件写入会中断；先在临时环境里演练一遍再对真库操作。

Run in full on a local test cluster on 2026-11-28: after deleting the volume, making it again, `pg_restore --clean --if-exists` (exit code 0), restarting and putting the settings back, the accounts, audit records and events counted as before the backup, the administrator could sign in, the tables and schemas belonged to `mxwaf_store` and `mxwaf_ui`, events kept being written, and the page look ConfigMap deleted came back unchanged with `replace --force`. To restore events only, use `pg_restore -n public`, and for accounts only `-n mxwaf_ui` (both **unverified**). The UI and event writes are interrupted during a restore; rehearse it somewhere temporary before touching the real database.

## 3. 丢卷与界面锁死 / A lost volume and a locked-out console

界面账号和事件在同一个卷里。卷丢了（PVC 被删、存储故障），账号表就空了。此时控制面**不会**用初始口令悄悄重建管理员——那等于谁删了库谁就能当管理员。它改为：记错误日志、把指标 `mxwaf_controlplane_ui_accounts_emptied` 置 1、触发告警 `MxwafUIAccountsEmptied`，**在有权限的人介入前谁也登录不了**。这是有意的安全行为，不是故障。

The UI accounts and the events are on the same volume. Lose it (the PVC deleted, a storage failure) and the account table is empty. The control plane then does **not** quietly recreate the administrator with the initial password — that would let whoever dropped the database become the administrator. Instead it logs an error, sets the metric `mxwaf_controlplane_ui_accounts_emptied` to 1 and fires the alert `MxwafUIAccountsEmptied`, and **nobody signs in until someone allowed to steps in**. This is deliberate security behaviour, not a fault.

两条恢复路径，按你是否有备份选：
Two ways back, by whether you have a backup:

- **有备份**：按上面第 2 节恢复数据，账号随 `mxwaf_ui` 模式一起回来，`MxwafUIAccountsEmptied` 的触发消失。
  **With a backup**: restore the data per section 2; the accounts come back with the `mxwaf_ui` schema and `MxwafUIAccountsEmptied` clears.

- **没备份，接受从初始口令重建**：这是**有意放行的一步**，确认库确实是因为卷丢了才空的（不是被攻破清空的）再做。删掉控制面命名空间里 ConfigMap `<release>-controlplane-ui-state` 上记账号已建过的注解，再重启控制面；它会重新读首管口令 Secret 建 `admin`（全部命名空间，首次登录必须改密）。
  **No backup, accepting a rebuild from the initial password**: this is a **deliberate pass**; do it only once you have confirmed the database is empty because the volume was lost, not because it was emptied by an intruder. Remove the annotation that records accounts were made, on the ConfigMap `<release>-controlplane-ui-state` in the control plane's namespace, then restart the control plane; it reads the first-admin password Secret again and creates `admin` (all namespaces, a password change required at first sign-in).

```sh
# 先查明为什么空了，再做下面这步 / find out why it is empty before doing this
kubectl annotate configmap -n <ns> <release>-controlplane-ui-state \
  mxwaf.matrixplus.io/ui-accounts-initialised-   # 末尾的连字符表示删除该注解 / trailing '-' removes it
kubectl rollout restart -n <ns> deploy/<release>-controlplane
```

> 键名与 ConfigMap 名按当前 dev 的代码核对（`controlplane/cmd/mxwaf-controlplane/accounts.go`、chart 的 `--ui-state-configmap`）。日后版本可能变；控制面日志会在 `nobody can sign into the UI …` 一行里打印当次要删的键名，以它为准。
> The key and the ConfigMap name are checked against current dev (`controlplane/cmd/mxwaf-controlplane/accounts.go` and the chart's `--ui-state-configmap`). A later version may change them; the control plane's log prints the exact key to remove in its `nobody can sign into the UI …` line — use that.

### 普通的忘密码 / 被锁 / An ordinary forgotten password or lockout

账号还在、只是管理员忘了密码或被登录失败限流锁住时，不用动卷。用 Kubernetes 自己的权限带外解锁（谁能做由 `pods/exec` 的 RBAC 决定，Kubernetes 审计记录是谁做的）：

When the accounts are intact and an administrator has only forgotten the password or been locked out by failed-sign-in limiting, the volume is untouched. Unlock out of band with Kubernetes' own permissions (who may is the RBAC of `pods/exec`, and the Kubernetes audit log records who did):

```sh
kubectl exec -n <ns> deploy/<release>-controlplane -- mxwaf-controlplane accounts unlock <name>
# 重置口令：新口令从标准输入或 -password-file 读，下次登录必须改
# reset a password: the new one on stdin or from -password-file, to be changed at next sign-in
kubectl exec -i -n <ns> deploy/<release>-controlplane -- mxwaf-controlplane accounts reset-password <name>
```

集群不允许 exec 时，用同一镜像、同样的挂载起一个一次性 Pod 或 Job 跑同一命令。这部分命令与行为见 `docs/design/ui-accounts.md`，本文未在运行实例上复核。

Where exec is not allowed, run the same command from a one-off Pod or Job with the same image and mounts. These commands and their behaviour are in `docs/design/ui-accounts.md`; this document has not re-checked them against a live instance.
