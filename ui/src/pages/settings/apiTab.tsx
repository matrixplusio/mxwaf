import { Input, InputNumber, Radio, Select, Table } from "@arco-design/web-react";
import { useState } from "react";
import { Badge, Empty, Panel, Tip } from "../../components/ui.tsx";
import { useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { apiBase, backupCommands, type ControlPlane, controlPlaneOf, DEFAULT_HOURS, DEFAULT_SA, DURATION_PRESETS, MAX_HOURS, MIN_HOURS, PREFIX_PLACEHOLDER, revokeCommand, saNameProblem, tokenCommands, tryCommand, type Access } from "./apiAccess.ts";
import { CopyBtn } from "./parts.tsx";

// API access and backup: commands to copy, read only. The console writes nothing here and
// never handles a token or a Secret's content.

const ALL = "\u0000all";

// The control plane's namespace and name, from the appearance view's ConfigMap. null when it
// cannot be had (an older control plane, file mode, any refusal or error): the commands then
// keep placeholders. `loading` keeps placeholders from flashing in before the answer.
function useControlPlane(): { cp: ControlPlane | null; loading: boolean } {
  const { backend, info } = useApp();
  const ask = Boolean(info.appearance) && info.mode !== "file";
  const state = useLoad(async () => (ask ? controlPlaneOf((await backend.getAppearance()).configMap) : null), [backend, ask]);
  return { cp: state.data ?? null, loading: state.loading };
}

function Cmd({ text, what }: { text: string; what: string }) {
  return (
    <div className="set-cmd">
      <pre className="mono">{text}</pre>
      <CopyBtn text={text} what={what} />
    </div>
  );
}

function PrefixNote({ cp, loading }: { cp: ControlPlane | null; loading: boolean }) {
  const { t } = useLang();
  if (loading || cp) return null;
  return <p className="faint set-note">{t(`读不到控制面的名字：命令里的 ${PREFIX_PLACEHOLDER} 换成 Helm release 名加 -controlplane，<ns> 换成控制面所在命名空间。`, `The control plane's name could not be read: replace ${PREFIX_PLACEHOLDER} in the commands with the Helm release name and -controlplane, and <ns> with the control plane's namespace.`)}</p>;
}

export function ApiAccess() {
  const { t } = useLang();
  const { backend, info, namespace } = useApp();
  const { cp, loading } = useControlPlane();
  const listed = useLoad(() => (info.mode === "file" ? Promise.resolve(null) : backend.namespaces()), [backend, info.mode]);
  const names = [...new Set([...(listed.data?.items ?? []), ...(namespace && namespace !== "file" ? [namespace] : [])])].sort();
  const [scope, setScope] = useState<string>(namespace && namespace !== "file" ? namespace : "");
  const [home, setHome] = useState<string | null>(null);
  const [access, setAccess] = useState<Access>("reader");
  const [hours, setHours] = useState<number>(DEFAULT_HOURS);
  const [sa, setSa] = useState(DEFAULT_SA);
  const base = apiBase(window.location.origin);

  if (info.mode === "file") {
    return (
      <Panel title={t("API 访问", "API access")}>
        <dl className="kv set-kv"><dt>{t("接口地址", "API address")}</dt><dd className="set-name"><span className="mono">{base}</span><CopyBtn text={base} /></dd></dl>
        <Empty kind="quiet">{t("文件模式的接口只读、只绑本机地址，用 -api-token-file 指向的静态令牌认证；下面这些 Kubernetes ServiceAccount 命令不适用。", "In file mode the API is read only, on the loopback address, and takes the static token in the file -api-token-file names; the Kubernetes ServiceAccount commands do not apply.")}</Empty>
      </Panel>
    );
  }

  const all = scope === ALL;
  const saHome = home ?? names[0] ?? "";
  const form = { namespace: all ? null : scope, home: saHome, access, hours, sa };
  const cmds = tokenCommands(form, cp);
  const revoke = revokeCommand(form);
  const saProblem = saNameProblem(sa);
  const nsOptions = names.map((n) => ({ label: n, value: n }));

  return (
    <>
      <Panel title={t("API 访问", "API access")} sub={t("脚本与 CI 用 Kubernetes ServiceAccount 的令牌调用管理接口。下面生成要你自己运行的命令；控制台不建对象、不经手令牌。", "Scripts and CI call the management API with a Kubernetes ServiceAccount's token. Below are commands for you to run; the console makes nothing and never handles a token.")}>
        <dl className="kv set-kv">
          <dt>{t("接口地址", "API address")}</dt><dd className="set-name"><span className="mono">{base}</span><CopyBtn text={base} /></dd>
          <dt>{t("可绑定的角色", "Roles to bind")}</dt><dd className="set-name"><span className="mono">{cp?.prefix ?? PREFIX_PLACEHOLDER}-api-reader</span><span className="faint">/</span><span className="mono">{cp?.prefix ?? PREFIX_PLACEHOLDER}-api-editor</span></dd>
        </dl>
        <PrefixNote cp={cp} loading={loading} />
      </Panel>

      <Panel title={t("生成令牌命令", "Token commands")}>
        <div className="set-form set-api-form">
          <div className="set-f"><span>{t("命名空间", "Namespace")}</span>
            <Select className="set-api-sel" showSearch value={scope || undefined} placeholder={t("选择命名空间", "Pick a namespace")} onChange={(v: string) => setScope(v)}
              options={[{ label: t("全部命名空间", "All namespaces"), value: ALL }, ...nsOptions]} />
            {all && <span className="set-err">{t("全局，慎用：能读写所有命名空间；读写的还能读审计日志", "Cluster-wide, use with care: it reaches every namespace; read-write ones can also read the audit log")}</span>}
            {listed.data?.truncated && <span className="faint set-help">{t("命名空间较多，只列出了一部分。", "There are more namespaces than are listed.")}</span>}
          </div>
          {all && (
            <div className="set-f"><span>{t("ServiceAccount 放在", "ServiceAccount in")}</span>
              <Select className="set-api-sel" showSearch value={saHome || undefined} placeholder={t("选择命名空间", "Pick a namespace")} onChange={(v: string) => setHome(v)} options={nsOptions} />
            </div>
          )}
          <div className="set-f"><span>{t("权限", "Access")}<Tip>{access === "reader" ? t("各类策略、IP 组、网关与路由、网关事件，只读", "The policies, IP groups, Gateways, routes and gateway events, read only") : t("另可增删改 WAF、访问、认证策略与 IP 组，创建与修改 HTTPRoute", "Also create, change and delete WAF, access and authentication policies and IP groups, and create and change HTTPRoutes")}</Tip></span>
            <Radio.Group type="button" value={access} onChange={(v: Access) => setAccess(v)} options={[{ label: t("只读", "Read only"), value: "reader" }, { label: t("读写", "Read and write"), value: "editor" }]} />
          </div>
          <div className="set-f"><span>{t("有效期", "Lifetime")}<Tip>{t("1 小时到 1 年；API 服务器可能把它缩短到集群允许的上限", "An hour to a year; the API server may shorten it to the cluster's limit")}</Tip></span>
            <span className="set-name set-wrap">
              <Radio.Group type="button" size="small" value={DURATION_PRESETS.find((p) => p.hours === hours)?.hours} onChange={(v: number) => setHours(v)}
                options={DURATION_PRESETS.map((p) => ({ label: p.key, value: p.hours }))} />
              <InputNumber className="set-api-hours" size="small" min={MIN_HOURS} max={MAX_HOURS} precision={0} value={hours} suffix={t("小时", "h")} onChange={(v) => setHours(typeof v === "number" ? v : 0)} />
            </span>
          </div>
          <label className="set-f"><span>{t("ServiceAccount 名", "ServiceAccount name")}<Tip>{t("专给这个脚本或 CI 用一个，不要用控制面自己的 ServiceAccount", "One for this script or CI alone; never the control plane's own ServiceAccount")}</Tip></span>
            <Input className="set-api-sel" value={sa} maxLength={63} spellCheck={false} autoComplete="off" status={saProblem ? "error" : undefined} onChange={(v) => setSa(v.trim())} />
            {saProblem
              ? <span className="set-err">{saProblem === "empty" ? t("要填一个名字", "A name is needed") : t("小写字母、数字和 -，1–63 个字符，首尾是字母或数字", "Lower-case letters, digits and -, 1 to 63, starting and ending with a letter or digit")}</span>
              : null}
          </label>
        </div>
        {cmds ? (
          <div className="set-api-out">
            <Cmd text={cmds.join("\n")} what={t("命令", "the commands")} />
            <span className="faint set-note">{t("最后一条输出令牌；把它放进 TOKEN 环境变量后试一下：", "The last one prints the token; put it in TOKEN and try:")}</span>
            <Cmd text={tryCommand(window.location.origin)} what={t("命令", "the command")} />
          </div>
        ) : (
          <p className="set-err">{t("表单还有没填对的地方，改好后才生成命令。", "Something in the form is not right yet; the commands show once it is.")}</p>
        )}
      </Panel>

      <Panel title={t("令牌怎样失效", "How a token ends")}>
        <ul className="set-api-list">
          <li>{t("到期自动失效。", "It ends when it expires.")}</li>
          <li>{t("要提前作废，删掉绑定或 ServiceAccount；控制面最多缓存 60 秒认证结果，所以最长 60 秒后才拒绝。", "To end it sooner, delete the binding or the ServiceAccount; the control plane may keep an authentication for up to 60 seconds, so refusals can take that long.")}</li>
          <li>{t("写入以 ServiceAccount 的身份转发，Kubernetes 审计与审计日志都记它的名字。", "Writes are forwarded as the ServiceAccount; both the Kubernetes audit and the audit log name it.")}</li>
          <li><b>{t("不要使用控制面自己的 ServiceAccount。", "Never use the control plane's own ServiceAccount.")}</b></li>
        </ul>
        {revoke && <Cmd text={revoke} what={t("命令", "the command")} />}
      </Panel>
    </>
  );
}

// ---------- 备份 ----------

interface BackupRow {
  what: string;
  where: string;
  lost: string;
}

export function Backup() {
  const { t } = useLang();
  const { info } = useApp();
  const { cp, loading } = useControlPlane();
  if (info.hostConfig) return <HostBackup />;
  if (info.mode === "file") {
    return (
      <Panel title={t("备份", "Backup")}>
        <Empty kind="quiet">{t("文件模式的配置都在配置文件里，按你的部署方式备份那个文件。", "In file mode the configuration is the file; back it up as you deploy it.")}</Empty>
      </Panel>
    );
  }
  const p = cp?.prefix ?? PREFIX_PLACEHOLDER;
  const c = backupCommands(cp);
  const rows: BackupRow[] = [
    { what: t("账号、审计副本、事件、流量汇总", "Accounts, the audit copy, events, traffic summaries"), where: t("内置 PostgreSQL", "The bundled PostgreSQL"), lost: t("账号要重建；审计与事件丢失", "Accounts must be rebuilt; audit and events are lost") },
    { what: t("数据库与首个管理员口令", "The database and first-administrator passwords"), where: "Secret", lost: t("恢复出来的库连不上", "A restored database cannot be reached") },
    { what: t("全局默认、页面外观、告警设置与渠道密钥", "Defaults, page look, alert settings and channel secrets"), where: t(`控制面命名空间的 ConfigMap 与 Secret（${p}-defaults、${p}-appearance、${p}-alerting）`, `ConfigMaps and a Secret in the control plane's namespace (${p}-defaults, ${p}-appearance, ${p}-alerting)`), lost: t("回到内置默认；告警停发", "Back to the built-in defaults; alerts stop") },
    { what: t("策略与路由", "Policies and routes"), where: t("Kubernetes 对象", "Kubernetes objects"), lost: t("防护配置没了；用 GitOps 或 Velero", "The protection is gone; keep it with GitOps or Velero") },
  ];
  return (
    <Panel title={t("备份", "Backup")} sub={t("要备份的东西与命令；控制台只给命令，不读、不显示任何 Secret 的内容", "What to back up and how; the console gives the commands only, and reads or shows no Secret's content")}>
      <Table rowKey="what" data={rows} pagination={false} border={false} columns={[
        { title: t("内容", "What"), render: (_, r: BackupRow) => <b>{r.what}</b> },
        { title: t("在哪", "Where"), render: (_, r: BackupRow) => <span className="dim">{r.where}</span> },
        { title: t("丢了会怎样", "If lost"), render: (_, r: BackupRow) => <span className="dim">{r.lost}</span> },
      ]} />
      <div className="set-api-out">
        <span className="set-f">{t("数据库（只读导出）", "The database (a read-only dump)")}</span>
        <Cmd text={c.database} what={t("命令", "the command")} />
        <span className="set-f">{t("设置", "Settings")}</span>
        <Cmd text={c.settings} what={t("命令", "the command")} />
        <span className="set-f">Secret <Badge tone="bad" icon="lock">{t("敏感", "Sensitive")}</Badge></span>
        <Cmd text={c.secrets} what={t("命令", "the command")} />
        <span className="set-err">{t("含口令与密钥，离线加密保存，不要提交进任何仓库", "Holds passwords and keys: keep it encrypted and offline, never commit it to any repository")}</span>
        <span className="faint set-note">{t("首个管理员口令的 Secret 名见 Helm values（--ui-admin-password-file 指向的那个），一并备份。", "Back up the first administrator's password Secret too: it is the one --ui-admin-password-file names (see the Helm values).")}</span>
        <span className="set-f">{t("策略与路由", "Policies and routes")}</span>
        <Cmd text={c.objects} what={t("命令", "the command")} />
        <span className="faint set-note">{t("兜底用；有 GitOps 时以仓库为准。", "A fallback; with GitOps, the repository is what counts.")}</span>
        <span className="faint set-note">{t("<release> 换成 Helm release 名。", "Replace <release> with the Helm release name.")}</span>
        <PrefixNote cp={cp} loading={loading} />
        <p className="set-note">{t("恢复步骤见 docs/operations.md（恢复要停写、要动 Secret，控制台不提供一键恢复）。", "Restoring is in docs/operations.md (it stops writes and touches Secrets; the console has no one-click restore).")}</p>
      </div>
    </Panel>
  );
}

// The host edition keeps state in three directories and one database; the paths are the
// install script's (packaging/host/README.md), not anything read from the host. umask 077 in
// a subshell: the archive holds private keys and the dump password hashes, and both would
// otherwise land world-readable.
const HOST_FILES = "(umask 077; sudo tar -czf mxwaf-files-$(date +%Y%m%d).tgz /etc/mxwaf /var/lib/mxwaf /etc/mxwaf-pki)";
const HOST_DB = "(umask 077; sudo -u postgres pg_dump -Fc mxwaf > mxwaf-db-$(date +%Y%m%d).dump)";

function HostBackup() {
  const { t } = useLang();
  const rows: BackupRow[] = [
    { what: t("配置、上传的证书、告警设置、口令与连接串", "Configuration, uploaded certificates, alert settings, passwords and connection strings"), where: "/etc/mxwaf/", lost: t("站点、证书与告警都没了；控制面连不上数据库", "Sites, certificates and alerts are gone; the control plane cannot reach its database") },
    { what: t("配置历史", "Configuration history"), where: "/var/lib/mxwaf/", lost: t("「站点与路由」里不能回退到以前的版本", "Earlier versions can no longer be restored under Sites and routes") },
    { what: t("内部 CA 与各服务证书", "The internal CAs and service certificates"), where: "/etc/mxwaf-pki/", lost: t("要重建全部内部证书", "Every internal certificate must be rebuilt") },
    { what: t("账号、审计、事件、流量汇总", "Accounts, audit, events, traffic summaries"), where: t("PostgreSQL 库 mxwaf", "PostgreSQL database mxwaf"), lost: t("账号要重建；审计与事件丢失", "Accounts must be rebuilt; audit and events are lost") },
  ];
  return (
    <Panel title={t("备份", "Backup")} sub={t("要备份的东西与命令，在主机上执行；控制台不读、不显示任何口令或私钥", "What to back up and how, run on the host; the console reads and shows no password or key")}>
      <Table rowKey="what" data={rows} pagination={false} border={false} columns={[
        { title: t("内容", "What"), render: (_, r: BackupRow) => <b>{r.what}</b> },
        { title: t("在哪", "Where"), render: (_, r: BackupRow) => <span className="dim mono">{r.where}</span> },
        { title: t("丢了会怎样", "If lost"), render: (_, r: BackupRow) => <span className="dim">{r.lost}</span> },
      ]} />
      <div className="set-api-out">
        <span className="set-f">{t("文件", "Files")} <Badge tone="bad" icon="lock">{t("敏感", "Sensitive")}</Badge></span>
        <Cmd text={HOST_FILES} what={t("命令", "the command")} />
        <span className="set-err">{t("含口令、私钥与 CA 密钥，离线加密保存，不要提交进任何仓库", "Holds passwords, private keys and CA keys: keep it encrypted and offline, never commit it to any repository")}</span>
        <span className="set-f"><span>{t("数据库", "The database")}<Tip>{t("用外部数据库（安装时 --no-postgres）的，按 /etc/mxwaf/db/ 里连接串指向的库导出。", "With an external database (installed with --no-postgres), dump the one the connection strings in /etc/mxwaf/db/ name.")}</Tip></span></span>
        <Cmd text={HOST_DB} what={t("命令", "the command")} />
      </div>
    </Panel>
  );
}
