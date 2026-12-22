import { HostTokens } from "./hostTokens.tsx";
import { Button, Table, Tooltip } from "@arco-design/web-react";
import type { Gateway, GlobalIpGroup } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { Async, Badge, Empty, PageHead, PageTabs, Panel, WiredEmpty } from "../../components/ui.tsx";
import { readOnlyText, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { href } from "../../lib/route.ts";
import { Accounts } from "./Accounts.tsx";
import { Alerting } from "./alerting.tsx";
import { ApiAccess, Backup } from "./apiTab.tsx";
import { Audit } from "./audit.tsx";
import { Defaults } from "./defaultsTab.tsx";
import { ErrorPages, VisitorLook } from "./look.tsx";
import { HostDefaults, HostErrorPages } from "./hostSettings.tsx";
import { HostGroups } from "../acl/HostGroups.tsx";
import { Certificates, Retention } from "./keep.tsx";
import { EventOutputs } from "./output.tsx";
import { Quotas } from "./quota.tsx";
import { TrafficSettings } from "./trafficTab.tsx";
import { Avatar, Chips, CopyBtn, KpiRow } from "./parts.tsx";
import "./settings.css";

type Tab = "accounts" | "protection" | "defaults" | "quota" | "pages" | "traffic" | "alerting" | "audit" | "retention" | "certificates" | "system" | "api";

// What a host's control plane serves so far; the rest land batch by batch (IP groups, defaults,
// block page looks, retention, API tokens).
const HOST_TABS = new Set<Tab>(["accounts", "protection", "defaults", "quota", "pages", "traffic", "alerting", "audit", "retention", "certificates", "system"]);

function HostLacks() {
  const { t } = useLang();
  return (
    <Panel title={t("主机版暂不支持", "Not on a host yet")}>
      <Empty kind="quiet">{t("这一项是 Kubernetes 版的设置，主机版没有。", "This setting belongs to the Kubernetes edition; a host has none.")}</Empty>
    </Panel>
  );
}

// Kept in step with package.json; the build has no other way to carry it without a JSON import.
const UI_VERSION = "0.1.0";

// One Secret one listener serves. The Gateway view names Secrets only: the console never
// reads a certificate, so issuer and expiry are not shown.
interface CertRow {
  secret: string;
  gateway: Gateway;
  listener: string;
  port?: number;
  hostname?: string;
}

function certRows(gateways: Gateway[]): CertRow[] {
  return gateways.flatMap((g) => (g.listeners ?? []).flatMap((l) => (l.certificates ?? []).map((c): CertRow => ({
    // A Secret of the Gateway's own namespace comes without one.
    secret: c.includes("/") ? c : `${g.metadata.namespace}/${c}`,
    gateway: g,
    listener: l.name ?? "",
    port: l.port,
    hostname: l.hostname,
  })))).sort((a, b) => a.secret.localeCompare(b.secret) || a.listener.localeCompare(b.listener));
}

// ---------- 防护配置 ----------

function Protection() {
  const { t } = useLang();
  const { backend } = useApp();
  const { info } = useApp();
  // The installation's view: the global groups every namespace may name. null without IP
  // groups, so nothing is shown rather than an empty list read as "none".
  const groups = useLoad<GlobalIpGroup[] | null>(async () => (info.ipGroups ? (await backend.globalIpGroups()).items : null), [backend, info.ipGroups]);
  const certs = useLoad(async () => {
    const p = await backend.listGateways();
    return { rows: certRows(p.items), partial: Boolean(p.continue) };
  }, [backend]);
  const secrets = certs.data ? new Set(certs.data.rows.map((r) => r.secret)).size : undefined;
  return (
    <>
      <Panel
        title={<>{t("全局 IP 组", "Global IP groups")} {groups.data && <span className="faint set-count">{t(`（共 ${groups.data.length} 个组）`, `(${groups.data.length})`)}</span>}</>}
        sub={t("在控制面命名空间里，所有命名空间的访问策略都能按名字引用", "In the control plane's namespace; access policies of every namespace can name them")}
        actions={<Button size="small" type="primary" icon={<I name="ext" />} href={href.acl("groups")}>{t("管理 IP 组", "Manage IP groups")}</Button>}
        flush
      >
        <Async state={groups}>
          {(rows) => rows === null ? <WiredEmpty what={t("全局 IP 组：名称与条目数", "Global IP groups: names and entries")} missing={info.mode === "file" ? t("文件模式不支持 IP 组", "File mode has no IP groups") : t("集群没有安装 IPGroup CRD，或控制面版本较旧", "The cluster has no IPGroup CRD, or the control plane is older")} /> : rows.length === 0 ? <Empty>{t("还没有全局 IP 组。在「黑白名单 · IP 组」里由全部命名空间的管理员创建。", "No global IP groups yet. Administrators of all namespaces create them under Access lists · IP groups.")}</Empty> : (
            <Table rowKey="name" data={rows} pagination={false} border={false} columns={[
              { title: t("名称", "Name"), render: (_, g: GlobalIpGroup) => <span className="set-name"><a href={href.acl("groups")}><b>{g.name}</b></a>{g.description && <span className="dim">{g.description}</span>}</span> },
              { title: t("条目数", "Entries"), width: 110, render: (_, g: GlobalIpGroup) => <span className="num">{g.entries}</span> },
              { title: "", width: 90, align: "right", render: () => <Button size="small" type="text" href={href.acl("groups")}>{t("查看", "Open")}</Button> },
            ]} />
          )}
        </Async>
      </Panel>

      <Panel title={<>{t("证书", "Certificates")} {secrets !== undefined && <span className="faint set-count">{t(`（${secrets} 个 Secret）`, `(${secrets} Secrets)`)}</span>}</>}
        sub={<>{t("只读：网关监听引用的 TLS Secret 的名字；到期时间与状态见", "Read-only: the names of the TLS Secrets Gateway listeners refer to; expiry and state are under")} <a href={href.settings("certificates")}>{t("证书", "Certificates")}</a></>} flush>
        <Async state={certs}>
          {(d) => d.rows.length === 0 ? <Empty>{t("没有证书。网关的 HTTPS 监听引用 TLS Secret 后，它的名字会出现在这里。", "No certificates. A TLS Secret's name appears here once a Gateway's HTTPS listener refers to it.")}</Empty> : (
            <>
              {d.partial && <p className="faint">{t("网关较多，只看了第一页。", "Only the first page of Gateways was read.")}</p>}
              <Table rowKey={(r: CertRow) => `${r.gateway.metadata.namespace}/${r.gateway.metadata.name}/${r.listener}/${r.secret}`} data={d.rows} pagination={false} border={false} columns={[
                { title: "Secret", render: (_, r: CertRow) => <span className="set-name"><span className="mono">{r.secret}</span><CopyBtn text={r.secret} /></span> },
                { title: t("域名", "Host"), render: (_, r: CertRow) => r.hostname ? <span className="mono">{r.hostname}</span> : <span className="faint">{t("任意", "Any")}</span> },
                { title: t("网关", "Gateway"), render: (_, r: CertRow) => <a className="mono" href={href.gateway(r.gateway.metadata.namespace, r.gateway.metadata.name)}>{r.gateway.metadata.namespace}/{r.gateway.metadata.name}</a> },
                { title: t("监听", "Listener"), render: (_, r: CertRow) => <span className="mono dim">{r.listener || "—"}{r.port !== undefined && ` :${r.port}`}</span> },
              ]} />
            </>
          )}
        </Async>
      </Panel>

      <EventOutputs />
    </>
  );
}

// ---------- 拦截页面 ----------

function Pages() {
  const { info } = useApp();
  return (
    <>
      <VisitorLook />
      {info.hostConfig ? <HostErrorPages /> : <ErrorPages />}
    </>
  );
}

// ---------- 系统信息 ----------

function System() {
  const { info, account, demo, backend } = useApp();
  const { t } = useLang();
  const gws = useLoad(() => backend.listGateways(), [backend]);
  const items: Gateway[] = gws.data?.items ?? [];
  const programmed = items.filter((g) => g.conditions?.find((c) => c.type === "Programmed")?.status === "True").length;
  const versions = [...new Set(items.map((g) => g.configVersion).filter((v): v is string => Boolean(v)))];
  return (
    <>
      <KpiRow items={[
        { icon: "server", label: t("网关", "Gateways"), value: gws.data ? items.length : undefined, foot: gws.data?.continue ? t("只数了第一页", "First page only") : t("当前账号可见的", "Visible to you"), missing: gws.error ? t("读取失败", "Could not load") : t("加载中", "Loading") },
        { icon: "check", tone: "ok", label: t("配置已下发", "Programmed"), value: gws.data ? programmed : undefined, foot: gws.data && (items.length - programmed > 0 ? t(`${items.length - programmed} 个没有下发`, `${items.length - programmed} not programmed`) : t("全部已下发", "All programmed")), missing: t("加载中", "Loading") },
        { icon: "layers", tone: versions.length > 1 ? "warn" : "brand", label: t("配置版本", "Config versions"), value: gws.data ? versions.length : undefined, foot: versions.length > 1 ? t("网关之间不一致", "Gateways differ") : versions.length === 1 ? t("各网关一致", "All the same") : t("网关还没报版本", "No version reported"), missing: t("加载中", "Loading") },
      ]} />
      <div className="row c2">
        <Panel title={t("控制面", "Control plane")}>
          <dl className="kv set-kv">
            <dt>{t("数据来源", "Data")}</dt><dd>{demo ? <Badge tone="warn">{t("示例数据，没有连接控制面", "Sample data, no control plane")}</Badge> : t("控制面管理接口", "Control plane API")}</dd>
            <dt>{t("运行模式", "Mode")}</dt><dd>{info.mode === "file" ? <Badge tone="muted" icon="list">{t("文件模式（传统环境）", "File mode (classic hosts)")}</Badge> : <Badge tone="info" icon="layers">Kubernetes</Badge>}</dd>
            <dt>{t("可修改", "Writable")}</dt><dd>{info.hostConfig ? <Badge tone="good">{t("是，在「站点与路由」改主机配置文件", "Yes: the host configuration file, under Sites and routes")}</Badge> : info.writable ? <Badge tone="good">{t("是", "Yes")}</Badge> : <Tooltip content={readOnlyText(info, t)}><span><Badge tone="muted" icon="lock">{t("否，只读", "No, read-only")}</Badge></span></Tooltip>}</dd>
            <dt>{t("事件存储", "Event store")}</dt><dd>{info.eventStore ? <Badge tone="good">{t("已配置", "Configured")}</Badge> : <Badge tone="warn">{t("未配置：事件页不可用", "Not configured: event pages unavailable")}</Badge>}</dd>
            <dt>{t("界面版本", "UI version")}</dt><dd className="mono">{UI_VERSION} <Badge tone="warn" icon={null}>{t("预览版", "preview")}</Badge></dd>
            <dt>{t("许可证", "License")}</dt><dd>AGPL-3.0</dd>
          </dl>
        </Panel>
        <Panel title={t("当前账号", "Signed in as")}>
          {account ? (
            <div className="set-me-card">
              <div className="set-name"><Avatar name={account.name} admin={account.role === "admin"} /><b className="mono">{account.name}</b>{account.role === "admin" ? <Badge tone="info" icon="key">{t("管理员", "Administrator")}</Badge> : <Badge tone="muted" icon="eye">{t("只读", "Viewer")}</Badge>}</div>
              <dl className="kv set-kv">
                {!info.hostConfig && <><dt>{t("命名空间", "Namespaces")}</dt><dd>{account.allNamespaces ? t("全部", "All") : account.namespaces.length ? <Chips items={account.namespaces} max={4} /> : t("无", "None")}</dd></>}
                <dt>{t("会话", "Session")}</dt><dd className="dim">{t("空闲 30 分钟或 12 小时后过期", "Ends after 30 minutes idle or 12 hours")}</dd>
              </dl>
            </div>
          ) : (
            <Empty>{demo ? t("示例模式没有登录。连接控制面并登录后，这里显示你的账号、角色和可访问的命名空间。", "No one is signed in with sample data. Signed in to a control plane, this shows your account, role and namespaces.") : t("没有账号信息。", "No account information.")}</Empty>
          )}
        </Panel>
      </div>
      <Panel title={t("网关状态", "Gateway health")} sub={t("每个网关的配置是否已交给代理，以及它报告的配置版本", "Whether each Gateway's configuration reached its proxies, and the version it reports")} actions={<Button size="small" type="text" href={href.gateways}>{t("全部网关", "All Gateways")} <I name="chev" /></Button>} flush>
        <Async state={gws}>
          {(d) => d.items.length === 0 ? <Empty>{t("没有可见的网关。部署 MXWAF 的网关并让它被控制面接管后，这里会列出它。", "No visible Gateways. Once a Gateway is managed by this control plane it is listed here.")}</Empty> : (
            <Table rowKey={(g: Gateway) => `${g.metadata.namespace}/${g.metadata.name}`} data={d.items} pagination={false} border={false} columns={[
              { title: t("网关", "Gateway"), render: (_, g: Gateway) => <a className="mono" href={href.gateway(g.metadata.namespace, g.metadata.name)}>{info.hostConfig ? g.metadata.name : `${g.metadata.namespace}/${g.metadata.name}`}</a> },
              { title: t("状态", "State"), render: (_, g: Gateway) => {
                const c = g.conditions?.find((x) => x.type === "Programmed");
                return c?.status === "True" ? <Badge tone="good">{t("已下发", "Programmed")}</Badge> : c?.status === "False" ? <Tooltip content={c.message ?? c.reason}><span><Badge tone="bad">{c.reason}</Badge></span></Tooltip> : <Badge tone="muted">{t("未知", "Unknown")}</Badge>;
              } },
              { title: t("配置版本", "Config version"), render: (_, g: Gateway) => g.configVersion ? <span className="set-name"><span className="mono">{g.configVersion}</span>{versions.length > 1 && <Badge tone="warn" icon={null}>{t("不一致", "Differs")}</Badge>}</span> : <span className="faint">—</span> },
              { title: t("监听", "Listeners"), render: (_, g: Gateway) => <span className="num dim">{(g.listeners ?? []).length}</span> },
            ]} />
          )}
        </Async>
      </Panel>
      <Backup />
    </>
  );
}

// The defaults tab is there only when the control plane keeps them; reached by its address
// anyway, it says so instead of showing values it does not have.
function DefaultsTab() {
  const { info } = useApp();
  const { t } = useLang();
  if (info.defaults) return <Defaults />;
  return (
    <Panel title={t("全局默认", "Defaults")}>
      <Empty kind="quiet">
        <b>{t("这个控制面没有全局默认值", "This control plane keeps no installation defaults")}</b>
        <div>{info.mode === "file" ? t("文件模式不支持在界面里设全局默认值，请在配置文件里改。", "File mode keeps no defaults here; change the configuration file.") : t("控制面版本较旧，或这个安装没有打开全局默认值。每条路由与网关使用内置默认值。", "The control plane is older, or this installation keeps no defaults. Every route and Gateway uses the built-in values.")}</div>
      </Empty>
    </Panel>
  );
}

export function Settings({ tab }: { tab: Tab }) {
  const { t } = useLang();
  const { info } = useApp();
  return (
    <>
      <PageHead title={t("通用设置", "Settings")} sub={info.hostConfig
        ? t("账号、IP 组、默认值、配额用量、拦截页面、流量统计、告警通知、审计、证书与系统状态", "Accounts, IP groups, defaults, quota usage, block page, traffic statistics, alert notifications, audit, certificates and system state")
        : t("账号、全局防护资源与默认值、配额用量、拦截页面、告警通知、审计、数据保留、证书、系统状态与 API 访问", "Accounts, shared protection resources and defaults, quota usage, block pages, alert notifications, audit, retention, certificates, system state and API access")} />
      <PageTabs active={tab} items={[
        { key: "accounts", label: t("账号管理", "Accounts"), href: href.settings("accounts") },
        { key: "protection", label: t("防护配置", "Protection"), href: href.settings("protection") },
        ...(info.defaults || info.hostConfig || tab === "defaults" ? [{ key: "defaults", label: t("全局默认", "Defaults"), href: href.settings("defaults") }] : []),
        { key: "quota", label: t("配额用量", "Quotas"), href: href.settings("quota") },
        { key: "pages", label: t("拦截页面", "Block page"), href: href.settings("pages") },
        ...(info.traffic?.switchable ? [{ key: "traffic", label: t("流量统计", "Traffic statistics"), href: href.settings("traffic") }] : []),
        { key: "alerting", label: t("告警通知", "Alert notifications"), href: href.settings("alerting") },
        { key: "audit", label: t("审计日志", "Audit log"), href: href.settings("audit") },
        { key: "retention", label: t("数据保留", "Retention"), href: href.settings("retention") },
        { key: "certificates", label: t("证书", "Certificates"), href: href.settings("certificates") },
        { key: "system", label: t("系统信息", "System"), href: href.settings("system") },
        { key: "api", label: t("API 访问", "API access"), href: href.settings("api") },
      ].filter((i) => !info.hostConfig || HOST_TABS.has(i.key as Tab) || (i.key === "api" && info.apiTokens))} />
      {info.hostConfig && !HOST_TABS.has(tab) && !(tab === "api" && info.apiTokens) ? <HostLacks /> : tab === "accounts" ? <Accounts /> : tab === "protection" ? (info.hostConfig ? <HostGroups /> : <Protection />) : tab === "defaults" ? (info.hostConfig ? <HostDefaults /> : <DefaultsTab />) : tab === "quota" ? <Quotas /> : tab === "pages" ? <Pages /> : tab === "traffic" ? (info.traffic?.switchable ? <TrafficSettings /> : <HostLacks />) : tab === "alerting" ? <Alerting /> : tab === "audit" ? <Audit /> : tab === "retention" ? <Retention /> : tab === "certificates" ? <Certificates /> : tab === "api" ? (info.apiTokens ? <HostTokens /> : <ApiAccess />) : <System />}
    </>
  );
}
