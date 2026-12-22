import { Alert, Button, Checkbox, Input, Modal, Select, Switch, Table, Tooltip } from "@arco-design/web-react";
import { useMemo, useState, type ReactNode } from "react";
import { I } from "../../components/icons.tsx";
import { Badge, Drawer, Empty, Panel, Tip } from "../../components/ui.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { modeName } from "../settings/defaults.ts";
import {
  AccessFields,
  BackendFields,
  DrawerFoot,
  Field,
  ModeBadge,
  ModeField,
  Problems,
  accessForm,
  accessProblems,
  backendForm,
  backendProblems,
  confirmConsoleEdit,
  guardRemove,
  withAccess,
  withBackend,
  type BackendForm,
  type Files,
  type T,
} from "./forms.tsx";
import {
  accessText,
  backendChanges,
  carriesConsole,
  clone,
  effectiveMode,
  endpointsText,
  hostnameProblem,
  lines,
  listenerKind,
  routeBackend,
  setMode,
  uploadedCa,
  uploadedCert,
  type BackendChange,
  type HostDoc,
  type HostGateway,
  type HostRoute,
  type WafMode,
} from "./model.ts";
import {
  applySite,
  backendOf,
  certsFor,
  forwarding,
  forwardsDiffer,
  isFixed,
  isHttpsRedirect,
  newBackendName,
  redirectText,
  removeSite,
  sitesOf,
  uncovered,
  type Site,
  type SiteChange,
  type SitePlan,
} from "./sites.ts";

// The sites view: one row a site (a set of host names), with where it is served, its
// certificate, its backend, and whether HTTP is sent on to HTTPS. An edit is written back as
// the listeners and routes under Advanced.

const page = () => window.location.hostname;

function consoleRoutes(s: Site): HostRoute[] {
  return s.routes.map((sr) => sr.route).filter((r) => carriesConsole(r, page()));
}

export function changeText(c: SiteChange, t: T): string {
  switch (c.what) {
    case "listener": return t(`新建监听器 ${c.listener}（端口 ${c.port}）`, `New listener ${c.listener} on port ${c.port}`);
    case "cert": return t(`监听器 ${c.listener} 加证书 ${c.name}`, `Listener ${c.listener} gets certificate ${c.name}`);
    case "add": return c.redirect ? t(`监听器 ${c.listener} 新增跳转路由 ${c.name}（跳到 HTTPS）`, `Listener ${c.listener}: new route ${c.name}, sending on to HTTPS`) : t(`监听器 ${c.listener} 新增路由 ${c.name}`, `Listener ${c.listener}: new route ${c.name}`);
    case "change": return c.redirect ? t(`监听器 ${c.listener} 路由 ${c.name} 改为跳到 HTTPS`, `Listener ${c.listener}: route ${c.name} now sends on to HTTPS`) : t(`监听器 ${c.listener} 修改路由 ${c.name}`, `Listener ${c.listener}: route ${c.name} changes`);
    case "remove": return t(`监听器 ${c.listener} 删除路由 ${c.name}`, `Listener ${c.listener}: route ${c.name} removed`);
    case "hosts": return t(`${c.count} 条路由改用新域名`, `${c.count} routes take the new host names`);
  }
}

// After an edit, the console routes it removes or whose way to the backend it changes.
function consoleImpact(before: Site | undefined, after: HostDoc, gi: number): { removed: string[]; changes: BackendChange[] } {
  const removed: string[] = [];
  const changes = new Set<BackendChange>();
  const g = after.gateways[gi];
  for (const sr of before?.routes ?? []) {
    if (!carriesConsole(sr.route, page())) continue;
    const now = g?.listeners.find((l) => l.name === sr.listener.name)?.routes?.find((r) => r.name === sr.route.name);
    if (!now) removed.push(sr.route.name);
    else for (const c of backendChanges(sr.route, now)) changes.add(c);
  }
  return { removed, changes: [...changes] };
}

function confirmImpact(impact: { removed: string[]; changes: BackendChange[] }, go: () => void, t: T) {
  if (impact.removed.length) guardRemove(impact.removed, go, t);
  else confirmConsoleEdit(impact.changes, go, t);
}

function Entries({ s }: { s: Site }) {
  const seen = new Map<string, ReactNode>();
  for (const sr of s.routes) {
    const l = sr.listener;
    if (seen.has(l.name)) continue;
    const https = listenerKind(l) === "https";
    const redirect = !https && s.http?.listener === l && isHttpsRedirect(s.http.route);
    seen.set(l.name, (
      <span key={l.name} className="host-chip">
        {https && <I name="lock" />}
        {https ? "HTTPS" : "HTTP"} <span className="mono">:{l.port}</span>
        {redirect && <span className="faint">{` → ${s.http?.route.redirect?.status ?? 301} HTTPS`}</span>}
      </span>
    ));
  }
  return <span className="host-certs">{[...seen.values()]}</span>;
}

function Certs({ s, files, t }: { s: Site; files: Files; t: T }) {
  const https = s.routes.filter((sr) => listenerKind(sr.listener) === "https");
  if (https.length === 0) return <span className="faint">—</span>;
  const l = https[0]!.listener;
  const uploaded = (l.tls?.certificates ?? []).flatMap((c) => uploadedCert(files.certs, c) ?? []);
  const byHand = (l.tls?.certificates ?? []).length - uploaded.length;
  const match = certsFor(uploaded, s.hosts);
  const missing = s.hosts.length > 0 && byHand === 0 ? uncovered(uploaded, s.hosts) : [];
  return (
    <span className="host-certs">
      {match.map((f) => <span key={f.name} className="host-chip">{f.name}</span>)}
      {byHand > 0 && match.length === 0 && <span className="host-chip">{t("手工配置的证书", "Set by hand")}</span>}
      {missing.length > 0 && <Tooltip content={missing.join(", ")}><Badge tone="bad" icon={null}>{t("证书不含这个域名", "No certificate for it")}</Badge></Tooltip>}
    </span>
  );
}

export type SiteLayout = "list" | "cards";

const LAYOUT_KEY = "mxwaf.host.sitesLayout";

export function rememberedLayout(): SiteLayout {
  try {
    return localStorage.getItem(LAYOUT_KEY) === "cards" ? "cards" : "list";
  } catch {
    // Storage off or blocked: the list.
    return "list";
  }
}

export function rememberLayout(l: SiteLayout): void {
  try {
    localStorage.setItem(LAYOUT_KEY, l);
  } catch {
    // Not remembered; the pick still holds for this visit.
  }
}

export function SiteList({ doc, gi, files, canWrite, layout, onChange, onGateway }: {
  doc: HostDoc; gi: number; files: Files; canWrite: boolean; layout: SiteLayout; onChange: (d: HostDoc) => void; onGateway: () => void;
}) {
  const { t } = useLang();
  const g = doc.gateways[gi]!;
  const sites = useMemo(() => sitesOf(g), [g]);
  const [editing, setEditing] = useState<{ site?: Site } | null>(null);
  const tcp = g.listeners.filter((l) => listenerKind(l) === "tcp").length;
  const gm = effectiveMode(g, undefined);
  const groups = (doc.ipGroups ?? []).map((x) => x.name);

  const toggleRedirect = (s: Site, on: boolean) => {
    const http = s.http?.listener.name ?? g.listeners.find((l) => listenerKind(l) === "http")?.name ?? null;
    const plan: SitePlan = {
      hosts: s.hosts,
      https: s.https ? { listener: s.https.listener.name } : null,
      http: { listener: http, redirect: on },
      certs: [],
      forward: (old, name) => {
        if (old) return clone(old);
        // Sent back to forwarding: as the HTTPS route does.
        const f = forwarding(s)?.route;
        const r: HostRoute = f ? { ...clone(f), name } : { name, pathPrefix: "/" };
        delete r.hostnames;
        return r;
      },
    };
    const { doc: next, changes } = applySite(doc, gi, s, plan);
    Modal.confirm({
      title: on ? t("HTTP 自动跳到 HTTPS", "Send HTTP on to HTTPS") : t("HTTP 不再跳转", "Stop sending HTTP on"),
      content: <ul className="host-list">{changes.map((c, i) => <li key={i}>{changeText(c, t)}</li>)}</ul>,
      onOk: () => confirmImpact(consoleImpact(s, next, gi), () => onChange(next), t),
    });
  };

  const hostsCell = (s: Site) => s.hosts.length
    ? <span className="mono host-hosts">{s.hosts.map((h) => <span key={h}>{h}</span>)}</span>
    : <span className="faint">{t("所有域名", "Every name")}</span>;
  const backendCell = (s: Site) => {
    const f = forwarding(s);
    const b = backendOf(s);
    const others = s.routes.filter((sr) => sr !== s.https && sr !== s.http);
    return (
      <span className="host-backend">
        {f?.route.directResponse ? <span className="faint">{t("直接应答", "Direct response")}</span> : <span className="mono">{b ? endpointsText(b) : "—"}</span>}
        {b?.tls && <Tooltip content={b.tls.systemCA ? t("用系统证书库校验", "Checked against the system store") : (uploadedCa(files.cas, b.tls.caFile)?.name ?? b.tls.caFile)}><Badge tone="good" icon="lock">HTTPS</Badge></Tooltip>}
        {others.length > 0 && <Tooltip content={others.map((sr) => `${sr.route.pathExact ?? sr.route.pathPrefix ?? "/"} → ${sr.route.redirect ? redirectText(sr.route.redirect) : endpointsText(routeBackend(sr.route))}`).join("\n")}><span className="faint">{t(`另有 ${others.length} 条路径`, `${others.length} more paths`)}</span></Tooltip>}
      </span>
    );
  };
  const wafCell = (s: Site) => { const m = effectiveMode(g, forwarding(s)?.route); return <ModeBadge mode={m.mode} inherited={m.inherited} />; };
  const accessCell = (s: Site) => { const a = accessText(forwarding(s)?.route.access, t); return a ? <Badge tone="info" icon="list">{a}</Badge> : <span className="faint">—</span>; };
  const redirectSwitch = (s: Site) => (
    <Switch size="small" checked={isHttpsRedirect(s.http?.route)} disabled={!canWrite || !s.https || isFixed(s)} onChange={(on) => toggleRedirect(s, on)} />
  );
  const actions = (s: Site) => (
    <span className="nowrap">
      <Button size="mini" type="text" onClick={() => setEditing({ site: s })}>{t("编辑", "Edit")}</Button>
      <Button size="mini" type="text" status="danger" onClick={() => guardRemove(consoleRoutes(s).map((r) => r.name), () => onChange(removeSite(doc, gi, s)), t)}>{t("删除", "Remove")}</Button>
    </span>
  );
  const redirectTip = t("打开后，HTTP 上这个站点的请求跳到同一地址的 HTTPS（默认 301）。", "On, HTTP requests for this site are sent on to the same address over HTTPS (301 by default).");

  return (
    <Panel
      className="host-gap"
      title={<span>{t("网关", "Gateway")} <span className="mono">{g.name}</span></span>}
      sub={<span className="host-sub"><ModeBadge mode={gm.mode} inherited={gm.inherited} />{accessText(g.access, t) && <Badge tone="info" icon="list">{accessText(g.access, t)}</Badge>}</span>}
      actions={canWrite && (
        <>
          <Button size="small" icon={<I name="sliders" />} onClick={onGateway}>{t("网关设置", "Gateway settings")}</Button>
          <Button size="small" type="primary" icon={<I name="plus" />} onClick={() => setEditing({})}>{t("添加站点", "Add a site")}</Button>
        </>
      )}
    >
      {sites.length === 0
        ? <Empty kind="quiet">{t("还没有站点：访问网关会看到「MXWAF 已运行」欢迎页。", "No sites yet: the gateway shows the \"MXWAF is running\" welcome page.")}</Empty>
        : layout === "cards" ? (
          <div className="apps">
            {sites.map((s) => (
              <div key={s.key || "*"} className="app-card host-site">
                <div className="hd">{hostsCell(s)}{wafCell(s)}</div>
                <dl className="host-site-meta">
                  <dt>{t("入口", "Served on")}</dt><dd><Entries s={s} /></dd>
                  <dt>{t("证书", "Certificate")}</dt><dd><Certs s={s} files={files} t={t} /></dd>
                  <dt>{t("后端", "Backend")}</dt><dd>{backendCell(s)}</dd>
                  <dt>{t("访问名单", "Access")}</dt><dd>{accessCell(s)}</dd>
                </dl>
                <div className="foot">
                  {redirectSwitch(s)}<span>{t("HTTP 跳 HTTPS", "HTTP to HTTPS")}</span><Tip>{redirectTip}</Tip>
                  <span className="grow" />
                  {canWrite && actions(s)}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <Table
            size="small"
            rowKey={(s) => s.key || "*"}
            pagination={false}
            data={sites}
            columns={[
              { title: t("站点", "Site"), render: (_, s: Site) => hostsCell(s) },
              { title: t("入口", "Served on"), render: (_, s: Site) => <Entries s={s} /> },
              { title: t("证书", "Certificate"), render: (_, s: Site) => <Certs s={s} files={files} t={t} /> },
              {
                title: t("后端", "Backend"),
                render: (_, s: Site) => backendCell(s),
              },
              { title: "WAF", render: (_, s: Site) => wafCell(s) },
              { title: t("访问名单", "Access"), render: (_, s: Site) => accessCell(s) },
              {
                title: <span>{t("HTTP 跳 HTTPS", "HTTP to HTTPS")}<Tip>{redirectTip}</Tip></span>,
                render: (_, s: Site) => redirectSwitch(s),
              },
              ...(canWrite ? [{
                title: "",
                align: "right" as const,
                render: (_: unknown, s: Site) => actions(s),
              }] : []),
            ]}
          />
        )}
      {tcp > 0 && <p className="faint host-note">{t(`另有 ${tcp} 个 TCP 四层转发，在「高级」里看和改。`, `${tcp} TCP forwards more; see and change them under Advanced.`)}</p>}
      {editing && <SiteDrawer doc={doc} gi={gi} g={g} site={editing.site} sites={sites} files={files} groups={groups}
        onClose={() => setEditing(null)} onDone={(d) => { setEditing(null); onChange(d); }} t={t} />}
    </Panel>
  );
}

const NEW = ":new";

function SiteDrawer({ doc, gi, g, site, sites, files, groups, onClose, onDone, t }: {
  doc: HostDoc; gi: number; g: HostGateway; site?: Site; sites: Site[]; files: Files; groups: string[];
  onClose: () => void; onDone: (d: HostDoc) => void; t: T;
}) {
  const httpsListeners = g.listeners.filter((l) => listenerKind(l) === "https");
  const httpListeners = g.listeners.filter((l) => listenerKind(l) === "http");
  const onKind = (k: "http" | "https") => site?.routes.some((sr) => listenerKind(sr.listener) === k) ?? false;
  const fwd = site ? forwarding(site) : undefined;
  const [hosts, setHosts] = useState((site?.hosts ?? []).join("\n"));
  const [httpsOn, setHttpsOn] = useState(site ? onKind("https") : true);
  const [httpsL, setHttpsL] = useState(site?.https?.listener.name ?? site?.routes.find((sr) => listenerKind(sr.listener) === "https")?.listener.name ?? httpsListeners[0]?.name ?? NEW);
  const [httpOn, setHttpOn] = useState(site ? onKind("http") : true);
  const [httpL, setHttpL] = useState(site?.http?.listener.name ?? site?.routes.find((sr) => listenerKind(sr.listener) === "http")?.listener.name ?? httpListeners[0]?.name ?? NEW);
  const [redirect, setRedirect] = useState(site ? isHttpsRedirect(site.http?.route) : true);
  const target = httpsListeners.find((l) => l.name === httpsL);
  const onTarget = (target?.tls?.certificates ?? []).flatMap((c) => uploadedCert(files.certs, c) ?? []);
  const [certs, setCerts] = useState<string[]>(() => certsFor(onTarget, site?.hosts ?? []).map((f) => f.name));
  const [bf, setBf] = useState<BackendForm>(() => backendForm(fwd ? routeBackend(fwd.route) : undefined, files.cas));
  const [mode, setModeValue] = useState<WafMode | "">(fwd?.route.waf?.mode ?? "");
  const [wasAccess] = useState(() => accessForm(fwd?.route.access));
  const [access, setAccessForm] = useState(wasAccess);
  const fixed = site ? isFixed(site) : false;

  const hostList = [...new Set(lines(hosts).map((h) => h.toLowerCase()))];
  const sorted = [...hostList].sort().join(",");
  const clash = sites.find((s) => s !== site && s.key === sorted);
  const forwards = httpsOn || (httpOn && !redirect);
  const chosen = files.certs.filter((f) => certs.includes(f.name));
  const byHand = (target?.tls?.certificates ?? []).length - onTarget.length;
  const missing = httpsOn && byHand === 0 ? uncovered([...onTarget, ...chosen], hostList) : [];

  const problems = [
    ...(site ? [] : hostList.length === 0 ? [t("至少填一个域名", "Give at least one host name")] : []),
    ...hostList.map((h) => hostnameProblem(h, t)),
    clash ? t(`已经有这个站点了：${clash.hosts.join(", ") || t("所有域名", "every name")}，去编辑它`, `That site is there already: ${clash.hosts.join(", ") || "every name"}; edit it`) : null,
    !httpsOn && !httpOn ? t("至少在 HTTP 或 HTTPS 上提供服务", "Serve on HTTP or HTTPS, at least") : null,
    httpOn && redirect && !httpsOn ? t("跳到 HTTPS 要先在 HTTPS 上提供服务", "Sending on to HTTPS needs the site on HTTPS") : null,
    httpsOn && !target && chosen.length === 0 ? t("新建 HTTPS 监听器要选一张证书；先在「证书」里上传", "A new HTTPS listener needs a certificate; upload one under Certificates first") : null,
    ...(forwards && !fixed ? backendProblems(bf, t) : []),
    ...accessProblems(access, t),
  ].filter((p): p is string => typeof p === "string");

  const backendName = (fwd ? routeBackend(fwd.route)?.name : undefined) ?? newBackendName(g, hostList);
  const plan: SitePlan = {
    hosts: hostList,
    https: httpsOn ? { listener: httpsL === NEW ? null : httpsL } : null,
    http: httpOn ? { listener: httpL === NEW ? null : httpL, redirect } : null,
    certs: chosen,
    forward: (old, name) => {
      let r: HostRoute = old ? clone(old) : { name, pathPrefix: "/" };
      r.backend = withBackend(old ? routeBackend(old) : undefined, old ? (routeBackend(old)?.name ?? backendName) : backendName, bf, files.cas);
      r = setMode(r, mode);
      return withAccess(r, access);
    },
  };
  // An existing site opened and kept as it is changes nothing, even where its HTTP and HTTPS
  // routes differ today (an edit would make them the same).
  const form = JSON.stringify([hostList, httpsOn, httpsL, httpOn, httpL, redirect, certs, bf, mode, access]);
  const [first] = useState(form);
  const untouched = site !== undefined && form === first;
  const result = problems.length === 0 && !fixed ? (untouched ? { doc, changes: [] } : applySite(doc, gi, site, plan)) : null;

  const finish = () => {
    if (!result || result.changes.length === 0) {
      onClose();
      return;
    }
    confirmImpact(consoleImpact(site, result.doc, gi), () => onDone(result.doc), t);
  };

  const inherit = effectiveMode(g, undefined);
  const listenerSelect = (value: string, set: (v: string) => void, list: typeof httpListeners, port: number) => (
    <Select size="small" value={value} onChange={set} style={{ width: 220 }}
      options={[...list.map((l) => ({ value: l.name, label: `${l.name} :${l.port}` })), { value: NEW, label: t(`新建（端口 ${port}）`, `New (port ${port})`) }]} />
  );
  return (
    <Drawer title={site ? <>{t("编辑站点", "Edit the site")} · <span className="mono">{site.hosts.join(", ") || t("所有域名", "every name")}</span></> : t("添加站点", "Add a site")} onClose={onClose}
      footer={<DrawerFoot onClose={onClose} onDone={finish} ok={problems.length === 0 && !fixed} />}>
      {fixed && <Alert type="info" content={t("这个站点按权重分流或直接应答，是手工配置的，请在「高级」里改。", "This site splits by weight or answers directly, set by hand; change it under Advanced.")} />}
      <Field title={t("域名", "Host names")} help={t("每行一个，可用 *.example.com。", "One a line, *.example.com allowed.")}>
        <Input.TextArea className="mono ta-grow" value={hosts} onChange={setHosts} placeholder="www.example.com" />
      </Field>
      <Field title={t("入口", "Served on")} help={t("同一个端口上的多个站点按域名区分。要别的端口，在「高级」里先加监听器。", "Sites on one port are told apart by host name. For another port, add a listener under Advanced first.")}>
        <span className="host-entry">
          <Checkbox checked={httpsOn} onChange={setHttpsOn}>HTTPS</Checkbox>
          {httpsOn && listenerSelect(httpsL, setHttpsL, httpsListeners, 443)}
        </span>
        <span className="host-entry">
          <Checkbox checked={httpOn} onChange={setHttpOn}>HTTP</Checkbox>
          {httpOn && listenerSelect(httpL, setHttpL, httpListeners, 80)}
        </span>
        {httpOn && (
          <span className="host-entry">
            <Switch size="small" checked={redirect} onChange={setRedirect} disabled={!httpsOn} />
            <span>{t("HTTP 自动跳到 HTTPS（301）", "Send HTTP on to HTTPS (301)")}</span>
          </span>
        )}
      </Field>
      {httpsOn && (
        <Field title={t("证书", "Certificate")} help={t("加到 HTTPS 监听器上；监听器上已有的证书保留。按请求的域名（SNI）挑选。", "Added to the HTTPS listener, which keeps the ones it has; the one for the requested name (SNI) is used.")}>
          <Select mode="multiple" value={certs} onChange={setCerts} placeholder={t("选择上传过的证书", "Pick an uploaded certificate")}
            options={files.certs.map((f) => {
              const fits = certsFor([f], hostList).length > 0;
              return { value: f.name, label: `${f.name}  ${(f.dnsNames ?? []).join(", ")}${fits ? t("（匹配）", " (fits)") : ""}` };
            })} />
          {byHand > 0 && <span className="faint">{t(`这个监听器另有 ${byHand} 张手工配置的证书，原样保留。`, `This listener has ${byHand} more set by hand, kept as they are.`)}</span>}
        </Field>
      )}
      {missing.length > 0 && <Alert type="warning" content={t(`没有证书含这些域名，浏览器会报证书错误：${missing.join(", ")}`, `No certificate carries these names; browsers will warn: ${missing.join(", ")}`)} />}
      {site && forwardsDiffer(site) && <Alert type="warning" content={t("这个站点的 HTTP 与 HTTPS 现在转发得不一样；保存后两边都按下面的设置。", "HTTP and HTTPS forward differently now; once kept, both follow the settings below.")} />}
      {forwards && !fixed && <BackendFields form={bf} set={setBf} cas={files.cas} t={t} />}
      <ModeField value={mode} onChange={setModeValue} inherit={t(`继承网关（${modeName(inherit.mode, t)}）`, `From the gateway (${modeName(inherit.mode, t)})`)} t={t} />
      <AccessFields form={access} set={setAccessForm} was={wasAccess} route groups={groups} t={t} />
      {result && (
        <Field title={t("将要改动", "What this changes")} help={t("站点写回成监听器和路由，可以在「高级」里看到。", "A site is written as listeners and routes, which Advanced shows.")}>
          {result.changes.length === 0
            ? <span className="faint">{t("没有改动", "Nothing")}</span>
            : <ul className="host-list">{result.changes.map((c, i) => <li key={i}>{changeText(c, t)}</li>)}</ul>}
        </Field>
      )}
      <Problems list={problems} />
    </Drawer>
  );
}
