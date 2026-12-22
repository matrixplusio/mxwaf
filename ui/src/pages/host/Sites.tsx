import { Alert, Button, Input, InputNumber, Message, Radio, Select, Table, Tooltip } from "@arco-design/web-react";
import { useState, type ReactNode } from "react";
import type { HostFile } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { Badge, Drawer, Empty, Panel, Tip } from "../../components/ui.tsx";
import { useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { CITIES } from "../../lib/places.ts";
import {
  AccessFields,
  BackendFields,
  DrawerFoot,
  Endpoints,
  Field,
  Held,
  ModeBadge,
  ModeField,
  Problems,
  accessForm,
  accessProblems,
  backendForm,
  backendProblems,
  confirmConsoleEdit,
  endpointsOf,
  guardRemove,
  kindBadge,
  withAccess,
  withBackend,
  withEndpoints,
  type BackendForm,
  type EndpointRow,
  type Files,
  type T,
} from "./forms.tsx";
import { rememberedLayout, rememberLayout, SiteList, type SiteLayout } from "./SiteView.tsx";
import { redirectText } from "./sites.ts";
import { PARAM_FIELDS, TEMPLATES, formOf, paramProblems, rangeText, settingsOf, templateOf, type ParamForm } from "./listenerParams.ts";
import { hostProxyProblem, modeName, localWarning, proxyLocal, proxyWide } from "../settings/defaults.ts";
import {
  accessText,
  backendChanges,
  carriesConsole,
  clone,
  effectiveMode,
  endpointProblem,
  endpointsText,
  frontOf,
  frontRanges,
  hostnameProblem,
  isSplit,
  lines,
  listenerKind,
  matchText,
  nameProblem,
  pathProblem,
  portProblem,
  putListener,
  putRoute,
  removeListener,
  removeRoute,
  routeBackend,
  setFront,
  setMode,
  updateGateway,
  uploadedCa,
  uploadedCert,
  withKind,
  type Front,
  type HostDoc,
  type HostGateway,
  type HostListener,
  type HostRoute,
  type ListenerKind,
  type WafMode,
} from "./model.ts";


// What is being edited in a drawer: the gateway, a listener, or a route of one (null index:
// a new one).
type Editing =
  | { what: "gateway"; gi: number }
  | { what: "listener"; gi: number; li: number | null }
  | { what: "route"; gi: number; li: number; ri: number | null };


export function Sites({ doc, canWrite, dirty = false, onChange }: { doc: HostDoc; canWrite: boolean; dirty?: boolean; onChange: (d: HostDoc) => void }) {
  const { t } = useLang();
  const { backend } = useApp();
  const certs = useLoad(() => backend.hostFiles("certificates"), [backend]);
  const cas = useLoad(() => backend.hostFiles("cas"), [backend]);
  const files = { certs: certs.data?.items ?? [], cas: cas.data?.items ?? [] };
  const [editing, setEditing] = useState<Editing | null>(null);
  const [view, setView] = useState<"sites" | "advanced">("sites");
  const [layout, setLayout] = useState<SiteLayout>(rememberedLayout);
  const done = (d: HostDoc) => {
    onChange(d);
    setEditing(null);
    Message.info(t("已暂存，还没写进文件：点「检查并保存」才生效。", "Kept on this page, not yet written: Check and save makes it take effect."));
  };

  if (doc.gateways.length === 0) return <Panel title={t("站点", "Sites")}><Empty kind="quiet">{t("文件里还没有网关。", "The file has no gateway yet.")}</Empty></Panel>;
  const kept = (d: HostDoc) => {
    onChange(d);
    Message.info(t("已暂存，还没写进文件：点「检查并保存」才生效。", "Kept on this page, not yet written: Check and save makes it take effect."));
  };
  return (
    <Held.Provider value={dirty}>
      <div className="host-view">
        <Radio.Group type="button" value={view} onChange={setView}>
          <Radio value="sites">{t("按站点", "By site")}</Radio>
          <Radio value="advanced">{t("高级：网关、监听器、路由", "Advanced: gateways, listeners, routes")}</Radio>
        </Radio.Group>
        <Tip>{t("按站点配置会写回成监听器和路由；TCP 转发、多个端口、按路径分流等在「高级」里改。两边是同一份配置。", "Sites are written as listeners and routes; TCP forwards, other ports and per-path routing are edited under Advanced. Both show the same file.")}</Tip>
        {view === "sites" && (
          <Radio.Group type="button" size="small" className="host-layout" value={layout} onChange={(l: SiteLayout) => { setLayout(l); rememberLayout(l); }}>
            <Radio value="list">{t("列表", "List")}</Radio>
            <Radio value="cards">{t("卡片", "Cards")}</Radio>
          </Radio.Group>
        )}
      </div>
      {view === "sites" && doc.gateways.map((_, gi) => (
        <SiteList key={gi} doc={doc} gi={gi} files={files} canWrite={canWrite} layout={layout} onChange={kept} onGateway={() => setEditing({ what: "gateway", gi })} />
      ))}
      {view === "advanced" && doc.gateways.map((g, gi) => (
        <GatewayPanel key={gi} g={g} gi={gi} files={files} canWrite={canWrite} edit={setEditing}
          onRemoveListener={(li) => guardRemove(
            (g.listeners[li]?.routes ?? []).filter((r) => carriesConsole(r, window.location.hostname)).map((r) => r.name),
            () => onChange(removeListener(doc, gi, li)), t)}
          onRemoveRoute={(li, ri) => {
            const r = g.listeners[li]?.routes?.[ri];
            guardRemove(r && carriesConsole(r, window.location.hostname) ? [r.name] : [], () => onChange(removeRoute(doc, gi, li, ri)), t);
          }} />
      ))}
      {editing && <EditDrawer doc={doc} editing={editing} files={files} onClose={() => setEditing(null)} done={done} t={t} />}
    </Held.Provider>
  );
}

function EditDrawer({ doc, editing, files, onClose, done, t }: { doc: HostDoc; editing: Editing; files: Files; onClose: () => void; done: (d: HostDoc) => void; t: T }) {
  const g = doc.gateways[editing.gi];
  if (!g) return null;
  const groups = (doc.ipGroups ?? []).map((x) => x.name);
  switch (editing.what) {
    case "gateway":
      return <GatewayDrawer g={g} groups={groups} onClose={onClose} onDone={(n) => done(updateGateway(doc, editing.gi, n))} t={t} />;
    case "listener":
      return <ListenerDrawer g={g} li={editing.li} certs={files.certs} onClose={onClose} onDone={(l) => done(putListener(doc, editing.gi, editing.li, l))} t={t} />;
    case "route": {
      const l = g.listeners[editing.li];
      if (!l) return null;
      return <RouteDrawer g={g} l={l} ri={editing.ri} cas={files.cas} groups={groups} onClose={onClose} onDone={(r) => done(putRoute(doc, editing.gi, editing.li, editing.ri, r))} t={t} />;
    }
  }
}

function frontText(g: HostGateway, t: T): ReactNode {
  const ranges = frontRanges(g).join(", ");
  switch (frontOf(g)) {
    case "none": return t("没有前置负载均衡：客户端地址取自连接", "Nothing in front: the client's address is the connection's");
    case "l7": return <>{t("七层负载均衡（X-Forwarded-For）：", "Layer 7 balancer (X-Forwarded-For): ")}<span className="mono">{ranges}</span></>;
    case "l4": return <>{t("四层负载均衡（PROXY 协议）：", "Layer 4 balancer (PROXY protocol): ")}<span className="mono">{ranges}</span></>;
    case "both": return t("手工配置了七层与四层两种来源，界面按原样保留", "Both layer 7 and layer 4 sources, set by hand; kept as they are");
  }
}

function GatewayPanel({ g, gi, files, canWrite, edit, onRemoveListener, onRemoveRoute }: {
  g: HostGateway; gi: number; files: Files; canWrite: boolean; edit: (e: Editing) => void;
  onRemoveListener: (li: number) => void; onRemoveRoute: (li: number, ri: number) => void;
}) {
  const { t } = useLang();
  const gm = effectiveMode(g, undefined);
  return (
    <Panel
      className="host-gap"
      title={<span>{t("网关", "Gateway")} <span className="mono">{g.name}</span></span>}
      sub={<span className="host-sub"><ModeBadge mode={gm.mode} inherited={gm.inherited} /><span>{frontText(g, t)}</span>{accessText(g.access, t) && <Badge tone="info" icon="list">{accessText(g.access, t)}</Badge>}</span>}
      actions={canWrite && (
        <>
          <Button size="small" icon={<I name="sliders" />} onClick={() => edit({ what: "gateway", gi })}>{t("网关设置", "Gateway settings")}</Button>
          <Button size="small" type="primary" icon={<I name="plus" />} onClick={() => edit({ what: "listener", gi, li: null })}>{t("添加监听器", "Add a listener")}</Button>
        </>
      )}
    >
      {g.listeners.length === 0 && <Empty kind="quiet">{t("还没有监听器。", "No listeners yet.")}</Empty>}
      {g.listeners.map((l, li) => (
        <ListenerBlock key={li} g={g} l={l} files={files} canWrite={canWrite}
          onEdit={() => edit({ what: "listener", gi, li })} onRemove={() => onRemoveListener(li)}
          onAddRoute={() => edit({ what: "route", gi, li, ri: null })} onEditRoute={(ri) => edit({ what: "route", gi, li, ri })} onRemoveRoute={(ri) => onRemoveRoute(li, ri)} />
      ))}
    </Panel>
  );
}

function ListenerBlock({ g, l, files, canWrite, onEdit, onRemove, onAddRoute, onEditRoute, onRemoveRoute }: {
  g: HostGateway; l: HostListener; files: Files; canWrite: boolean;
  onEdit: () => void; onRemove: () => void; onAddRoute: () => void; onEditRoute: (ri: number) => void; onRemoveRoute: (ri: number) => void;
}) {
  const { t } = useLang();
  const kind = listenerKind(l);
  const certs = l.tls?.certificates ?? [];
  return (
    <section className="host-listener">
      <header>
        {kindBadge(kind)}
        <b className="mono">{l.name}</b>
        <span className="mono faint">:{l.port}</span>
        {kind === "https" && (
          <span className="host-certs">
            {certs.map((c, i) => {
              const f = uploadedCert(files.certs, c);
              return <Tooltip key={i} content={c.certFile}><span className="host-chip">{f ? f.name : t("手工配置的证书", "Certificate set by hand")}</span></Tooltip>;
            })}
          </span>
        )}
        {kind === "tcp" && <span className="mono">→ {endpointsText(routeBackend(l.tcp ?? {}))}</span>}
        <span className="grow" />
        {canWrite && (
          <>
            {kind !== "tcp" && <Button size="mini" icon={<I name="plus" />} onClick={onAddRoute}>{t("添加路由", "Add a route")}</Button>}
            <Button size="mini" type="text" onClick={onEdit}>{t("编辑", "Edit")}</Button>
            <Button size="mini" type="text" status="danger" onClick={onRemove}>{t("删除", "Remove")}</Button>
          </>
        )}
      </header>
      {kind === "tcp" && <p className="faint host-note">{t("四层转发，不经过 WAF", "Layer 4, not inspected")}<Tip>{t("只按监听器计连接数与字节数。", "Counted per listener in connections and bytes.")}</Tip></p>}
      {kind !== "tcp" && (
        <Table
          size="small"
          rowKey={(r) => r.name}
          pagination={false}
          noDataElement={<span className="faint">{t("还没有路由：访问这个端口会看到「MXWAF 已运行」欢迎页。", "No routes: this port shows the \"MXWAF is running\" welcome page.")}</span>}
          data={l.routes ?? []}
          columns={[
            { title: t("路由", "Route"), render: (_, r: HostRoute) => <b className="mono">{r.name}</b> },
            { title: t("匹配", "Match"), render: (_, r: HostRoute) => <span className="mono">{matchText(r)}</span> },
            {
              title: t("后端", "Backend"),
              render: (_, r: HostRoute) => {
                if (r.directResponse) return <span className="faint">{t("直接应答", "Direct response")}</span>;
                if (r.redirect) return <span className="faint">{t(`跳转 ${redirectText(r.redirect)}`, `Redirect ${redirectText(r.redirect)}`)}</span>;
                const b = routeBackend(r);
                return (
                  <span className="host-backend">
                    <span className="mono">{endpointsText(b)}</span>
                    {isSplit(r) && <Badge tone="muted" icon={null}>{t("按权重分流", "Split")}</Badge>}
                    {b?.tls && <Tooltip content={b.tls.systemCA ? t("用系统证书库校验", "Checked against the system store") : (uploadedCa(files.cas, b.tls.caFile)?.name ?? b.tls.caFile)}><Badge tone="good" icon="lock">HTTPS</Badge></Tooltip>}
                  </span>
                );
              },
            },
            { title: "WAF", render: (_, r: HostRoute) => { if (r.redirect) return <span className="faint">—</span>; const m = effectiveMode(g, r); return <ModeBadge mode={m.mode} inherited={m.inherited} />; } },
            { title: t("访问名单", "Access"), render: (_, r: HostRoute) => { const a = r.redirect ? "" : accessText(r.access, t); return a ? <Badge tone="info" icon="list">{a}</Badge> : <span className="faint">—</span>; } },
            ...(canWrite ? [{
              title: "",
              align: "right" as const,
              render: (_: unknown, __: HostRoute, ri: number) => (
                <span className="nowrap">
                  <Button size="mini" type="text" onClick={() => onEditRoute(ri)}>{t("编辑", "Edit")}</Button>
                  <Button size="mini" type="text" status="danger" onClick={() => onRemoveRoute(ri)}>{t("删除", "Remove")}</Button>
                </span>
              ),
            }] : []),
          ]}
        />
      )}
    </section>
  );
}

// --- the gateway --------------------------------------------------------------------------

function GatewayDrawer({ g, groups, onClose, onDone, t }: { g: HostGateway; groups: string[]; onClose: () => void; onDone: (g: HostGateway) => void; t: T }) {
  const was = frontOf(g);
  const [front, setFrontKind] = useState<Front>(was);
  const [ranges, setRanges] = useState(frontRanges(g).join("\n"));
  const [mode, setModeValue] = useState<WafMode | "">(g.waf?.mode ?? "");
  const [wasAccess] = useState(() => accessForm(g.access));
  const [access, setAccessForm] = useState(wasAccess);
  const list = lines(ranges);
  const problems = front === "l7" || front === "l4"
    ? [...(list.length ? [] : [t("至少填一个负载均衡的地址段", "Give at least one range of the balancer's addresses")]), ...list.flatMap((r) => { const p = hostProxyProblem(r, t); return p ? [`${r}：${p}`] : []; })]
    : [];
  problems.push(...accessProblems(access, t));
  const [wasParams] = useState<ParamForm>(() => formOf(g.settings));
  const [params, setParams] = useState<ParamForm>(wasParams);
  problems.push(...paramProblems(params, t));
  const [location, setLocation] = useState(g.location);
  const wide = list.filter((r) => proxyWide(r));
  const local = list.filter((r) => proxyLocal(r));
  const finish = () => {
    let out = front === "both" ? clone(g) : setFront(g, front, list);
    out = setMode(out, mode);
    out = withAccess(out, access);
    const settings = settingsOf(g.settings, params);
    if (settings) out.settings = settings;
    else delete out.settings;
    if (location) out.location = location;
    else delete out.location;
    onDone(out);
  };
  return (
    <Drawer title={<>{t("网关设置", "Gateway settings")} · <span className="mono">{g.name}</span></>} onClose={onClose}
      footer={<DrawerFoot onClose={onClose} onDone={finish} ok={problems.length === 0} />}>
      <Field title={t("前置负载均衡", "In front")} help={t("决定客户端地址从哪来：WAF 的按来源计数、黑白名单与事件都用它。只填负载均衡自己的地址段；填宽了，任何人都能伪造来源地址。", "Where the client's address comes from: the WAF's per-source counts, the allow and deny lists and the events all use it. List only the balancer's own addresses; too wide a range lets anyone forge where they come from.")}>
        <Radio.Group value={front} onChange={setFrontKind} direction="vertical">
          <Radio value="none">{t("没有：客户端直接连网关", "None: clients connect to the gateway")}</Radio>
          <Radio value="l7">{t("七层负载均衡（ALB、nginx 等）：信任这些地址发来的 X-Forwarded-For", "Layer 7 (an ALB, nginx…): trust X-Forwarded-For from these addresses")}</Radio>
          <Radio value="l4">{t("四层负载均衡（NLB 等）：这些地址发来的连接带 PROXY 协议头", "Layer 4 (an NLB…): connections from these addresses carry a PROXY header")}</Radio>
          {was === "both" && <Radio value="both">{t("保持手工配置的两种来源", "Keep both sources as set by hand")}</Radio>}
        </Radio.Group>
      </Field>
      {front === "l4" && <Alert type="warning" content={t("开了 PROXY 协议后，这些地址来的连接必须带 PROXY 头，否则会被断开；负载均衡那边要同时打开。", "With the PROXY protocol on, connections from these addresses must carry the header or they are closed; turn it on at the balancer as well.")} />}
      {(front === "l7" || front === "l4") && (
        <Field title={t("负载均衡的地址段", "The balancer's addresses")} help={t("每行一个地址或地址段，如 10.0.0.0/16。", "One address or range a line, as 10.0.0.0/16.")}>
          <Input.TextArea className="mono ta-grow" value={ranges} onChange={setRanges} />
        </Field>
      )}
      {local.length > 0 && (front === "l7" || front === "l4") && <Alert type="warning" content={localWarning(local, t)} />}
      {wide.length > 0 && (front === "l7" || front === "l4") && <Alert type="warning" content={t(`这些地址段很宽：${wide.join(", ")}。确认它们里面只有负载均衡。`, `These ranges are wide: ${wide.join(", ")}. Make sure only the balancer is in them.`)} />}
      <ModeField value={mode} onChange={setModeValue} inherit={t("默认（观察）", "Default (Observe)")} t={t} />
      <AccessFields form={access} set={setAccessForm} was={wasAccess} route={false} groups={groups} t={t} />
      <LocationField value={location} onChange={setLocation} t={t} />
      <ListenerParams form={params} was={wasParams} set={setParams} t={t} />
      <Problems list={problems} />
    </Drawer>
  );
}

// Where the sites are, picked from the built-in cities, for the dashboard's map. A location
// set by hand elsewhere stays as it is until another is picked.
function LocationField({ value, onChange, t }: { value: HostGateway["location"]; onChange: (l: HostGateway["location"]) => void; t: T }) {
  const { lang } = useLang();
  const key = (c: { lat: number; lon: number }) => `${c.lat},${c.lon}`;
  const known = value ? CITIES.find((c) => key(c) === key(value)) : undefined;
  const options = [
    ...(value && !known ? [{ label: value.name, value: key(value) }] : []),
    ...CITIES.map((c) => ({ label: `${lang === "zh" ? c.zh : c.en} · ${c.country}`, value: key(c) })),
  ];
  return (
    <Field title={t("站点位置", "Site location")} help={t("大屏地图上画防护站点的位置；不设就不画。", "Where the dashboard map draws the protected sites; unset draws none.")}>
      <Select showSearch allowClear placeholder={t("不设", "Not set")} value={value ? key(value) : undefined} options={options}
        onChange={(v: string | undefined) => {
          if (!v) return onChange(undefined);
          const c = CITIES.find((x) => key(x) === v);
          if (c) onChange({ ...(value ?? {}), name: lang === "zh" ? c.zh : c.en, country: c.country, lat: c.lat, lon: c.lon });
        }} />
    </Field>
  );
}

// The listener parameters, folded away: most gateways keep the built-in values.
function ListenerParams({ form, was, set, t }: { form: ParamForm; was: ParamForm; set: (f: ParamForm) => void; t: T }) {
  const edited = PARAM_FIELDS.some((f) => (f.kind === "duration" ? form[f.key].trim() !== was[f.key] : form[f.key] !== was[f.key]));
  const chosen = templateOf(form);
  // Opened at first when the gateway already has some set; after that it is the reader's.
  const [open] = useState(() => PARAM_FIELDS.some((f) => (f.kind === "duration" ? form[f.key] !== "" : form[f.key] !== undefined)));
  return (
    <details className="host-adv" open={open || undefined}>
      <summary>{t("连接参数（高级）", "Connection parameters (advanced)")}<Tip>{t("改了这些参数，网关会重建监听器，已打开的连接会逐步断开，属正常现象。缓冲区和最大连接数不在这里，由系统按内存自动计算。改长、改大或清空回默认（默认更宽时）算放宽，保存时要填原因。", "Changing these rebuilds the gateway's listeners: open connections end gradually, as expected. Buffers and the most connections are not here; they follow the memory. Longer, larger, or cleared back to a wider default counts as loosening and asks for a reason on save.")}</Tip></summary>
      <Field title={t("模板", "Template")}>
        <Select value={chosen ?? undefined} placeholder={t("已手动修改", "Changed by hand")} onChange={(k: string) => { const x = TEMPLATES.find((y) => y.key === k); if (x) set({ ...x.form }); }}
          options={TEMPLATES.map((x) => ({ value: x.key, label: `${t(x.zh, x.en)} · ${t(x.descZh, x.descEn)}` }))} />
      </Field>
      <div className="host-params">
        {PARAM_FIELDS.map((f) => (
          <Field key={f.key} title={t(f.zh, f.en)} help={t(`${f.helpZh}默认 ${f.def}，范围 ${rangeText(f, t)}。`, `${f.helpEn} Default ${f.def}, ${rangeText(f, t)}.`)}>
            {f.kind === "duration"
              ? <Input className="mono" size="small" allowClear placeholder={t(`默认 ${f.def}`, `Default ${f.def}`)} value={form[f.key]} onChange={(v) => set({ ...form, [f.key]: v.trim() })} />
              : <InputNumber className="mono" size="small" min={f.min} max={f.max} precision={0} placeholder={t(`默认 ${f.def}`, `Default ${f.def}`)} suffix={f.unitZh ? t(f.unitZh, f.unitEn ?? "") : undefined} value={form[f.key]} onChange={(v) => set({ ...form, [f.key]: typeof v === "number" ? v : undefined })} />}
          </Field>
        ))}
      </div>
      {edited && <span className="faint host-note">{t("保存后网关重建监听器，已打开的连接会逐步断开，属正常现象。", "Once saved the listeners are rebuilt; open connections end gradually, as expected.")}</span>}
    </details>
  );
}

// --- a listener ---------------------------------------------------------------------------

function ListenerDrawer({ g, li, certs, onClose, onDone, t }: { g: HostGateway; li: number | null; certs: HostFile[]; onClose: () => void; onDone: (l: HostListener) => void; t: T }) {
  const old = li === null ? undefined : g.listeners[li];
  const [name, setName] = useState(old?.name ?? "");
  const [port, setPort] = useState<number | undefined>(old?.port);
  const [kind, setKind] = useState<ListenerKind>(old ? listenerKind(old) : "http");
  const kept = (old?.tls?.certificates ?? []).filter((c) => !uploadedCert(certs, c));
  const [chosen, setChosen] = useState<string[]>((old?.tls?.certificates ?? []).flatMap((c) => uploadedCert(certs, c)?.name ?? []));
  const [eps, setEps] = useState<EndpointRow[]>(endpointsOf(routeBackend(old?.tcp ?? {})));
  const tcpSplit = old?.tcp ? isSplit(old.tcp) : false;
  const others = g.listeners.filter((_, i) => i !== li);

  const problems = [
    nameProblem(name, others.map((l) => l.name), t),
    portProblem(port, others.map((l) => l.port), t),
    kind === "https" && chosen.length + kept.length === 0 ? t("HTTPS 监听器至少选一张证书；先在「证书」里上传", "An HTTPS listener needs a certificate; upload one under Certificates first") : null,
    ...(kind === "tcp" && !tcpSplit ? eps.map((e) => endpointProblem(e, t)) : []),
  ].filter((p): p is string => p !== null);

  const finish = () => {
    let l: HostListener = withKind(old ? clone(old) : { name, port: port as number }, kind);
    l.name = name;
    l.port = port as number;
    if (kind === "https") {
      const byName = new Map(certs.map((f) => [f.name, f]));
      const fresh = chosen.flatMap((n) => {
        const f = byName.get(n);
        if (!f) return [];
        const prev = old?.tls?.certificates.find((c) => c.certFile === f.file);
        return [{ ...(prev ?? {}), certFile: f.file, keyFile: f.keyFile ?? "" }];
      });
      l.tls = { ...(l.tls ?? {}), certificates: [...kept, ...fresh] };
    }
    if (kind === "tcp" && !tcpSplit) {
      const tcp = l.tcp ?? { name };
      l = { ...l, tcp: { ...tcp, backend: withEndpoints(tcp.backend, name, eps) } };
    }
    onDone(l);
  };

  return (
    <Drawer title={li === null ? t("添加监听器", "Add a listener") : <>{t("编辑监听器", "Edit the listener")} · <span className="mono">{old?.name}</span></>} onClose={onClose}
      footer={<DrawerFoot onClose={onClose} onDone={finish} ok={problems.length === 0} />}>
      <Field title={t("名字", "Name")}><Input className="mono" value={name} onChange={(v) => setName(v.trim())} /></Field>
      <Field title={t("端口", "Port")} help={t("网关在本机所有地址上监听这个端口。", "The gateway listens on this port on every address of the host.")}>
        <InputNumber className="mono" min={1} max={65535} precision={0} value={port} onChange={(v) => setPort(typeof v === "number" ? v : undefined)} />
      </Field>
      <Field title={t("类型", "Kind")} help={t("HTTPS 由前面的负载均衡终结时选 HTTP，并在网关设置里填负载均衡的地址段。", "Pick HTTP when a balancer in front ends HTTPS, and list its addresses in the gateway settings.")}>
        <Radio.Group type="button" value={kind} onChange={setKind}>
          <Radio value="http">HTTP</Radio>
          <Radio value="https">{t("HTTPS（网关终结）", "HTTPS (ends here)")}</Radio>
          <Radio value="tcp">{t("TCP 四层转发", "TCP (layer 4)")}</Radio>
        </Radio.Group>
      </Field>
      {old && kind !== listenerKind(old) && <Alert type="warning" content={t("换类型会丢掉原来类型的配置（路由、证书或 TCP 后端）。", "Changing the kind drops what the old kind had (routes, certificates or the TCP backend).")} />}
            {kind === "https" && (
        <Field title={t("证书", "Certificates")} help={t("只能选上传过的证书；按请求的域名（SNI）挑选。", "Only uploaded certificates; the one for the requested name (SNI) is used.")}>
          <Select mode="multiple" value={chosen} onChange={setChosen} placeholder={t("选择证书", "Pick certificates")}
            options={certs.map((f) => ({ value: f.name, label: `${f.name}  ${(f.dnsNames ?? []).join(", ")}` }))} />
          {kept.length > 0 && <span className="faint">{t(`另有 ${kept.length} 张手工配置的证书，原样保留：`, `${kept.length} more set by hand, kept as they are: `)}<span className="mono">{kept.map((c) => c.certFile).join(", ")}</span></span>}
        </Field>
      )}
      {kind === "tcp" && (tcpSplit
        ? <Alert type="info" content={t("这个 TCP 监听器按权重分到多个后端，是手工配置的，界面只改名字与端口。", "This TCP listener splits by weight across backends, set by hand; the console changes only its name and port.")} />
        : (
          <Field title={t("转发到", "Forward to")} help={t("不经过 WAF；后端不能用 TLS（TLS 原样透传）。", "Not inspected by the WAF; no TLS to the backend (TLS passes through as it is).")}>
            <Endpoints rows={eps} onChange={setEps} t={t} />
          </Field>
        ))}
      <Problems list={problems} />
    </Drawer>
  );
}

// --- a route ------------------------------------------------------------------------------

function RouteDrawer({ g, l, ri, cas, groups, onClose, onDone, t }: { g: HostGateway; l: HostListener; ri: number | null; cas: HostFile[]; groups: string[]; onClose: () => void; onDone: (r: HostRoute) => void; t: T }) {
  const old = ri === null ? undefined : l.routes?.[ri];
  // A redirect forwards nowhere: it takes no backend, and WAF and access lists do not apply.
  const redirect = old?.redirect;
  const fixed = old !== undefined && (isSplit(old) || old.directResponse !== undefined || redirect !== undefined);
  const b = old ? routeBackend(old) : undefined;
  const [name, setName] = useState(old?.name ?? "");
  const [hosts, setHosts] = useState((old?.hostnames ?? []).join("\n"));
  const [exact, setExact] = useState(Boolean(old?.pathExact));
  const [path, setPath] = useState(old?.pathExact ?? old?.pathPrefix ?? "/");
  const [bf, setBf] = useState<BackendForm>(() => backendForm(b, cas));
  const [mode, setModeValue] = useState<WafMode | "">(old?.waf?.mode ?? "");
  const [wasAccess] = useState(() => accessForm(old?.access));
  const [access, setAccessForm] = useState(wasAccess);
  const others = (l.routes ?? []).filter((_, i) => i !== ri);
  const hostList = lines(hosts).map((h) => h.toLowerCase());

  const problems = [
    nameProblem(name, others.map((r) => r.name), t),
    ...hostList.map((h) => hostnameProblem(h, t)),
    pathProblem(path, t),
    ...(fixed ? [] : backendProblems(bf, t)),
    ...(redirect ? [] : accessProblems(access, t)),
  ].filter((p): p is string => typeof p === "string");

  const finish = () => {
    let r: HostRoute = old ? clone(old) : { name };
    r.name = name;
    if (hostList.length) r.hostnames = hostList;
    else delete r.hostnames;
    delete r.pathExact;
    delete r.pathPrefix;
    if (exact) r.pathExact = path;
    else r.pathPrefix = path;
    if (!fixed) r.backend = withBackend(r.backend, name, bf, cas);
    if (!redirect) {
      r = setMode(r, mode);
      r = withAccess(r, access);
    }
    const done = r;
    confirmConsoleEdit(old && carriesConsole(old, window.location.hostname) ? backendChanges(old, r) : [], () => onDone(done), t);
  };

  const inherit = effectiveMode(g, undefined);
  return (
    <Drawer title={ri === null ? <>{t("添加路由", "Add a route")} · <span className="mono">{l.name}</span></> : <>{t("编辑路由", "Edit the route")} · <span className="mono">{old?.name}</span></>} onClose={onClose}
      footer={<DrawerFoot onClose={onClose} onDone={finish} ok={problems.length === 0} />}>
      <Field title={t("名字", "Name")}><Input className="mono" value={name} onChange={(v) => setName(v.trim())} /></Field>
      <Field title={t("域名", "Host names")} help={t("每行一个，可用 *.example.com；不填则匹配所有域名。", "One a line, *.example.com allowed; none matches every name.")}>
        <Input.TextArea className="mono ta-grow" value={hosts} onChange={setHosts} />
      </Field>
      <Field title={t("路径", "Path")}>
        <span className="host-path">
          <Select value={exact ? "exact" : "prefix"} onChange={(v: string) => setExact(v === "exact")} options={[{ value: "prefix", label: t("前缀", "Prefix") }, { value: "exact", label: t("完全相同", "Exact") }]} style={{ width: 120 }} />
          <Input className="mono" value={path} onChange={setPath} />
        </span>
      </Field>
      {old?.method || old?.headers?.length || old?.query?.length
        ? <p className="faint host-note">{t("这条路由还有手工配置的方法、请求头或参数匹配，原样保留。", "This route also matches a method, headers or query set by hand; kept as they are.")}</p>
        : null}
      {fixed ? (
        <Alert type="info" content={redirect
          ? t(`这条路由把请求跳转（${redirectText(redirect)}），不转发；界面只改匹配，WAF 与访问名单对它不起作用。`, `This route redirects (${redirectText(redirect)}) and forwards nowhere; the console changes only its match, and WAF and access lists do not apply.`)
          : old?.directResponse
          ? t("这条路由直接应答，不转发，是手工配置的；界面只改匹配与 WAF。", "This route answers directly, set by hand; the console changes only its match and WAF.")
          : t("这条路由按权重分到多个后端，是手工配置的；界面只改匹配与 WAF。", "This route splits by weight across backends, set by hand; the console changes only its match and WAF.")} />
      ) : (
        <BackendFields form={bf} set={setBf} cas={cas} t={t} />
      )}
      {!redirect && <>
        <ModeField value={mode} onChange={setModeValue} inherit={t(`继承网关（${modeName(inherit.mode, t)}）`, `From the gateway (${modeName(inherit.mode, t)})`)} t={t} />
        <AccessFields form={access} set={setAccessForm} was={wasAccess} route groups={groups} t={t} />
      </>}
      <Problems list={problems} />
    </Drawer>
  );
}
