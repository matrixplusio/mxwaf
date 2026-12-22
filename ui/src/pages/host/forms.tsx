import { Alert, Button, Input, InputNumber, Modal, Radio, Select } from "@arco-design/web-react";
import { createContext, useContext, type ReactNode } from "react";
import type { HostFile } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { Badge, Tip } from "../../components/ui.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { cidrProblem, problemText } from "../acl/cidr.ts";
import { modeName } from "../settings/defaults.ts";
import {
  WAF_MODES,
  clone,
  endpointProblem,
  hostnameProblem,
  lines,
  setAccess,
  uploadedCa,
  type BackendChange,
  type HostAccess,
  type HostBackend,
  type HostEndpoint,
  type ListenerKind,
  type WafMode,
} from "./model.ts";

// The pieces the host editor's drawers share: the advanced view (Sites.tsx) and the sites view
// (SiteView.tsx).

export type T = (zh: string, en: string) => string;

// Whether the page already holds edits not saved: a drawer opened then shows them as they
// stand, which looks like the file unless it says otherwise.
export const Held = createContext(false);

export function kindBadge(k: ListenerKind) {
  if (k === "https") return <Badge tone="good" icon="lock">HTTPS</Badge>;
  if (k === "tcp") return <Badge tone="info" icon="layers">TCP</Badge>;
  return <Badge tone="muted" icon={null}>HTTP</Badge>;
}

export function ModeBadge({ mode, inherited }: { mode: WafMode; inherited: boolean }) {
  const { t } = useLang();
  const tone = mode === "Block" ? "good" : mode === "Off" ? "bad" : "info";
  return <span className="host-mode"><Badge tone={tone} icon={null}>{modeName(mode, t)}</Badge>{inherited && <span className="faint">{t("继承", "inherited")}</span>}</span>;
}

export interface Files {
  certs: HostFile[];
  cas: HostFile[];
}

export function Field({ title, help, children }: { title: string; help?: ReactNode; children: ReactNode }) {
  return (
    <div className="host-f">
      <span>{title}{help && <Tip>{help}</Tip>}</span>
      {children}
    </div>
  );
}

export function Problems({ list }: { list: string[] }) {
  if (list.length === 0) return null;
  return <Alert type="error" content={<ul className="host-list">{list.map((p) => <li key={p}>{p}</li>)}</ul>} />;
}

export function DrawerFoot({ onClose, onDone, ok }: { onClose: () => void; onDone: () => void; ok: boolean }) {
  const { t } = useLang();
  const held = useContext(Held);
  return (
    <div className="host-actions">
      <Button type="primary" disabled={!ok} onClick={onDone}>{t("暂存", "Keep")}</Button>
      <Button onClick={onClose}>{t("取消", "Cancel")}</Button>
      {held
        ? <span className="host-held">{t("页面上还有没保存的改动，这里显示的是暂存的值。", "The page holds changes not saved; this shows them as kept.")}</span>
        : <span className="faint">{t("暂存后还要「检查并保存」才写进文件。", "Kept changes are written only by Check and save.")}</span>}
    </div>
  );
}

export function ModeField({ value, onChange, inherit, t }: { value: WafMode | ""; onChange: (m: WafMode | "") => void; inherit: string; t: T }) {
  return (
    <Field title={t("WAF 模式", "WAF mode")} help={t("建议先观察、确认没有误报再拦截。关闭后这里的请求不再检查。", "Observe first, and block once false positives are dealt with. Off inspects nothing here.")}>
      <Radio.Group type="button" value={value} onChange={onChange}>
        <Radio value="">{inherit}</Radio>
        {WAF_MODES.map((m) => <Radio key={m} value={m}>{modeName(m, t)}</Radio>)}
      </Radio.Group>
    </Field>
  );
}

// --- access lists -------------------------------------------------------------------------

export interface AccessForm {
  // "set": allow only the list; "none": nothing narrowed here; "all": an empty allow list set
  // by hand (nobody through), offered only when it is there.
  allowMode: "none" | "set" | "all";
  allow: string;
  deny: string;
  // IP groups by name (the file's ipGroups); a group in allowGroups makes an allow list.
  allowGroups: string[];
  denyGroups: string[];
}

export function accessForm(a: HostAccess | undefined): AccessForm {
  const allowGroups = a?.allowGroups ?? [];
  const allowMode = a?.allow === undefined && a?.allowGroups === undefined ? "none" : (a?.allow?.length ?? 0) > 0 || allowGroups.length > 0 ? "set" : "all";
  return { allowMode, allow: (a?.allow ?? []).join("\n"), deny: (a?.deny ?? []).join("\n"), allowGroups, denyGroups: a?.denyGroups ?? [] };
}

export function accessProblems(f: AccessForm, t: T): string[] {
  const bad = (list: string[]) => list.flatMap((e) => { const p = cidrProblem(e); return p ? [t(`${e}：${problemText(p, t)}`, `${e}: ${problemText(p, t)}`)] : []; });
  return [
    ...(f.allowMode === "set" && lines(f.allow).length === 0 && f.allowGroups.length === 0 ? [t("放行名单至少填一个地址或选一个 IP 组；要全部拒绝请在主机上手工配置", "List at least one address or group to allow; to refuse everyone, set it by hand on the host")] : []),
    ...(f.allowMode === "set" ? bad(lines(f.allow)) : []),
    ...bad(lines(f.deny)),
  ];
}

export function withAccess<O extends { access?: HostAccess }>(o: O, f: AccessForm): O {
  const addresses = lines(f.allow);
  // Only groups: no address list, as an empty one would read as "nobody" by itself.
  const allow = f.allowMode === "none" ? null : f.allowMode === "all" ? [] : addresses.length === 0 && f.allowGroups.length > 0 ? null : addresses;
  const allowGroups = f.allowMode === "none" || f.allowGroups.length === 0 ? null : f.allowGroups;
  return setAccess(o, allow, lines(f.deny), { allow: allowGroups, deny: f.denyGroups });
}

export function AccessFields({ form, set, was, route, groups, t }: { form: AccessForm; set: (f: AccessForm) => void; was: AccessForm; route: boolean; groups: string[]; t: T }) {
  // Names the file has, and any named here that it lacks (the server refuses those).
  const names = [...new Set([...groups, ...form.allowGroups, ...form.denyGroups])];
  const groupSelect = (value: string[], onChange: (v: string[]) => void) => names.length === 0 ? null : (
    <Select mode="multiple" size="small" allowClear value={value} onChange={onChange} placeholder={t("选择 IP 组（可选）", "IP groups (optional)")}
      options={names.map((n) => ({ label: groups.includes(n) ? n : t(`${n}（不存在）`, `${n} (missing)`), value: n }))} />
  );
  return (
    <>
      <Field title={t("放行名单", "Allow list")} help={route
        ? t("设了就只放行名单里的地址，并取代网关的放行名单；名单要落在网关放行的范围内。不设则沿用网关的。", "When set, only these addresses get through, in place of the gateway's allow list, and within it. Unset, the gateway's applies.")
        : t("设了就只放行名单里的地址。客户端地址按「前置负载均衡」的设置得出。", "When set, only these addresses get through. The client's address is worked out as In front says.")}>
        <Radio.Group value={form.allowMode} onChange={(v: AccessForm["allowMode"]) => set({ ...form, allowMode: v })}>
          <Radio value="none">{route ? t("沿用网关", "As the gateway") : t("不限制", "No limit")}</Radio>
          <Radio value="set">{t("只放行这些地址", "Only these addresses")}</Radio>
          {was.allowMode === "all" && <Radio value="all">{t("全部拒绝（手工配置的空名单）", "Nobody (an empty list set by hand)")}</Radio>}
        </Radio.Group>
        {form.allowMode === "set" && <Input.TextArea className="mono ta-grow" value={form.allow} onChange={(v) => set({ ...form, allow: v })} placeholder="203.0.113.0/24" />}
        {form.allowMode === "set" && groupSelect(form.allowGroups, (v) => set({ ...form, allowGroups: v }))}
      </Field>
      <Field title={t("拒绝名单", "Deny list")} help={route
        ? t("每行一个地址或网段。与网关的拒绝名单叠加：路由去不掉网关拒绝的地址。", "One address or range a line. Added to the gateway's: a route cannot lift what the gateway refuses.")
        : t("每行一个地址或网段，这些来源一律拒绝。", "One address or range a line; these sources are refused.")}>
        <Input.TextArea className="mono ta-grow" value={form.deny} onChange={(v) => set({ ...form, deny: v })} />
        {groupSelect(form.denyGroups, (v) => set({ ...form, denyGroups: v }))}
      </Field>
    </>
  );
}

// --- endpoints ----------------------------------------------------------------------------

export interface EndpointRow {
  host: string;
  port?: number;
}

export function Endpoints({ rows, onChange, t }: { rows: EndpointRow[]; onChange: (r: EndpointRow[]) => void; t: T }) {
  const set = (i: number, p: Partial<EndpointRow>) => onChange(rows.map((r, j) => (j === i ? { ...r, ...p } : r)));
  return (
    <div className="host-eps">
      {rows.map((r, i) => (
        <div key={i} className="host-ep">
          <Input className="mono" placeholder={t("地址，如 10.0.0.21", "Address, as 10.0.0.21")} value={r.host} onChange={(v) => set(i, { host: v.trim() })} />
          <InputNumber className="mono" placeholder={t("端口", "Port")} min={1} max={65535} precision={0} value={r.port} onChange={(v) => set(i, { port: typeof v === "number" ? v : undefined })} />
          <Button type="text" icon={<I name="close" />} disabled={rows.length === 1} onClick={() => onChange(rows.filter((_, j) => j !== i))} aria-label={t("移除", "Remove")} />
        </div>
      ))}
      <Button size="small" type="text" icon={<I name="plus" />} onClick={() => onChange([...rows, { host: "" }])}>{t("再加一个地址", "Another address")}</Button>
    </div>
  );
}

export function endpointsOf(b: HostBackend | undefined): EndpointRow[] {
  return b?.endpoints.length ? b.endpoints.map((e) => ({ host: e.host, port: e.port })) : [{ host: "" }];
}

// The backend with these endpoints, the rest of it (a hand-written tls included) kept.
export function withEndpoints(b: HostBackend | undefined, name: string, rows: EndpointRow[]): HostBackend {
  const old = new Map((b?.endpoints ?? []).map((e) => [`${e.host}:${e.port}`, e]));
  const endpoints = rows.map((r): HostEndpoint => ({ ...(old.get(`${r.host}:${r.port}`) ?? {}), host: r.host, port: r.port as number }));
  return { ...(b ? clone(b) : {}), name: b?.name ?? name, endpoints };
}

// Removing a route that may carry this console (carriesConsole) asks first: once saved, the
// console is out of reach through the gateway. Anything else is removed at once, as before.
export function guardRemove(routes: string[], remove: () => void, t: T) {
  if (routes.length === 0) {
    remove();
    return;
  }
  Modal.confirm({
    title: t("这里可能承载控制台", "This may carry the console"),
    content: t(
      `要删的路由 ${routes.join("、")} 可能承载控制台。删掉并保存后经网关会进不了控制台，只能上主机改配置文件或用 SSH 转发进来。确定删除？`,
      `The route ${routes.join(", ")} may carry the console. Once removed and saved, the console is out of reach through the gateway; only the host's file or an SSH tunnel gets you back. Remove it?`),
    okText: t("确定删除", "Remove it"),
    okButtonProps: { status: "danger" },
    cancelText: t("取消", "Cancel"),
    onOk: remove,
  });
}

export type TlsChoice = "off" | "system" | "ca";

// The CA select's value for a CA file set at install, not one uploaded here. Uploaded names
// never start with a colon.
export const HAND_CA = ":hand";


// --- the backend --------------------------------------------------------------------------

export interface BackendForm {
  eps: EndpointRow[];
  tls: TlsChoice;
  // The uploaded CA's name, or HAND_CA.
  ca?: string;
  sni: string;
  // A CA file set at install, not one uploaded here.
  handCa?: string;
}

export function backendForm(b: HostBackend | undefined, cas: HostFile[]): BackendForm {
  const handCa = b?.tls?.caFile && !uploadedCa(cas, b.tls.caFile) ? b.tls.caFile : undefined;
  return {
    eps: endpointsOf(b),
    tls: !b?.tls ? "off" : b.tls.systemCA ? "system" : "ca",
    ca: handCa ? HAND_CA : uploadedCa(cas, b?.tls?.caFile)?.name,
    sni: b?.tls?.serverName ?? "",
    handCa,
  };
}

export function backendProblems(f: BackendForm, t: T): string[] {
  return [
    ...f.eps.map((e) => endpointProblem(e, t)),
    f.tls === "ca" && !f.ca ? t("选一个上传过的 CA，或改用系统证书库", "Pick an uploaded CA, or the system store") : null,
    f.tls !== "off" && (f.sni ? (f.sni.startsWith("*.") ? t("后端域名不能是通配符", "The backend's name cannot be a wildcard") : hostnameProblem(f.sni, t)) : t("到后端用 HTTPS 时要填后端证书上的域名", "HTTPS to the backend needs the name on its certificate")),
  ].filter((p): p is string => typeof p === "string");
}

// The backend as the form has it, the rest of it (a hand-written field) kept.
export function withBackend(b: HostBackend | undefined, name: string, f: BackendForm, cas: HostFile[]): HostBackend {
  const nb = withEndpoints(b, name, f.eps);
  if (f.tls === "off") delete nb.tls;
  else {
    const next = { ...(nb.tls ?? {}) };
    delete next.caFile;
    delete next.systemCA;
    if (f.tls === "system") next.systemCA = true;
    else next.caFile = f.ca === HAND_CA ? f.handCa : cas.find((x) => x.name === f.ca)?.file;
    next.serverName = f.sni.toLowerCase();
    nb.tls = next;
  }
  return nb;
}

export function BackendFields({ form, set, cas, t }: { form: BackendForm; set: (f: BackendForm) => void; cas: HostFile[]; t: T }) {
  return (
    <>
      <Field title={t("转发到", "Forward to")} help={t("多个地址时轮流转发。", "Several addresses take turns.")}>
        <Endpoints rows={form.eps} onChange={(eps) => set({ ...form, eps })} t={t} />
      </Field>
      <Field title={t("到后端用 HTTPS", "HTTPS to the backend")} help={t("后端证书一定校验，不能跳过。", "The backend's certificate is always checked; there is no skipping it.")}>
        <Radio.Group type="button" value={form.tls} onChange={(tls: TlsChoice) => set({ ...form, tls })}>
          <Radio value="off">{t("不用（HTTP）", "No (HTTP)")}</Radio>
          <Radio value="system">{t("用，系统证书库校验", "Yes, the system store")}</Radio>
          <Radio value="ca">{t("用，上传的 CA 校验", "Yes, an uploaded CA")}</Radio>
        </Radio.Group>
      </Field>
      {form.tls === "ca" && (
        <Field title="CA">
          <Select value={form.ca} onChange={(ca: string) => set({ ...form, ca })} placeholder={t("选择上传过的 CA", "Pick an uploaded CA")}
            options={[
              ...(form.handCa ? [{ value: HAND_CA, label: `${t("安装时配置", "Set at install")}  ${form.handCa}` }] : []),
              ...cas.map((f) => ({ value: f.name, label: `${f.name}  ${(f.subjects ?? []).join(", ")}` })),
            ]} />
        </Field>
      )}
      {form.tls !== "off" && (
        <Field title={t("后端证书上的域名（SNI）", "The backend's name (SNI)")} help={t("作为 SNI 发给后端，后端证书上必须有这个域名。", "Sent as SNI; the backend's certificate must carry this name.")}>
          <Input className="mono" value={form.sni} onChange={(v) => set({ ...form, sni: v.trim() })} />
        </Field>
      )}
    </>
  );
}

// An edit to how a route that may carry this console reaches its backend asks first
// (carriesConsole): a wrong one locks the operator out through the gateway.
export function confirmConsoleEdit(changes: BackendChange[], go: () => void, t: T) {
  if (changes.length === 0) {
    go();
    return;
  }
  const what: Record<BackendChange, string> = {
    endpoints: t("转发地址", "the addresses"),
    tlsOff: t("关掉到后端的 HTTPS", "HTTPS to the backend turned off"),
    tlsOn: t("打开到后端的 HTTPS", "HTTPS to the backend turned on"),
    ca: t("校验后端用的 CA", "the CA that checks the backend"),
    sni: t("后端证书上的域名", "the backend's name"),
  };
  Modal.confirm({
    title: t("这条路由可能承载控制台", "This route may carry the console"),
    content: t(
      `改了：${changes.map((c) => what[c]).join("、")}。改错后经网关会进不了控制台，只能上主机改配置文件或用 SSH 转发进来。确定这样改？`,
      `Changed: ${changes.map((c) => what[c]).join(", ")}. A wrong edit locks you out of the console through the gateway; only the host's file or an SSH tunnel gets you back. Go ahead?`),
    okText: t("确定修改", "Change it"),
    okButtonProps: { status: "danger" },
    cancelText: t("再看看", "Back"),
    onOk: go,
  });
}
