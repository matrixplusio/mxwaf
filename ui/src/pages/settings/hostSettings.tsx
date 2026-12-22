import { Alert, Button, Input, InputNumber, Select } from "@arco-design/web-react";
import { useEffect, useState, type ReactNode } from "react";
import { Async, Panel, Tip } from "../../components/ui.tsx";
import { PagePreview } from "./pagePreview.tsx";
import { isGlobalAdmin, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { href } from "../../lib/route.ts";
import { setUnsaved } from "../../lib/unsaved.ts";
import { SaveBar, Standing } from "../host/Host.tsx";
import { asDoc, sameDoc, type HostDoc } from "../host/model.ts";
import { formatBytes, levelName, modeName, UNIT_BYTES, type Unit, hostProxyProblem, proxyLines, localWarning, proxyLocal, proxyWide } from "./defaults.ts";
import {
  bodyBytes, ERROR_STATUSES, ERROR_TYPES, HOST_LEVELS, HOST_MODES, inspectProblem, inspectUnit, MAX_ERROR_BODY, MAX_INSPECT, MAX_PROXIES, MIN_INSPECT,
  pageProblems, routesFollowing, setPages, setProxies, setWaf, sharedPages, sharedProxies, sharedWaf, type ErrorPage, type Shared, type WafField,
} from "./hostDefaults.ts";

// The global defaults and error pages of the host edition: fields of the configuration file
// (/etc/mxwaf/mxwaf.json), edited here and saved as the "Sites and routes" page saves it,
// checked by the control plane, with a reason for what relaxes.

type Edit = (doc: HostDoc, set: (d: HostDoc) => void, canWrite: boolean) => ReactNode;

export function HostDocEdit({ title, sub, edit }: { title: string; sub: ReactNode; edit: Edit }) {
  const { t } = useLang();
  const { backend, account, demo } = useApp();
  const config = useLoad(() => backend.hostConfig(), [backend]);
  const canWrite = isGlobalAdmin(account, demo);
  return (
    <Async state={config}>
      {(c) => {
        const loaded = c.document ? asDoc(c.document) : null;
        if (!loaded) {
          return (
            <Panel title={title}>
              <Alert type="warning" content={<>{t("配置文件的结构界面认不出，只能在主机上手工编辑，或到", "The console does not follow the file's shape; edit it by hand on the host, or see ")}<a href={href.host("sites")}>{t("「站点与路由」", "Sites and routes")}</a>{t("查看。", ".")}</>} />
            </Panel>
          );
        }
        return <Draft key={c.digest} title={title} sub={sub} loaded={loaded} base={c.digest} canWrite={canWrite} edit={edit} reload={config.reload} standing={<Standing config={c} />} />;
      }}
    </Async>
  );
}

function Draft({ title, sub, loaded, base, canWrite, edit, reload, standing }: { title: string; sub: ReactNode; loaded: HostDoc; base: string; canWrite: boolean; edit: Edit; reload: () => void; standing: ReactNode }) {
  const { t } = useLang();
  const [draft, setDraft] = useState<HostDoc>(loaded);
  // A discard remounts the form, so fields with text of their own start over too.
  const [round, setRound] = useState(0);
  const dirty = !sameDoc(draft, loaded);
  useEffect(() => setUnsaved(dirty), [dirty]);
  useEffect(() => () => setUnsaved(false), []);
  return (
    <>
      {standing}
      <Panel title={<>{title}<Tip>{sub}{"\n"}{t("保存在本机配置里，与「站点与路由」改的是同一份；每次保存都记进审计日志，旧版本留在历史版本里。", "Kept in the host configuration, the same one Sites and routes edits; every save is audited and the old version stays under History.")}</Tip></>}
        sub={canWrite ? undefined : t("只读", "Read only")}>
        <div key={round}>{edit(draft, setDraft, canWrite)}</div>
      </Panel>
      {canWrite && <SaveBar draft={draft} dirty={dirty} base={base} onDiscard={() => { setDraft(loaded); setRound((r) => r + 1); }} reload={reload} />}
    </>
  );
}

// A state worth seeing at once (not an explanation): shown under the field, or nothing.
function Note({ children }: { children: ReactNode }) {
  return children ? <span className="faint set-help">{children}</span> : null;
}

function sharedNote(s: Shared<unknown>, t: (zh: string, en: string) => string): string | null {
  return s.kind === "mixed" ? t("各网关不同；在这里保存会把所有网关改成同一个值。", "The gateways differ; a save here gives them all one value.") : null;
}

// ---------- defaults ----------

export function HostDefaults() {
  const { t } = useLang();
  return (
    <HostDocEdit
      title={t("全局默认", "Global defaults")}
      sub={t("网关级 WAF 设置：没有自己设置的路由都跟着它", "The gateways' WAF settings: every route without its own follows them")}
      edit={(doc, set, canWrite) => <DefaultsForm doc={doc} set={set} canWrite={canWrite} />}
    />
  );
}

function DefaultsForm({ doc, set, canWrite }: { doc: HostDoc; set: (d: HostDoc) => void; canWrite: boolean }) {
  const { t } = useLang();
  const mode = sharedWaf(doc, "mode");
  const level = sharedWaf(doc, "level");
  const inspect = sharedWaf(doc, "inspectBodyBytes");
  const proxies = sharedProxies(doc);
  const [proxyText, setProxyText] = useState(proxies.kind === "same" ? proxies.value.join("\n") : "");
  const lines = proxyLines(proxyText);
  const proxyBad = lines.map((l) => ({ l, p: hostProxyProblem(l, t) })).filter((x) => x.p !== null);
  const wide = lines.filter((l) => proxyWide(l));
  const local = lines.filter((l) => proxyLocal(l));
  const bytes = inspect.kind === "same" && typeof inspect.value === "number" ? inspect.value : undefined;
  const inspectIssue = inspectProblem(bytes, t);
  // The unit typed in stays while the value is a whole number of it.
  const [chosenUnit, setUnit] = useState<Unit>(() => (bytes === undefined ? "KiB" : inspectUnit(bytes)));
  const unit: Unit = bytes === undefined || bytes % UNIT_BYTES[chosenUnit] === 0 ? chosenUnit : inspectUnit(bytes);
  const amount = bytes === undefined ? undefined : bytes / UNIT_BYTES[unit];

  const UNSET = "";
  const pick = (s: Shared<string | number>): string => (s.kind === "same" ? String(s.value) : UNSET);
  const following = (f: WafField) => {
    const r = routesFollowing(doc, f);
    return r.total === 0 ? null : t(`${r.total} 条路由中有 ${r.following} 条没有自己的设置，跟着这里。`, `${r.following} of ${r.total} routes have none of their own and follow this.`);
  };
  const choice = (field: WafField, s: Shared<string | number>, options: { label: string; value: string }[]) => (
    <Select size="small" disabled={!canWrite} value={pick(s)} placeholder={t("各网关不同", "The gateways differ")}
      onChange={(v: string) => set(setWaf(doc, field, v === UNSET ? undefined : v))}
      options={[{ label: t("不设置（用内置默认）", "Unset (the built-in default)"), value: UNSET }, ...options]} />
  );

  return (
    <div className="set-form set-hd">
      <div className="set-f"><span>{t("默认防护模式", "Default mode")}{following("mode") && <Tip>{following("mode")}</Tip>}</span>
        {choice("mode", mode, HOST_MODES.map((m) => ({ label: modeName(m, t), value: m })))}
        <Note>{mode.kind === "same" && mode.value === "Off" ? t("网关现在是「关闭」；要关请在单条路由上关。", "The gateways are Off now; turn it off on single routes.") : sharedNote(mode, t)}</Note>
      </div>
      <div className="set-f"><span>{t("CRS 级别", "CRS level")}{following("level") && <Tip>{following("level")}</Tip>}</span>
        {choice("level", level, HOST_LEVELS.map((l) => ({ label: levelName(l, t), value: l })))}
        <Note>{sharedNote(level, t)}</Note>
      </div>
      <div className="set-f"><span>{t("检查上限", "Inspection limit")}<Tip>{t("1 字节到 16 MiB；请求体超过它的部分不检查（放行并记录）。", "1 byte to 16 MiB; past it a body is not inspected (let through and recorded).")}{following("inspectBodyBytes") && <>{"\n"}{following("inspectBodyBytes")}</>}</Tip></span>
        <div className="set-row">
          <InputNumber size="small" disabled={!canWrite} style={{ width: 200 }} min={Math.max(1, MIN_INSPECT / UNIT_BYTES[unit])} max={MAX_INSPECT / UNIT_BYTES[unit]} precision={0}
            placeholder={inspect.kind === "mixed" ? t("各网关不同", "The gateways differ") : t("不设置（用内置默认）", "Unset (the built-in default)")}
            value={amount} error={inspectIssue !== null}
            onChange={(n) => set(setWaf(doc, "inspectBodyBytes", typeof n === "number" ? n * UNIT_BYTES[unit] : undefined))} />
          <Select size="small" disabled={!canWrite} style={{ width: 90 }} value={unit}
            onChange={(u: Unit) => { setUnit(u); if (amount !== undefined) set(setWaf(doc, "inspectBodyBytes", amount * UNIT_BYTES[u])); }}
            options={(["B", "KiB", "MiB"] as Unit[]).map((u) => ({ label: u === "B" ? t("字节", "bytes") : u, value: u }))} />
          {bytes !== undefined && <span className="faint">{formatBytes(bytes)}</span>}
          {canWrite && bytes !== undefined && <Button size="mini" type="text" onClick={() => set(setWaf(doc, "inspectBodyBytes", undefined))}>{t("改回不设置", "Unset")}</Button>}
        </div>
        {inspectIssue ? <span className="set-err">{inspectIssue}</span> : <Note>{sharedNote(inspect, t)}</Note>}
      </div>
      <label className="set-f"><span>{t("可信代理", "Trusted proxies")}<Tip>{t("只信任这些地址传来的 X-Forwarded-For；前面没有七层负载均衡就留空。", "X-Forwarded-For is believed from these addresses only; with no layer 7 load balancer in front, leave it empty.")}</Tip></span>
        <Input.TextArea className="ta-grow" disabled={!canWrite} value={proxyText}
          placeholder={proxies.kind === "mixed" ? t("各网关不同", "The gateways differ") : t("每行一个地址或网段；留空即不信任任何代理", "An address or range a line; empty trusts no proxy")}
          onChange={(v) => {
            setProxyText(v);
            set(setProxies(doc, proxyLines(v)));
          }} />
        <Note>{sharedNote(proxies, t)}</Note>
        {proxyBad.length > 0 && <Alert type="error" content={<ul className="set-list">{proxyBad.map((x) => <li key={x.l}><span className="mono">{x.l}</span>{t("：", ": ")}{x.p}</li>)}</ul>} />}
        {lines.length > MAX_PROXIES && <Alert type="error" content={t(`最多 ${MAX_PROXIES} 条`, `At most ${MAX_PROXIES}`)} />}
        {local.length > 0 && <Alert type="warning" content={localWarning(local, t)} />}
        {wide.length > 0 && <Alert type="warning" content={t(`这些网段很宽，里面除了代理很可能还有别的主机，它们都能冒充客户端地址：${wide.join("、")}`, `These ranges are wide: hosts other than the proxies are likely in them, and each could name its own client address: ${wide.join(", ")}`)} />}
      </label>
    </div>
  );
}

// ---------- error pages ----------

export function HostErrorPages() {
  const { t } = useLang();
  return (
    <HostDocEdit
      title={t("网关错误页", "Gateway error pages")}
      sub={<>{t("网关自己回 404、502、503、504 时的页面，不改后端返回的错误。", "The pages for the gateway's own 404, 502, 503 and 504; a backend's own errors are left alone.")}<Tip>{t("默认页按上面「访客页面外观」生成，外观改了会跟着变；只给浏览器打开网页时显示，接口调用得到一行短文本。「修改」后就是自写页：对所有客户端都生效，按原样返回，不套模板，外观再改也不跟着变（带 nosniff 与 no-store；gRPC 请求不换）。「恢复默认」删掉自写页。", "Default pages are built from the visitor page look above and follow it when it changes; they show only to a browser opening a page, and API calls get a line of text. Once changed, a page is your own: for every client, sent as written with no template, and no longer following the look (with nosniff and no-store; gRPC requests keep theirs). Back to default removes it.")}</Tip></>}
      edit={(doc, set, canWrite) => <PagesForm doc={doc} set={set} canWrite={canWrite} />}
    />
  );
}

function PagesForm({ doc, set, canWrite }: { doc: HostDoc; set: (d: HostDoc) => void; canWrite: boolean }) {
  const { t } = useLang();
  const { backend } = useApp();
  // The default pages, built from the visitor page look; an older control plane gives none.
  const look = useLoad(() => backend.getAppearance(), [backend]);
  const defaults = look.data?.errorPages ?? [];
  const s = sharedPages(doc);
  const [pages, setLocal] = useState<ErrorPage[]>(s.kind === "same" ? s.value : []);
  const write = (next: ErrorPage[]) => {
    setLocal(next);
    set(setPages(doc, [...next].sort((a, b) => a.status - b.status)));
  };
  const problems = pageProblems(pages, t);
  const own = (st: number) => pages.findIndex((p) => p.status === st);
  // Pages for other statuses (refused by the control plane) still show, to be removed.
  const statuses = [...new Set([...ERROR_STATUSES, ...pages.map((p) => p.status)])].sort((a, b) => a - b);
  return (
    <div className="set-form set-hd">
      {s.kind === "mixed" && <Alert type="warning" content={t("各网关的错误页不同；在这里保存会把所有网关改成下面这一套。", "The gateways' error pages differ; a save here gives them all the set below.")} />}
      {statuses.map((st) => {
        const i = own(st);
        const p = pages[i];
        const def = defaults.find((d) => d.status === st);
        if (!p) {
          return (
            <div key={st} className="set-ep-row">
              <b className="mono">{st}</b>
              <span className="set-chip">{t("默认", "Default")}</span>
              {def && <PagePreview status={st} contentType={def.contentType} body={def.body} />}
              {canWrite && (
                <Button size="mini" type="text" onClick={() => write([...pages, { status: st, contentType: def?.contentType ?? "text/html", body: def?.body ?? "" }])}>
                  {t("修改", "Change")}
                </Button>
              )}
            </div>
          );
        }
        return (
          <div key={st} className="set-ep">
            <div className="set-row">
              <b className="mono">{st}</b>
              <span className="set-chip">{t("自写", "Own")}</span>
              <Select size="small" style={{ width: 180 }} disabled={!canWrite} value={p.contentType}
                options={ERROR_TYPES.map((x) => ({ label: x, value: x }))}
                onChange={(v: string) => write(pages.map((q, j) => (j === i ? { ...q, contentType: v } : q)))} />
              <span className="faint">{t(`${bodyBytes(p.body).toLocaleString()} / ${MAX_ERROR_BODY.toLocaleString()} 字节`, `${bodyBytes(p.body).toLocaleString()} / ${MAX_ERROR_BODY.toLocaleString()} bytes`)}</span>
              <PagePreview status={st} contentType={p.contentType} body={p.body} />
              {canWrite && (
                <Button size="mini" type="text" status="danger" onClick={() => write(pages.filter((_, j) => j !== i))}>
                  {(ERROR_STATUSES as readonly number[]).includes(st) ? t("恢复默认", "Back to default") : t("删除", "Remove")}
                </Button>
              )}
            </div>
            <Input.TextArea className="mono ta-grow" disabled={!canWrite} value={p.body}
              onChange={(v) => write(pages.map((q, j) => (j === i ? { ...q, body: v } : q)))} />
          </div>
        );
      })}
      {look.error && <p className="faint">{t("读不到默认页，「修改」从空白开始。", "The default pages could not be read; Change starts from blank.")}</p>}
      {problems.length > 0 && <Alert type="error" content={<ul className="set-list">{problems.map((x) => <li key={x}>{x}</li>)}</ul>} />}
    </div>
  );
}
