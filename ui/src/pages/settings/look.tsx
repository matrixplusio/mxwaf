import { Alert, Button, Input, Message, Modal, Radio, Select, Switch, Table } from "@arco-design/web-react";
import { useEffect, useMemo, useState } from "react";
import type { Appearance, AppearanceView, ErrorPageSet, PageKey, PageText } from "../../api/types.ts";
import { Async, Badge, Empty, Panel, Tip } from "../../components/ui.tsx";
import { asApiError, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { PagePreview } from "./pagePreview.tsx";
import { COLOR_RE, lookLeftOut, lookProblems, PAGE_KEYS, PAGE_META } from "./rules.ts";

// The visitor pages' look (block, challenge and waiting pages) and the error pages a
// GatewayClass holds. Mirrors controlplane/appearance and controlplane/challenge/page: the
// brand colour is the page's background, the site name sits on top, the footer names MXWAF.

type Kind = "blocked" | "challenge" | "waiting" | PageKey;

type Shown = Required<Omit<Appearance, "pages">> & { pages: Record<PageKey, Required<PageText>> };

// What a page shows: each field set, or the default.
function shown(a: Appearance, d: Appearance): Shown {
  const pages = {} as Record<PageKey, Required<PageText>>;
  for (const k of PAGE_KEYS) pages[k] = { title: a.pages?.[k]?.title || d.pages?.[k]?.title || "", message: a.pages?.[k]?.message || d.pages?.[k]?.message || "" };
  return {
    title: a.title || d.title || "",
    description: a.description || d.description || "",
    brandColor: a.brandColor || d.brandColor || "#165DFF",
    siteName: a.siteName ?? d.siteName ?? "",
    poweredBy: a.poweredBy ?? d.poweredBy ?? true,
    pages,
  };
}

// The API writes the whole of the settings: empty fields go as absent, so they keep the default.
function cleaned(a: Appearance): Appearance {
  const out: Appearance = {};
  if (a.title) out.title = a.title;
  if (a.description) out.description = a.description;
  if (a.brandColor) out.brandColor = a.brandColor;
  if (a.siteName) out.siteName = a.siteName;
  if (a.poweredBy === false) out.poweredBy = false;
  const pages: Partial<Record<PageKey, PageText>> = {};
  for (const k of PAGE_KEYS) {
    const p: PageText = {};
    if (a.pages?.[k]?.title) p.title = a.pages[k].title;
    if (a.pages?.[k]?.message) p.message = a.pages[k].message;
    if (p.title || p.message) pages[k] = p;
  }
  if (Object.keys(pages).length) out.pages = pages;
  return out;
}

export function VisitorLook() {
  const { t } = useLang();
  const { backend, info, account } = useApp();
  const state = useLoad(() => backend.getAppearance(), [backend]);
  // Gateways that show the defaults instead: with the look, their WAF configuration would be
  // too long. The alert MxwafAppearanceNotApplied fires for the same.
  const gws = useLoad(() => backend.listGateways(), [backend]);
  const leftOut = gws.data ? lookLeftOut(gws.data.items) : [];
  const [view, setView] = useState<AppearanceView | null>(null);
  const [form, setForm] = useState<Appearance>({});
  const [kind, setKind] = useState<Kind>("blocked");
  const [device, setDevice] = useState<"pc" | "phone">("pc");
  const [busy, setBusy] = useState(false);
  const [serverProblems, setServerProblems] = useState<string[]>([]);
  useEffect(() => {
    if (state.data) {
      setView(state.data);
      setForm(structuredClone(state.data.settings));
    }
  }, [state.data]);
  // Writes are for administrator accounts of all namespaces; a token's caller writes the
  // ConfigMap with kubectl.
  // The host edition keeps the look in a file of its own (/etc/mxwaf/appearance.json) and has
  // no challenge or waiting pages: it reads as not writable, yet this page writes the look.
  const host = Boolean(info.hostConfig);
  const where = host ? t("本机设置", "this host's settings") : `ConfigMap ${view?.configMap ?? ""}`;
  const canWrite = Boolean(info.appearance && (info.writable || host) && account && account.role === "admin" && account.allNamespaces);
  const problems = useMemo(() => lookProblems(form, t), [form, t]);
  const dirty = view !== null && JSON.stringify(cleaned(form)) !== JSON.stringify(cleaned(view.settings));
  const set = (patch: Partial<Appearance>) => {
    setServerProblems([]);
    setForm((f) => ({ ...f, ...patch }));
  };

  const setPage = (k: PageKey, patch: PageText) => {
    setServerProblems([]);
    setForm((f) => ({ ...f, pages: { ...f.pages, [k]: { ...f.pages?.[k], ...patch } } }));
  };
  const page = kind === "blocked" || kind === "challenge" || kind === "waiting" ? null : kind;

  const save = () => {
    if (!view) return;
    Modal.confirm({
      title: t("保存访客页面外观？", "Save the visitor page look?"),
      content: host
        ? t(
          "网关几秒内取用新外观，取用时替换监听器，正在进行的长连接（如 WebSocket）会断开重连。",
          "Gateways take it up within seconds, replacing their listeners: long-lived connections such as WebSockets are dropped and reconnect.",
        )
        : t(
          "各网关约 10 秒内取用新外观，取用时替换监听器，正在进行的长连接（如 WebSocket）会断开重连；人机验证页与排队页约一分钟内生效。连续保存时网关每 10 秒至多取用一次。",
          "Gateways take it up within about 10 seconds, replacing their listeners: long-lived connections such as WebSockets are dropped and reconnect. The challenge and waiting pages follow within about a minute. Saved again and again, gateways take it up once every 10 seconds at most.",
        ),
      okText: t("保存", "Save"),
      cancelText: t("取消", "Cancel"),
      onOk: async () => {
        setBusy(true);
        try {
          const next = await backend.putAppearance(cleaned(form), view.resourceVersion);
          setView(next);
          setForm(structuredClone(next.settings));
          Message.success(host ? t("已保存，网关几秒内生效", "Saved; gateways take it up within seconds") : t("已保存，各网关约 10 秒内生效", "Saved; gateways take it up within about 10 seconds"));
        } catch (e) {
          const err = asApiError(e);
          if (err.status === 422) setServerProblems(err.problems.length ? err.problems : [err.message]);
          else if (err.status === 409) Message.error(t(`没有保存：${err.message}。请刷新页面后再改。`, `Not saved: ${err.message}. Reload the page and change it again.`));
          else Message.error(err.message);
        } finally {
          setBusy(false);
        }
      },
    });
  };

  const look = view ? shown(form, view.defaults) : null;
  return (
    <Panel title={t("访客页面外观", "Visitor page look")} sub={(host ? t("拦截页、错误页与默认站点页共用一套外观，下发到各网关。", "One look for the block, error and default site pages, sent to every gateway. ") : t("攻击拦截、人机验证、排队、错误与默认站点页共用一套外观，下发到各网关。", "One look for the block, challenge, waiting, error and default site pages, sent to every gateway. ")) + t(`保存在 ${where}；每次修改都记进审计日志。预览按纯文本显示，与网关返回的一致；请求 ID 与时间是示例。`, `Kept in ${where}; every change is in the audit log. The preview is plain text, as gateways send it; the request id and time are examples.`)} className="set-vl-panel">
      <Async state={state}>
        {() => view && look && (
          <div className="set-vl">
            <div className="set-form">
              {leftOut.length > 0 && <Alert type="warning" content={t(`这些网关没有用上这套外观、显示的是默认外观：加上它后，网关的 WAF 配置会超长。${leftOut.join("、")}`, `These gateways show the default look instead: with this one their WAF configuration would be too long. ${leftOut.join(", ")}`)} />}
              {view.problem === "missing" && !host && <Alert type="warning" content={t(`保存外观的 ConfigMap ${view.configMap} 不存在，页面显示默认外观。重新运行 helm upgrade 会建回它。`, `The ConfigMap ${view.configMap} that keeps the look is gone; the pages show the defaults. Running helm upgrade again makes it.`)} />}
              {view.problem === "left-out" && <Alert type="warning" content={t(`外观已保存，但这些网关的 WAF 配置放不下它，仍用默认外观：${(view.leftOutOn ?? []).join("、") || "（未列出）"}。精简这些网关上的路由或规则后会自动用上。`, `The look is saved, but these gateways have no room for it in their WAF configuration and keep the defaults: ${(view.leftOutOn ?? []).join(", ") || "(not listed)"}. It applies once their routes or rules are trimmed.`)} />}
              {view.problem === "unreadable" && <Alert type="warning" content={t(`${where} 被直接改成了读不了的内容，页面显示默认外观。在这里保存一次会改回可用的内容。`, `${where} was written past the API with what cannot be read; the pages show the defaults. Saving here once makes it usable again.`)} />}
              {!canWrite && <p className="faint set-note">{account
                ? (host ? t("只读：只有管理员账号能修改。", "Read only: only an administrator account may change it.") : t("只有管理全部命名空间的管理员账号能修改。", "Only an administrator account of all namespaces may change it."))
                : host ? t("令牌登录只读。", "Read only with a token.")
                : t(`用令牌登录时只读；要改请用 kubectl 编辑 ConfigMap ${view.configMap}。`, `Read-only with a token; to change it, edit the ConfigMap ${view.configMap} with kubectl.`)}</p>}
              <label className="set-f"><span>{t("品牌色", "Brand colour")}<Tip>{t("整页背景色，#RRGGBB；留空用默认。", "The page background, #RRGGBB; empty keeps the default. Default pages show only to a browser opening a page; API calls get a line of text.")}</Tip></span>
                <Input disabled={!canWrite} value={form.brandColor ?? ""} placeholder={view.defaults.brandColor} maxLength={7}
                  prefix={<span className="set-vl-swatch" style={{ background: COLOR_RE.test(look.brandColor) ? look.brandColor : undefined }} aria-hidden="true" />}
                  onChange={(v) => set({ brandColor: v.trim() })} />
              </label>
              <label className="set-f"><span>{t("站点名", "Site name")}<Tip>{t("显示在每个访客页的顶部，一行。", "Shown at the top of every visitor page, one line.")}</Tip></span>
                <Input disabled={!canWrite} value={form.siteName ?? ""} placeholder={t("不显示", "None shown")} maxLength={80} showWordLimit onChange={(v) => set({ siteName: v })} />
              </label>
              <div className="set-f"><span>{t("页面", "Page")}<Tip>{t("网关自己回的页面都用这一套外观；每页的标题与说明可以分别改，留空用默认。默认页面只给浏览器打开网页时显示，接口调用得到一行短文本。", "Every page the gateway answers by itself has this look; each page's title and text can be changed, empty keeps the default.")}</Tip></span>
                <Select value={kind === "challenge" || kind === "waiting" ? "blocked" : kind} onChange={(v: Kind) => setKind(v)} options={[
                  { label: t("攻击拦截 · 403", "Attack blocked · 403"), value: "blocked" },
                  ...PAGE_KEYS.map((k) => ({ label: `${t(PAGE_META[k].zh, PAGE_META[k].en)} · ${PAGE_META[k].status}${(form.pages?.[k]?.title || form.pages?.[k]?.message) ? t("（已改）", " (changed)") : ""}`, value: k })),
                ]} />
              </div>
              {page ? (
                <>
                  <label className="set-f"><span>{t("标题", "Title")}</span>
                    <Input disabled={!canWrite} value={form.pages?.[page]?.title ?? ""} placeholder={view.defaults.pages?.[page]?.title} maxLength={80} showWordLimit onChange={(v) => setPage(page, { title: v })} />
                  </label>
                  <label className="set-f"><span>{t("说明", "Text")}<Tip>{t("纯文本，可以换行，不接受 HTML。", "Plain text, line breaks allowed, no HTML.")}</Tip></span>
                    <Input.TextArea disabled={!canWrite} value={form.pages?.[page]?.message ?? ""} placeholder={view.defaults.pages?.[page]?.message} rows={4} maxLength={800} showWordLimit onChange={(v) => setPage(page, { message: v })} />
                  </label>
                </>
              ) : (
                <>
                  <label className="set-f"><span>{t("标题", "Title")}</span>
                    <Input disabled={!canWrite} value={form.title ?? ""} placeholder={view.defaults.title} maxLength={80} showWordLimit onChange={(v) => set({ title: v })} />
                  </label>
                  <label className="set-f"><span>{t("说明", "Text")}<Tip>{t("纯文本，可以换行，不接受 HTML；不写命中了什么，避免拦截页变成注入点。", "Plain text, line breaks allowed, no HTML; it never says what matched, so the page cannot become an injection point.")}</Tip></span>
                    <Input.TextArea disabled={!canWrite} value={form.description ?? ""} placeholder={view.defaults.description} rows={3} maxLength={400} showWordLimit onChange={(v) => set({ description: v })} />
                  </label>
                </>
              )}
              <label className="set-check"><Switch size="small" disabled={!canWrite} checked={look.poweredBy} onChange={(v) => set({ poweredBy: v })} />{t("显示「安全检测能力由 MXWAF 驱动」", "Show “Security by MXWAF”")}</label>
              {(problems.length > 0 || serverProblems.length > 0) && (
                <Alert type="error" content={<ul className="set-problems">{[...problems, ...serverProblems].map((p) => <li key={p}>{p}</li>)}</ul>} />
              )}
              {canWrite && (
                <div className="set-vl-save">
                  <Button type="primary" size="small" loading={busy} disabled={!dirty || problems.length > 0} onClick={save}>{t("保存", "Save")}</Button>
                  {dirty && <Button size="small" type="text" onClick={() => { setServerProblems([]); setForm(structuredClone(view.settings)); }}>{t("撤销修改", "Discard changes")}</Button>}
                </div>
              )}
            </div>
            <div className="set-vl-side">
              <div className="set-vl-bar">
                {!host && !page && <Radio.Group type="button" size="mini" value={kind} onChange={(v: Kind) => setKind(v)} options={[
                  { label: t("拦截", "Blocked"), value: "blocked" },
                  { label: t("人机验证", "Challenge"), value: "challenge" },
                  { label: t("排队", "Waiting"), value: "waiting" },
                ]} />}
                <Radio.Group type="button" size="mini" value={device} onChange={(v: typeof device) => setDevice(v)} options={[{ label: t("电脑", "Desktop"), value: "pc" }, { label: t("手机", "Phone"), value: "phone" }]} />
              </div>
              <div className={`set-frame ${device}`}>
                <div className="set-frame-bar" aria-hidden="true"><i /><i /><i /><span className="mono">https://shop.example.test/</span></div>
                <VisitorPreview kind={host && !page ? "blocked" : kind} look={look} />
              </div>
            </div>
          </div>
        )}
      </Async>
    </Panel>
  );
}

// The mark inside the shield, by page.
const MARK: Record<Kind, string> = {
  blocked: "M9.2 9.2l5.6 5.6M14.8 9.2l-5.6 5.6",
  denied: "M9.2 9.2l5.6 5.6M14.8 9.2l-5.6 5.6",
  waiting: "M12 8.2v4l2.6 1.6",
  challenge: "M8.6 12h.01M12 12h.01M15.4 12h.01",
  welcome: "M9 12l2 2 4-4",
  notFound: "M10 9.6a2 2 0 1 1 2.6 1.9c-.4.2-.6.5-.6.9v.6M12 15.2h.01",
  noSite: "M10 9.6a2 2 0 1 1 2.6 1.9c-.4.2-.6.5-.6.9v.6M12 15.2h.01",
  badGateway: "M12 8.4v4M12 15.4h.01",
  unavailable: "M12 8.4v4M12 15.4h.01",
  timeout: "M12 8.2v4l2.6 1.6",
};

function VisitorPreview({ kind, look }: { kind: Kind; look: Shown }) {
  const page = kind === "blocked" || kind === "challenge" || kind === "waiting" ? null : look.pages[kind];
  const title = page ? page.title : look.title;
  const [titleZh, titleEn] = title.includes(" · ") ? title.split(" · ") : [title, ""];
  return (
    <div className={`vp vp-${kind}`} style={COLOR_RE.test(look.brandColor) ? { background: look.brandColor } : undefined}>
      {look.siteName && <div className="vp-site">{look.siteName}</div>}
      <div className="vp-main">
        <div className="vp-mark">
          {(kind === "challenge" || kind === "waiting") && <span className="vp-ring" />}
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path className="sh" d="M12 2.8l7.6 2.9v5.9c0 4.6-3.2 8.4-7.6 9.6-4.4-1.2-7.6-5-7.6-9.6V5.7z" />
            <path d={MARK[kind]} />
          </svg>
        </div>
        {kind === "challenge" ? (
          <>
            <b className="vp-h">正在验证你的浏览器</b>
            <span className="vp-en">Checking your browser</span>
            <span className="vp-bar"><i /></span>
            <span className="vp-p">只需几秒，完成后自动返回</span>
          </>
        ) : page ? (
          <>
            <b className="vp-h">{titleZh}</b>
            {titleEn && <span className="vp-en">{titleEn}</span>}
            <span className="vp-p vp-msg">{page.message}</span>
            {kind !== "welcome" && <span className="vp-card"><span>请求 ID · Request ID</span><code>7f3c9a2e-41d8-4b6a</code><span>时间 · Time</span><code>2026-11-03 14:22:08</code></span>}
          </>
        ) : kind === "blocked" ? (
          <>
            <b className="vp-h">{titleZh}</b>
            {titleEn && <span className="vp-en">{titleEn}</span>}
            <span className="vp-p vp-msg">{look.description}</span>
            <span className="vp-card"><span>请求 ID · Request ID</span><code>7f3c9a2e-41d8-4b6a</code><span>时间 · Time</span><code>2026-11-03 14:22:08</code></span>
          </>
        ) : (
          <>
            <b className="vp-h">访问人数较多，正在排队</b>
            <span className="vp-en">The site is busy; you are in the queue</span>
            <b className="vp-num">128</b>
            <span className="vp-p">你前面的人数 · People ahead of you</span>
          </>
        )}
      </div>
      {look.poweredBy && (
        <span className="vp-foot">
          <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.8l7.6 2.9v5.9c0 4.6-3.2 8.4-7.6 9.6-4.4-1.2-7.6-5-7.6-9.6V5.7z" /><path d="M9 12l2 2 4-4" /></svg>
          安全检测能力由 MXWAF 驱动 · Security by MXWAF
        </span>
      )}
    </div>
  );
}

// The pages a gateway answers with itself for 404, 502, 503 and 504, as GatewayClass
// parameters configure them: read-only here, by status, type and size (never their content).
export function ErrorPages() {
  const { t } = useLang();
  const { backend } = useApp();
  const state = useLoad(() => backend.listErrorPages(), [backend]);
  return (
    <Panel title={t("网关错误页", "Gateway error pages")} sub={t("只读：网关类参数 ConfigMap 里配的 404/502/503/504 页面；用 kubectl 修改", "Read-only: the 404/502/503/504 pages GatewayClass parameter ConfigMaps hold; change them with kubectl")} flush>
      <Async state={state}>
        {(d) => d.items.length === 0 ? (
          <Empty>{t("没有网关类配错误页，网关回下面的默认页。", "No GatewayClass configures error pages; gateways answer with the default pages below.")}</Empty>
        ) : (
          <Table<ErrorPageSet> rowKey="configMap" data={d.items} pagination={false} border={false} columns={[
            { title: "ConfigMap", render: (_, e) => <span className="mono">{e.configMap}</span> },
            { title: t("网关类", "GatewayClasses"), render: (_, e) => e.classes.length ? <span className="mono">{e.classes.join(", ")}</span> : <span className="faint">—</span> },
            { title: t("页面", "Pages"), render: (_, e) => e.pages.length === 0 ? <span className="faint">{t("没有", "None")}</span> : (
              <span className="set-chips">{e.pages.map((p) => <span key={p.status} className="set-chip mono" title={`${p.contentType}, ${p.bytes} B`}>{p.status} · {p.contentType.replace("text/", "")} · {p.bytes.toLocaleString()} B</span>)}</span>
            ) },
            { title: t("状态", "State"), width: 150, render: (_, e) => e.problem === "missing" ? <Badge tone="warn">{t("ConfigMap 不存在", "ConfigMap missing")}</Badge>
              : e.problem === "unreadable" ? <Badge tone="bad">{t("读不了", "Unreadable")}</Badge>
              : e.usable ? <Badge tone="good">{t("生效中", "In effect")}</Badge>
              : <Badge tone="bad">{t("被控制面拒绝，全部不生效", "Refused; none applies")}</Badge> },
          ]} />
        )}
      </Async>
      <LookErrorDefaults />
    </Panel>
  );
}

// The pages a gateway answers with where no GatewayClass page is set: built from the visitor
// page look, so they follow it. Shown in a sandbox frame, never in the console's own page.
function LookErrorDefaults() {
  const { t } = useLang();
  const { backend } = useApp();
  const look = useLoad(() => backend.getAppearance(), [backend]);
  const pages = look.data?.errorPages ?? [];
  if (pages.length === 0) return null;
  return (
    <div className="set-ep-row set-ep-defaults">
      <span className="faint">{t("默认页", "Default pages")}<Tip>{t("网关类没配的状态码用这些页面；按「访客页面外观」生成，外观改了跟着变。只给浏览器打开网页时显示，接口调用得到一行短文本。", "Statuses a GatewayClass does not set get these pages, built from the visitor page look and following it. They show only to a browser opening a page; API calls get a line of text.")}</Tip></span>
      {pages.map((p) => (
        <span key={p.status} className="set-ep-row">
          <b className="mono">{p.status}</b>
          <PagePreview status={p.status} contentType={p.contentType} body={p.body} />
        </span>
      ))}
    </div>
  );
}
