import { Alert, Button, Input, Message, Modal, Radio, Switch, Table } from "@arco-design/web-react";
import { useEffect, useMemo, useState } from "react";
import type { Appearance, AppearanceView, ErrorPageSet } from "../../api/types.ts";
import { Async, Badge, Empty, Panel } from "../../components/ui.tsx";
import { asApiError, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { COLOR_RE, lookLeftOut, lookProblems } from "./rules.ts";

// The visitor pages' look (block, challenge and waiting pages) and the error pages a
// GatewayClass holds. Mirrors controlplane/appearance and controlplane/challenge/page: the
// brand colour is the page's background, the site name sits on top, the footer names MXWAF.

type Kind = "blocked" | "challenge" | "waiting";

// What a page shows: each field set, or the default.
function shown(a: Appearance, d: Appearance): Required<Appearance> {
  return {
    title: a.title || d.title || "",
    description: a.description || d.description || "",
    brandColor: a.brandColor || d.brandColor || "#165DFF",
    siteName: a.siteName ?? d.siteName ?? "",
    poweredBy: a.poweredBy ?? d.poweredBy ?? true,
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
  const canWrite = Boolean(info.appearance && info.writable && account && account.role === "admin" && account.allNamespaces);
  const problems = useMemo(() => lookProblems(form, t), [form, t]);
  const dirty = view !== null && JSON.stringify(cleaned(form)) !== JSON.stringify(cleaned(view.settings));
  const set = (patch: Partial<Appearance>) => {
    setServerProblems([]);
    setForm((f) => ({ ...f, ...patch }));
  };

  const save = () => {
    if (!view) return;
    Modal.confirm({
      title: t("保存访客页面外观？", "Save the visitor page look?"),
      content: t(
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
          Message.success(t("已保存，各网关约 10 秒内生效", "Saved; gateways take it up within about 10 seconds"));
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
    <Panel title={t("访客页面外观", "Visitor page look")} sub={t("攻击拦截、人机验证与排队页共用一套外观，下发到各网关", "One look for the block, challenge and waiting pages, sent to every gateway")} className="set-vl-panel">
      <Async state={state}>
        {() => view && look && (
          <div className="set-vl">
            <div className="set-form">
              {leftOut.length > 0 && <Alert type="warning" content={t(`这些网关没有用上这套外观、显示的是默认外观：加上它后，网关的 WAF 配置会超长。${leftOut.join("、")}`, `These gateways show the default look instead: with this one their WAF configuration would be too long. ${leftOut.join(", ")}`)} />}
              {view.problem === "missing" && <Alert type="warning" content={t(`保存外观的 ConfigMap ${view.configMap} 不存在，页面显示默认外观。重新运行 helm upgrade 会建回它。`, `The ConfigMap ${view.configMap} that keeps the look is gone; the pages show the defaults. Running helm upgrade again makes it.`)} />}
              {view.problem === "unreadable" && <Alert type="warning" content={t(`ConfigMap ${view.configMap} 被直接改成了读不了的内容，页面显示默认外观。在这里保存一次会改回可用的内容。`, `The ConfigMap ${view.configMap} was written past the API with what cannot be read; the pages show the defaults. Saving here once makes it usable again.`)} />}
              {!canWrite && <p className="faint set-note">{account
                ? t("只有管理全部命名空间的管理员账号能修改。", "Only an administrator account of all namespaces may change it.")
                : t(`用令牌登录时只读；要改请用 kubectl 编辑 ConfigMap ${view.configMap}。`, `Read-only with a token; to change it, edit the ConfigMap ${view.configMap} with kubectl.`)}</p>}
              <label className="set-f"><span>{t("品牌色", "Brand colour")}</span>
                <Input disabled={!canWrite} value={form.brandColor ?? ""} placeholder={view.defaults.brandColor} maxLength={7}
                  prefix={<span className="set-vl-swatch" style={{ background: COLOR_RE.test(look.brandColor) ? look.brandColor : undefined }} aria-hidden="true" />}
                  onChange={(v) => set({ brandColor: v.trim() })} />
                <span className="faint set-help">{t("整页背景色，#RRGGBB；留空用默认。", "The page background, #RRGGBB; empty keeps the default.")}</span>
              </label>
              <label className="set-f"><span>{t("站点名", "Site name")}</span>
                <Input disabled={!canWrite} value={form.siteName ?? ""} placeholder={t("不显示", "None shown")} maxLength={80} showWordLimit onChange={(v) => set({ siteName: v })} />
                <span className="faint set-help">{t("显示在每个访客页的顶部，一行。", "Shown at the top of every visitor page, one line.")}</span>
              </label>
              <label className="set-f"><span>{t("拦截页标题", "Block page title")}</span>
                <Input disabled={!canWrite} value={form.title ?? ""} placeholder={view.defaults.title} maxLength={80} showWordLimit onChange={(v) => set({ title: v })} />
              </label>
              <label className="set-f"><span>{t("拦截页说明", "Block page text")}</span>
                <Input.TextArea disabled={!canWrite} value={form.description ?? ""} placeholder={view.defaults.description} rows={3} maxLength={400} showWordLimit onChange={(v) => set({ description: v })} />
                <span className="faint set-help">{t("纯文本，可以换行，不接受 HTML；不写命中了什么，避免拦截页变成注入点。", "Plain text, line breaks allowed, no HTML; it never says what matched, so the page cannot become an injection point.")}</span>
              </label>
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
              <span className="faint set-help">{t(`保存在 ConfigMap ${view.configMap}；每次修改都记进审计日志。`, `Kept in the ConfigMap ${view.configMap}; every change is in the audit log.`)}</span>
            </div>
            <div className="set-vl-side">
              <div className="set-vl-bar">
                <Radio.Group type="button" size="mini" value={kind} onChange={(v: Kind) => setKind(v)} options={[
                  { label: t("拦截", "Blocked"), value: "blocked" },
                  { label: t("人机验证", "Challenge"), value: "challenge" },
                  { label: t("排队", "Waiting"), value: "waiting" },
                ]} />
                <Radio.Group type="button" size="mini" value={device} onChange={(v: typeof device) => setDevice(v)} options={[{ label: t("电脑", "Desktop"), value: "pc" }, { label: t("手机", "Phone"), value: "phone" }]} />
              </div>
              <div className={`set-frame ${device}`}>
                <div className="set-frame-bar" aria-hidden="true"><i /><i /><i /><span className="mono">https://shop.example.test/</span></div>
                <VisitorPreview kind={kind} look={look} />
              </div>
              <p className="faint set-note">{t("预览按纯文本显示，与网关返回的一致；请求 ID 与时间是示例。", "Shown as plain text, as gateways send it; the request id and time are examples.")}</p>
            </div>
          </div>
        )}
      </Async>
    </Panel>
  );
}

function VisitorPreview({ kind, look }: { kind: Kind; look: Required<Appearance> }) {
  const [titleZh, titleEn] = look.title.includes(" · ") ? look.title.split(" · ") : [look.title, ""];
  return (
    <div className={`vp vp-${kind}`} style={COLOR_RE.test(look.brandColor) ? { background: look.brandColor } : undefined}>
      {look.siteName && <div className="vp-site">{look.siteName}</div>}
      <div className="vp-main">
        <div className="vp-mark">
          {kind !== "blocked" && <span className="vp-ring" />}
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path className="sh" d="M12 2.8l7.6 2.9v5.9c0 4.6-3.2 8.4-7.6 9.6-4.4-1.2-7.6-5-7.6-9.6V5.7z" />
            {kind === "blocked" ? <path d="M9.2 9.2l5.6 5.6M14.8 9.2l-5.6 5.6" /> : kind === "waiting" ? <path d="M12 8.2v4l2.6 1.6" /> : <path d="M8.6 12h.01M12 12h.01M15.4 12h.01" />}
          </svg>
        </div>
        {kind === "challenge" ? (
          <>
            <b className="vp-h">正在验证你的浏览器</b>
            <span className="vp-en">Checking your browser</span>
            <span className="vp-bar"><i /></span>
            <span className="vp-p">只需几秒，完成后自动返回</span>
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
          <Empty>{t("没有网关类配错误页，网关用 Envoy 的默认应答。", "No GatewayClass configures error pages; gateways answer with Envoy's defaults.")}</Empty>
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
    </Panel>
  );
}
