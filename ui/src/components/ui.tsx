import { Alert, Drawer as ArcoDrawer, Tabs as ArcoTabs, Tooltip } from "@arco-design/web-react";
import { useState, type ReactNode } from "react";
import type { ApiError } from "../api/backend.ts";
import type { Condition } from "../api/types.ts";
import { useApp, type Loaded } from "../lib/app.tsx";
import { useLang } from "../lib/i18n.tsx";
import { Assemble, Spot, type SpotKind } from "./art/Spot.tsx";
import { I, type IconName } from "./icons.tsx";
import "./states.css";

export type Tone = "good" | "warn" | "bad" | "muted" | "info";

const CLASS: Record<Tone, string> = { good: "ok", warn: "warn", bad: "bad", muted: "", info: "info" };
const MARK: Record<Tone, IconName> = { good: "check", warn: "eye", bad: "shield", muted: "minus", info: "info" };

// Icon plus text, so state is never carried by colour alone.
export function Badge({ tone, icon, children }: { tone: Tone; icon?: IconName | null; children: ReactNode }) {
  return (
    <span className={`badge ${CLASS[tone]}`}>
      {icon !== null && <I name={icon ?? MARK[tone]} />}
      {children}
    </span>
  );
}

export function Pill({ tone, children }: { tone: Tone; children: ReactNode }) {
  return <Badge tone={tone} icon={null}>{children}</Badge>;
}

export function ConditionBadge({ c }: { c?: Condition }) {
  const { t } = useLang();
  if (!c) return <Badge tone="muted">{t("未知", "Unknown")}</Badge>;
  const tone: Tone = c.status === "True" ? "good" : c.status === "False" ? "bad" : "muted";
  const text = c.status === "True" ? t("正常", "OK") : c.status === "False" ? c.reason : t("未知", "Unknown");
  return <Badge tone={tone}>{`${c.type}: ${text}`}</Badge>;
}

// Marks where the API has nothing yet. Sample numbers exist only with the sample
// backend (draft); a real control plane shows a dash or an empty state beside this
// mark, so the wording must not claim a sample is on screen there.
// The "?" beside a field or title: explanations stay out of the page until asked for, so
// forms read clean. A span, not a button: a <label> hands clicks to its first button.
export function Tip({ children }: { children: ReactNode }) {
  const { t } = useLang();
  const [open, setOpen] = useState(false);
  // Opens on focus only when it comes from the keyboard: a dialog moving focus to its
  // first control on open would otherwise pop the first field's tip unasked.
  return (
    <Tooltip position="top" trigger={["hover", "click"]} popupVisible={open} onVisibleChange={setOpen} content={<span className="tip-c">{children}</span>}>
      <span className="tip" tabIndex={0} role="img" aria-label={t("说明", "About this")}
        onFocus={(e) => { if (e.currentTarget.matches(":focus-visible")) setOpen(true); }}
        onBlur={() => setOpen(false)}
        onClick={(e) => e.preventDefault()}>
        <I name="help" />
      </span>
    </Tooltip>
  );
}

export function NotWired({ hint }: { hint?: string }) {
  const { t } = useLang();
  const draft = useDraft();
  const tip = draft
    ? hint ?? t("后端还没有这项数据，这里是示例", "No API for this yet; sample data shown")
    : t("控制面还没有提供这项数据，接入后在这里显示", "The control plane has no API for this yet; it shows here once wired");
  return (
    <Tooltip content={tip}>
      <span className="not-wired"><I name="info" />{draft ? t("未接入 · 示例", "Not wired · sample") : t("未接入", "Not wired")}</span>
    </Tooltip>
  );
}

// A feature with no implementation at all.
export function NotBuilt() {
  const { t } = useLang();
  return <span className="badge">{t("未实现", "Not built")}</span>;
}

function errorHint(error: ApiError, t: (zh: string, en: string) => string) {
  return error.status === 403
    ? t("没有权限，或对象不可见。", "Not permitted, or the object is not visible to you.")
    : error.status === 409
      ? t("对象已被别人修改或已存在。请重新读取后再改。", "The object changed or already exists. Reload before editing again.")
      : error.status === 429
        ? t("请求太频繁，稍后再试。", "Too many requests; try again shortly.")
        : error.status === 503
          ? t("控制面暂时不可用。", "The control plane is not available right now.")
          : error.status === 0
            ? t("连不上控制面。", "Could not reach the control plane.")
            : "";
}

function ErrorDetail({ error, hint }: { error: ApiError; hint: string }) {
  return (
    <>
      {hint && <div>{error.message}</div>}
      {error.problems.length > 0 && <ul className="err-list">{error.problems.map((p) => <li key={p}>{p}</li>)}</ul>}
      {error.requestId && <div className="mono faint">request id: {error.requestId}</div>}
    </>
  );
}

// Inline, beside the control that failed (a save, a delete).
export function ErrorBox({ error }: { error: ApiError }) {
  const { t } = useLang();
  const hint = errorHint(error, t);
  return <Alert type="error" title={hint || error.message} content={<ErrorDetail error={error} hint={hint} />} />;
}

// In place of a section that could not be read: the same words as ErrorBox, with the spot.
export function LoadError({ error }: { error: ApiError }) {
  const { t } = useLang();
  const hint = errorHint(error, t);
  // Not a fault: an account of one namespace opening a shared Gateway in another, say.
  // Said calmly, as an empty state, not as an alert.
  if (error.status === 403) {
    return (
      <Empty kind="quiet">
        <b>{t("无权查看", "Not visible to you")}</b>
        <div>{t("这个对象在你没有权限的命名空间里，或没有授权给你查看。需要时请找管理员。", "It is in a namespace you have no access to, or was not granted to you. Ask an administrator if you need it.")}</div>
        {error.requestId && <div className="mono faint">request id: {error.requestId}</div>}
      </Empty>
    );
  }
  return (
    <div className="state err" role="alert">
      <Spot kind="error" />
      <div className="state-t">
        <b>{hint || error.message}</b>
        <ErrorDetail error={error} hint={hint} />
      </div>
    </div>
  );
}

// Shimmer bars in the console's surface colours; the last bar is shorter, like a paragraph.
export function Skeleton({ rows = 3 }: { rows?: number }) {
  const { t } = useLang();
  return (
    <div className="sk" role="status" aria-label={t("正在加载", "Loading")}>
      {Array.from({ length: rows }, (_, i) => <i key={i} />)}
    </div>
  );
}

// A whole page or the console itself loading: the assembling blocks above the bars.
// It fades in after a beat, so a fast load never flashes it; nothing waits for it.
export function PageLoading({ rows = 6 }: { rows?: number }) {
  const { t } = useLang();
  return (
    <div className="page-loading" role="status" aria-label={t("正在加载页面", "Loading the page")}>
      <Assemble />
      <div className="sk" aria-hidden="true">{Array.from({ length: rows }, (_, i) => <i key={i} />)}</div>
    </div>
  );
}

export function Async<T>({ state, children, rows, page }: { state: Loaded<T>; children: (data: T) => ReactNode; rows?: number; page?: boolean }) {
  if (state.error) return <LoadError error={state.error} />;
  if (state.data === undefined) return page ? <PageLoading /> : <Skeleton rows={rows} />;
  return <>{children(state.data)}</>;
}

// A sentence of explanation under a title is clutter: past a short status ("Read only",
// "3 of 50") it goes behind the title's "?" instead.
function textWidth(s: string): number {
  let w = 0;
  for (const ch of s) w += ch.codePointAt(0)! > 0x2e80 ? 2 : 1;
  return w;
}
export function splitSub(sub: ReactNode): { shown?: ReactNode; tip?: string } {
  return typeof sub === "string" && textWidth(sub) > 24 ? { tip: sub } : { shown: sub };
}

export function PageHead({ title, sub, actions }: { title: ReactNode; sub?: ReactNode; actions?: ReactNode }) {
  const { shown, tip } = splitSub(sub);
  return (
    <header className="page-head">
      <div>
        <h1>{title}{tip && <Tip>{tip}</Tip>}</h1>
        {shown && <p>{shown}</p>}
      </div>
      {actions && <div className="actions">{actions}</div>}
    </header>
  );
}

export function Panel({ title, sub: given, actions, children, className, flush, foot }: { title?: ReactNode; sub?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; flush?: boolean; foot?: ReactNode }) {
  const { shown: sub, tip } = title ? splitSub(given) : { shown: given, tip: undefined };
  return (
    <section className={`panel${className ? ` ${className}` : ""}`}>
      {(title || actions) && (
        <header className="panel-h">
          {title && <h3>{title}{tip && <Tip>{tip}</Tip>}</h3>}
          {sub && <span className="sub">{sub}</span>}
          {actions && <div className="right">{actions}</div>}
        </header>
      )}
      <div className={`panel-b${flush ? " flush" : ""}`}>{children}</div>
      {foot && <footer className="panel-f">{foot}</footer>}
    </section>
  );
}

// An empty list or chart. `kind` picks the spot: records (nothing recorded yet, the
// default), quiet (nothing happened), filter (nothing matches), wired, error.
export function Empty({ children, kind = "records" }: { children: ReactNode; kind?: SpotKind }) {
  return (
    <div className={`state k-${kind}`}>
      <Spot kind={kind} />
      <div className="state-t">{children}</div>
    </div>
  );
}

// Tabs inside a page; the page's own sections use PageTabs.
export function Tabs<V extends string>({ value, options, onChange }: { value: V; options: { value: V; label: string; count?: number }[]; onChange: (v: V) => void }) {
  return (
    <ArcoTabs activeTab={value} onChange={(k) => onChange(k as V)} type="line">
      {options.map((o) => (
        <ArcoTabs.TabPane key={o.value} title={o.count === undefined ? o.label : `${o.label} ${o.count}`} />
      ))}
    </ArcoTabs>
  );
}

// The section bar under the top bar: links on the left, filters on the right.
export function PageTabs({ items, active, right }: { items: { key: string; label: ReactNode; href: string }[]; active: string; right?: ReactNode }) {
  return (
    <nav className="ptabs">
      {items.map((i) => (
        <a key={i.key} className={i.key === active ? "on" : ""} href={i.href} aria-current={i.key === active ? "page" : undefined}>{i.label}</a>
      ))}
      {right && <div className="right">{right}</div>}
    </nav>
  );
}

// Several numbers in one card. notWired frames the whole card as sample data,
// so no number in it can be read as real.
export function Strip({ items, notWired }: { items: { label: ReactNode; value: ReactNode; tone?: "bad" }[]; notWired?: boolean }) {
  return (
    <div className={`panel strip${notWired ? " sample" : ""}`}>
      {notWired && <span className="sample-tag"><NotWired /></span>}
      {items.map((it, i) => (
        <div key={i}>
          <span className="l">{it.label}</span>
          <span className={`v num${it.tone ? ` ${it.tone}` : ""}`}>{it.value}</span>
        </div>
      ))}
    </div>
  );
}

// A page or panel whose API does not exist yet. Never an empty table: that would say "nothing happened".
export function NotEnabled({ what }: { what: string }) {
  const { t } = useLang();
  return (
    <Alert
      type="warning"
      title={t(`${what}：未启用，这个控制面没有配事件存储。`, `${what}: not enabled, this control plane has no event store.`)}
      content={t("这不代表没有事件。计数仍在指标里，事件仍在网关的事件输出里。", "That does not mean there were no events. Counts remain in the metrics, and events in the Gateways' output.")}
    />
  );
}

export function NoApi({ what }: { what: string }) {
  const { t } = useLang();
  const draft = useDraft();
  return (
    <Alert
      type="warning"
      className="noapi"
      icon={<Spot kind="wired" small />}
      title={t(`${what}：未接入，这个控制面还没有提供接口。`, `${what}: not wired, this control plane has no API for this yet.`)}
      content={draft
        ? t("下面是示例数据，用来说明页面的样子，不是你的数据。", "What follows is sample data showing the page, not your data.")
        : t("接入之前这里不显示任何数字或记录，空白不代表没有发生。", "Until it is wired nothing is shown here; an empty section does not mean nothing happened.")}
    />
  );
}

// Where a list or chart would hold sample rows: on a real control plane it says what
// will appear here and what is missing, instead of fabricated rows or a bare blank.
export function WiredEmpty({ what, missing }: { what: string; missing?: string }) {
  const { t } = useLang();
  return (
    <div className="state k-wired">
      <Spot kind="wired" />
      <div className="state-t">
        <div>{t(`接入后这里显示${what}`, `${what} will show here once wired`)}</div>
        <div className="faint">{missing ?? t("控制面还没有提供这项接口", "The control plane has no API for this yet")}</div>
      </div>
    </div>
  );
}

export function useDraft() {
  return useApp().backend.draft;
}

export function Drawer({ title, onClose, children, footer, width = 640 }: { title: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode; width?: number }) {
  return (
    <ArcoDrawer visible width={width} title={title} onCancel={onClose} footer={footer ?? null} unmountOnExit>
      <div style={{ display: "grid", gap: 20 }}>{children}</div>
    </ArcoDrawer>
  );
}

export function Delta({ now, before, goodWhenDown }: { now: number; before: number; goodWhenDown?: boolean }) {
  if (before === 0) return null;
  const pct = ((now - before) / before) * 100;
  const up = pct >= 0;
  const worse = Math.abs(pct) >= 1 && up !== Boolean(goodWhenDown);
  return <span className="num" style={{ fontSize: 12, fontWeight: 600, color: Math.abs(pct) < 1 ? "var(--text-3)" : worse ? "var(--bad)" : "var(--ok)" }}>{up ? "↑" : "↓"} {Math.abs(pct).toFixed(0)}%</span>;
}

// A feature's introduction at the top of its page, dismissable for this browser.
// `art` replaces the default sketch; a page passing its own gets half the card for it.
export function Guide({ id, title, points, action, art }: { id: string; title: string; points: string[]; action?: ReactNode; art?: ReactNode }) {
  const { t } = useLang();
  const key = `mxwaf.guide.${id}`;
  const [hidden, setHidden] = useState(() => {
    try {
      return localStorage.getItem(key) === "hidden";
    } catch {
      return false;
    }
  });
  if (hidden) return null;
  const hide = () => {
    setHidden(true);
    try {
      localStorage.setItem(key, "hidden");
    } catch {
      // Not remembered; hidden for this page only.
    }
  };
  return (
    <section className={art ? "guide wide" : "guide"}>
      <div className="guide-text">
        <h2>{title}</h2>
        <ul>{points.map((p) => <li key={p}>{p}</li>)}</ul>
        <div className="guide-act">{action}<button type="button" className="guide-hide" onClick={hide}>{t("不再提示", "Don't show again")}</button></div>
      </div>
      {art ?? <GuideArt />}
    </section>
  );
}

// Two request panes: one stopped, one let through. Drawn here, no image files.
function GuideArt() {
  return (
    <svg className="guide-art" viewBox="0 0 320 160" aria-hidden="true">
      <defs>
        <linearGradient id="ga-b" x1="0" x2="1"><stop offset="0" stopColor="var(--brand)" stopOpacity="0.9" /><stop offset="1" stopColor="var(--s3)" stopOpacity="0.7" /></linearGradient>
        <linearGradient id="ga-r" x1="0" x2="1"><stop offset="0" stopColor="var(--bad)" stopOpacity="0" /><stop offset="1" stopColor="var(--bad)" stopOpacity="0.85" /></linearGradient>
      </defs>
      <g transform="translate(36 22) skewY(-8)">
        <rect width="120" height="96" rx="8" fill="var(--surface)" stroke="var(--border-strong)" />
        <rect x="10" y="12" width="70" height="7" rx="3" fill="var(--surface-3)" />
        <rect x="10" y="28" width="96" height="5" rx="2" fill="var(--surface-3)" />
        <rect x="10" y="40" width="84" height="5" rx="2" fill="var(--surface-3)" />
        <rect x="10" y="52" width="90" height="5" rx="2" fill="var(--bad-bg)" />
        <path d="M-30 60 L40 54" stroke="url(#ga-r)" strokeWidth="6" strokeLinecap="round" />
      </g>
      <g transform="translate(176 34) skewY(-8)">
        <rect width="120" height="96" rx="8" fill="var(--surface)" stroke="var(--border-strong)" />
        <rect x="10" y="12" width="70" height="7" rx="3" fill="var(--surface-3)" />
        <rect x="10" y="28" width="96" height="5" rx="2" fill="var(--surface-3)" />
        <rect x="10" y="40" width="84" height="5" rx="2" fill="var(--surface-3)" />
        <circle cx="92" cy="70" r="16" fill="url(#ga-b)" />
        <path d="M84 70 l6 6 l10 -12" fill="none" stroke="#fff" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
      </g>
    </svg>
  );
}

// The verdict as a stamp on a detail view: a glance tells blocked from let through.
export function Stamp({ tone, text }: { tone: "bad" | "warn" | "ok"; text: string }) {
  return <div className={`stamp ${tone}`} aria-hidden="true"><span>{text}</span></div>;
}

// The small icon tile in front of a metric's label.
export function KpiIcon({ name, tone = "brand" }: { name: IconName; tone?: "brand" | "bad" | "warn" | "ok" }) {
  // Prefixed: a bare "brand" class would pick up the logo's global rule.
  return <span className={`kpi-ic t-${tone}`}><I name={name} /></span>;
}
