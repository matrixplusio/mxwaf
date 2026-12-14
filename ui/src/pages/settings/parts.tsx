import { Message, Tooltip } from "@arco-design/web-react";
import type { ReactNode } from "react";
import { CountUp } from "../../components/CountUp.tsx";
import { I, type IconName } from "../../components/icons.tsx";
import { KpiIcon, NotWired } from "../../components/ui.tsx";
import { useLang } from "../../lib/i18n.tsx";

// Presentational pieces of the settings pages. The same ideas live in the application and
// attack pages; they are copied here so this lazily loaded chunk does not pull those pages in.

type T = (zh: string, en: string) => string;

export interface KpiItem {
  icon: IconName;
  tone?: "brand" | "bad" | "warn" | "ok";
  label: string;
  // undefined: no source for it; the tile shows "—" with `missing` as the reason.
  value: number | undefined;
  foot?: ReactNode;
  missing?: string;
}

// A row of metric tiles. `sample` frames the whole row, so no number in it reads as real.
export function KpiRow({ items, sample }: { items: KpiItem[]; sample?: boolean }) {
  return (
    <div className={`panel set-kpis${sample ? " sample" : ""}`}>
      {sample && <span className="sample-tag"><NotWired /></span>}
      {items.map((k) => (
        <div key={k.label} className="set-kpi">
          <span className="l"><KpiIcon name={k.icon} tone={k.tone} />{k.label}</span>
          <span className={`v${k.tone === "bad" && k.value ? " bad" : ""}${k.tone === "warn" && k.value ? " warn" : ""}`}>
            {k.value === undefined ? <Tooltip content={k.missing}><span className="faint">—</span></Tooltip> : <CountUp value={k.value} />}
          </span>
          {k.foot && <span className="f">{k.foot}</span>}
        </div>
      ))}
    </div>
  );
}

export function exact(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

export function ago(iso: string, t: T, now = Date.now()): string {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return "—";
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 60) return t("刚刚", "just now");
  const m = Math.round(s / 60);
  if (m < 60) return t(`${m} 分钟前`, `${m} min ago`);
  const h = Math.round(m / 60);
  if (h < 48) return t(`${h} 小时前`, `${h} h ago`);
  return t(`${Math.round(h / 24)} 天前`, `${Math.round(h / 24)} d ago`);
}

// Relative time, the exact time on hover.
export function When({ iso }: { iso: string }) {
  const { t } = useLang();
  return (
    <Tooltip content={exact(iso)}>
      <span className="dim num nowrap">{ago(iso, t)}</span>
    </Tooltip>
  );
}

// `what` names the copied thing in the toast instead of repeating it, for long commands.
export function CopyBtn({ text, what }: { text: string; what?: string }) {
  const { t } = useLang();
  const run = () => {
    // The clipboard API exists only in secure contexts; say so rather than fail silently.
    if (!navigator.clipboard) {
      Message.warning(t("这个页面不能写剪贴板，请手动复制", "This page cannot use the clipboard; copy by hand"));
      return;
    }
    navigator.clipboard.writeText(text).then(
      () => Message.success(t(`已复制 ${what ?? text}`, `Copied ${what ?? text}`)),
      () => Message.error(t("复制失败", "Copy failed")),
    );
  };
  return (
    <Tooltip content={t("复制", "Copy")}>
      <button type="button" className="set-icon-btn" aria-label={t("复制", "Copy")} onClick={(ev) => { ev.stopPropagation(); run(); }}>
        <I name="copy" />
      </button>
    </Tooltip>
  );
}

// The first character of a name in a round tile; the colour follows the role, not the name.
export function Avatar({ name, admin }: { name: string; admin?: boolean }) {
  return <span className={`set-av${admin ? " adm" : ""}`} aria-hidden="true">{name.slice(0, 1).toUpperCase()}</span>;
}

// A few chips, the rest counted as "+N" with the full list on hover.
export function Chips({ items, max = 3 }: { items: string[]; max?: number }) {
  const shown = items.slice(0, max);
  const rest = items.length - shown.length;
  return (
    <span className="set-chips">
      {shown.map((n) => <span key={n} className="set-chip mono">{n}</span>)}
      {rest > 0 && (
        <Tooltip content={items.slice(max).join(", ")}>
          <span className="set-chip more">+{rest}</span>
        </Tooltip>
      )}
    </span>
  );
}
