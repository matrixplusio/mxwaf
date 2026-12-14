import { Tooltip } from "@arco-design/web-react";
import type { ReactNode } from "react";
import { CountUp } from "../../components/CountUp.tsx";
import type { IconName } from "../../components/icons.tsx";
import { I } from "../../components/icons.tsx";
import { KpiIcon, NotWired } from "../../components/ui.tsx";
import type { Rank } from "./detailData.ts";

// Presentational pieces of the application detail page; no loading, no writes.

export function Kpi({ icon, tone, label, value, atLeast, format, foot, sample, missing, href, onClick }: {
  icon: IconName;
  tone?: "brand" | "bad" | "warn" | "ok";
  label: string;
  // undefined: no source for it; the tile shows "—" with `missing` as the reason.
  value: number | undefined;
  atLeast?: boolean;
  format?: (n: number) => string;
  foot?: ReactNode;
  sample?: boolean;
  missing?: string;
  href?: string;
  onClick?: () => void;
}) {
  const body = (
    <>
      <span className="l"><KpiIcon name={icon} tone={tone} />{label}{sample && <NotWired />}</span>
      <span className={`v${tone === "bad" && value ? " bad" : ""}${tone === "warn" && value ? " warn" : ""}`}>
        {value === undefined ? (
          <Tooltip content={missing}><span className="faint">—</span></Tooltip>
        ) : (
          <>{atLeast && <small>≥</small>}<CountUp value={value} format={format} /></>
        )}
      </span>
      {foot && <span className="f">{foot}</span>}
    </>
  );
  if (href) return <a className="ap-kpi" href={href} onClick={onClick}>{body}</a>;
  return <div className="ap-kpi">{body}</div>;
}

// Ranked rows with a bar; the darker part of the bar is what was blocked, the rest would
// have been blocked had the route not been observing.
export function RankRows({ rows, label, color, empty, onPick, onHover }: {
  rows: Rank[];
  label?: (key: string) => string;
  color?: (i: number) => string | undefined;
  empty: string;
  onPick?: (key: string) => void;
  onHover?: (i: number | null) => void;
}) {
  if (rows.length === 0) return <p className="faint ap-empty">{empty}</p>;
  const max = Math.max(1, ...rows.map((r) => r.count));
  return (
    <div className="ap-rank" onMouseLeave={() => onHover?.(null)}>
      {rows.map((r, i) => {
        const text = label ? label(r.key) : r.key;
        const c = color?.(i);
        return (
          <button type="button" key={r.key} className="it" onClick={() => onPick?.(r.key)} onMouseEnter={() => onHover?.(i)} onFocus={() => onHover?.(i)} title={text}>
            <span className="k">
              {c ? <i className="dot" style={{ background: c }} /> : <b className="n">{i + 1}</b>}
              <span className="txt">{text}</span>
            </span>
            <span className="track">
              <span className="fill" style={{ width: `${(r.count / max) * 100}%` }}>
                <span className="blk" style={{ width: `${r.count ? (r.blocked / r.count) * 100 : 0}%` }} />
              </span>
            </span>
            <span className="v num">{r.count.toLocaleString()}</span>
          </button>
        );
      })}
    </div>
  );
}

// One module of the "protection modules" list.
export function ModuleRow({ icon, title, badge, summary, stat, statLabel, href, onClick, disabled, main, tip }: {
  icon: IconName;
  title: string;
  badge: ReactNode;
  summary: ReactNode;
  stat?: ReactNode;
  statLabel?: ReactNode;
  href?: string;
  onClick?: () => void;
  disabled?: boolean;
  main?: boolean;
  tip?: string | null;
}) {
  const inner = (
    <>
      <span className="ic"><I name={icon} /></span>
      <span className="body">
        <span className="hd">{title}{badge}</span>
        <span className="sum">{summary}</span>
      </span>
      {stat !== undefined && <span className="stat"><b className="num">{stat}</b><small>{statLabel}</small></span>}
      <I name="chev" />
    </>
  );
  const cls = `ap-module${main ? " lead" : ""}${disabled ? " off" : ""}`;
  let el: ReactNode;
  if (href && !disabled) el = <a className={cls} href={href}>{inner}</a>;
  else if (onClick) el = <button type="button" className={cls} disabled={disabled} onClick={onClick}>{inner}</button>;
  else el = <div className={cls} aria-disabled="true">{inner}</div>;
  return tip ? <Tooltip content={tip}><span className="ap-module-wrap">{el}</span></Tooltip> : el;
}

export function ago(minutes: number, t: (zh: string, en: string) => string): string {
  if (minutes < 1) return t("刚刚", "just now");
  if (minutes < 60) return t(`${minutes} 分钟前`, `${minutes} min ago`);
  const h = Math.floor(minutes / 60);
  return t(`${h} 小时前`, `${h} h ago`);
}
