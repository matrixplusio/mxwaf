import { Alert, Radio, Select } from "@arco-design/web-react";
import { useEffect, useState, type ReactNode } from "react";
import { I, type IconName } from "../../components/icons.tsx";
import { KpiIcon, NotWired, PageTabs } from "../../components/ui.tsx";
import { useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { href } from "../../lib/route.ts";
import { incompleteText, loadRoutes } from "./data.ts";
import "./stats.css";

// A clock that moves on its own, so the page refreshes without user action.
export function useTick(ms: number): number {
  const [n, setN] = useState(0);
  useEffect(() => {
    const h = window.setInterval(() => setN((x) => x + 1), ms);
    return () => window.clearInterval(h);
  }, [ms]);
  return n;
}

const ALL = "";

export function StatsTabs({ active, route, setRoute }: { active: "traffic" | "security"; route: string; setRoute: (r: string) => void }) {
  const { t } = useLang();
  const { backend, namespace, hours, setHours } = useApp();
  const routes = useLoad(() => loadRoutes(backend, namespace), [backend, namespace]);
  const names = (routes.data ?? []).map((r) => r.metadata.name);
  return (
    <PageTabs
      active={active}
      items={[
        { key: "traffic", label: t("流量分析", "Traffic"), href: href.stats() },
        { key: "security", label: t("安全态势", "Security"), href: href.stats("security") },
        { key: "screen", label: <><I name="screen" />{t("防护大屏", "Wall screen")}</>, href: href.screen },
      ]}
      right={
        <>
          <Select
            style={{ width: 180 }}
            value={route}
            onChange={(v: string) => setRoute(v)}
            loading={routes.loading}
            showSearch
            options={[{ label: t("全部应用", "All applications"), value: ALL }, ...names.map((n) => ({ label: n, value: n }))]}
          />
          <Select
            style={{ width: 140 }}
            value={hours}
            onChange={(v: number) => setHours(v)}
            options={[
              { label: t("近 1 小时", "Last hour"), value: 1 },
              { label: t("近 24 小时", "Last 24 hours"), value: 24 },
              { label: t("近 7 天", "Last 7 days"), value: 168 },
            ]}
          />
        </>
      }
    />
  );
}

export interface Cell {
  label: ReactNode;
  value: ReactNode;
  unit?: string;
  tone?: "bad";
  notWired?: boolean;
  hint?: string;
  icon?: IconName;
  iconTone?: "brand" | "bad" | "warn" | "ok";
}

// A metric strip where each number says on its own whether it is real; a strip
// of sample numbers only is framed as a whole instead.
export function Cells({ items }: { items: Cell[] }) {
  const allSample = items.every((c) => c.notWired);
  return (
    <div className={`panel strip stats-strip${allSample ? " sample" : ""}`}>
      {allSample && <span className="sample-tag"><NotWired /></span>}
      {items.map((c, i) => (
        <div key={i} title={c.hint}>
          {c.icon && <KpiIcon name={c.icon} tone={c.iconTone} />}
          <span className="l">{c.label}{c.notWired && !allSample && <NotWired />}</span>
          <span className={`v num${c.tone ? ` ${c.tone}` : ""}`}>{c.value}{c.unit && <small>{c.unit}</small>}</span>
        </div>
      ))}
    </div>
  );
}

export function Seg<V extends string>({ value, options, onChange }: { value: V; options: { value: V; label: string }[]; onChange: (v: V) => void }) {
  return <Radio.Group type="button" size="mini" value={value} onChange={(v: V) => onChange(v)} options={options} />;
}

// What only says how a range was counted, nothing missing: a note, not a warning. A day's
// view always reaches past the minute retention, and a warning on every default view would
// teach people to ignore the real ones.
const NOTES = new Set(["minute-retention"]);

export function Incomplete({ codes }: { codes: string[] }) {
  const { t } = useLang();
  const warnings = codes.filter((c) => !NOTES.has(c));
  const notes = codes.filter((c) => NOTES.has(c));
  return (
    <>
      {warnings.length > 0 && <Alert type="warning" title={t("结果可能不完整", "This answer may be incomplete")} content={<>{warnings.map((c) => <div key={c}>{incompleteText(c, t)}</div>)}</>} />}
      {notes.map((c) => <p key={c} className="faint">{incompleteText(c, t)}</p>)}
    </>
  );
}

// A count that is a floor rather than a total when more events exist than were read.
export function atLeast(n: number, capped: boolean): string {
  return `${capped ? "≥ " : ""}${n.toLocaleString()}`;
}

// Where the installation keeps statistics off (the default until load tested).
export function TrafficOff() {
  const { t } = useLang();
  return (
    <Alert
      type="info"
      title={t("流量统计没有开启：请求量、访客、状态码与实时 QPS 不显示。", "Traffic statistics are off: requests, visitors, status codes and the live rate are not shown.")}
      content={t("安装时打开 controlplane.traffic.enabled（默认关，压测后再开）。拦截与放行仍按安全事件统计。", "Turn on controlplane.traffic.enabled at install (off by default until load tested). Blocks and passes are still counted from security events.")}
    />
  );
}
