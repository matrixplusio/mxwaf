import { Select } from "@arco-design/web-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { ApiError, type Backend } from "../../api/backend.ts";
import type { DecisionEvent, EventQuery, GeoIPView, NamespaceList } from "../../api/types.ts";
import { Spot } from "../../components/art/Spot.tsx";
import { I, type IconName } from "../../components/icons.tsx";
import { asApiError, useApp, useLoad } from "../../lib/app.tsx";
import { blockedSince, type BlockCount } from "../../lib/blocks.ts";
import { minuteIso, numbers, perSecond, regionLabel, trafficOn, type TrafficNumbers } from "../../lib/traffic.ts";
import { COUNTRY_POINT } from "../../lib/places.ts";
import { href } from "../../lib/route.ts";
import type { MapSource } from "./DotMap.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { incompleteText } from "../stats/data.ts";
import { useTick } from "../stats/common.tsx";
import { ALL, loadScreen, MAX_NAMESPACES, type ScreenData } from "./scope.ts";

export interface ScreenState {
  data?: ScreenData;
  error?: ApiError;
  loading: boolean;
}

// One load may take this long; past it the requests are cancelled and the wall goes stale.
export const LOAD_TIMEOUT = 20_000;
export const REFRESH = 30_000;

export interface WallTraffic {
  on: boolean;
  summary: TrafficNumbers | null | undefined;
  rate: { values: number[]; current: number | null } | null | undefined;
}

// The wall's traffic: totals since `from` once a minute (summaries come a minute), the rate
// every 5 seconds over the last `bars` slots. Nothing is read where statistics are off.
export function useWallTraffic(namespaces: string[] | undefined, from: number, bars: number): WallTraffic {
  const { backend, info } = useApp();
  const on = trafficOn(info);
  const key = namespaces?.join(",") ?? "";
  // eslint-disable-next-line
  const view = useMemo(() => (namespaces?.length ? { namespaces } : null), [key]);
  const minute = useTick(60_000);
  const five = useTick(5_000);
  const since = minuteIso(from);
  const summary = useLoad(async () => (on && view ? numbers(await backend.trafficSummary(view, { from: since })) : null), [backend, on, view, since, minute]);
  const rate = useLoad(async () => (on && view ? perSecond(await backend.trafficRate(view, Math.max(60, bars * 5))) : null), [backend, on, view, bars, five]);
  return { on, summary: summary.data, rate: rate.data };
}

// Loads the wall and refreshes it every `every` ms. A tick while a load is still running is
// skipped, so a slow control plane never piles requests up; a load is cancelled after
// LOAD_TIMEOUT, and a change of scope cancels the one in flight and starts over.
export function useScreenData(backend: Backend, scope: string, fallback: string, store: boolean, hours: number, every = REFRESH): ScreenState {
  const [state, setState] = useState<ScreenState>({ loading: true });
  useEffect(() => {
    let live = true;
    let ctrl: AbortController | null = null;
    let timer = 0;
    const run = (first: boolean) => {
      if (ctrl && !first) return;
      const mine = new AbortController();
      ctrl = mine;
      timer = window.setTimeout(() => mine.abort(), LOAD_TIMEOUT);
      setState((s) => (first ? { loading: true } : { ...s, loading: true }));
      loadScreen(backend, scope, fallback, store, Date.now(), hours, mine.signal)
        .then(
          (data) => live && setState({ data, loading: false }),
          // Older data stays, and the header shows how old it is.
          (e: unknown) => live && setState((s) => ({ data: s.data, error: asApiError(e), loading: false })),
        )
        .finally(() => {
          window.clearTimeout(timer);
          if (ctrl === mine) ctrl = null;
        });
    };
    run(true);
    const h = window.setInterval(() => run(false), every);
    return () => {
      live = false;
      window.clearInterval(h);
      window.clearTimeout(timer);
      ctrl?.abort();
    };
  }, [backend, scope, fallback, store, hours, every]);
  return state;
}

// The "live" mark in the header, and the time the shown data was read. Past two refresh
// periods without a new answer the wall says where its data stopped instead of "live".
export function Freshness({ state }: { state: ScreenState }) {
  const { t, lang } = useLang();
  useTick(5000);
  const at = state.data?.now;
  const stale = at !== undefined && Date.now() - at > 2 * REFRESH;
  const hm = at === undefined ? "—" : new Date(at).toLocaleTimeString(lang === "zh" ? "zh-CN" : "en-GB", { hour12: false, hour: "2-digit", minute: "2-digit", second: stale ? undefined : "2-digit" });
  if (stale) return <span className="live stale" role="status"><i />{t(`数据停在 ${hm}`, `Data as of ${hm}`)}</span>;
  // Nothing has loaded yet: not "live" until a first answer arrives.
  if (at === undefined) {
    return state.error
      ? <span className="live stale" role="status"><i />{t("没有读到数据，30 秒后重试", "Nothing loaded; retrying in 30 s")}</span>
      : <span className="live stale"><i />{t("正在读取…", "Loading…")}</span>;
  }
  return (
    <span className="live">
      <i />{t("实时 · 每 30 秒刷新", "Live · every 30 s")}
      <span className="faint scr-at">{t(`数据时间 ${hm}`, `data at ${hm}`)}</span>
    </span>
  );
}

// The scope picker in the wall's header. Options are only what /namespaces returned, plus
// the console's own namespace when the list was cut short or could not be read.
export function ScopePicker({ value, onChange, listed, current }: { value: string; onChange: (v: string) => void; listed: NamespaceList | undefined; current: string }) {
  const { t } = useLang();
  const names = [...new Set([...(listed?.items ?? []), ...(listed && !listed.truncated && listed.items.length ? [] : [current])])];
  return (
    <Select
      className="scr-scope"
      size="small"
      value={value}
      onChange={(v: string) => onChange(v)}
      showSearch
      triggerProps={{ autoAlignPopupWidth: false }}
      aria-label={t("统计范围", "Scope")}
      options={[{ value: ALL, label: t("全部命名空间", "All namespaces") }, ...names.map((n) => ({ value: n, label: n }))]}
    />
  );
}

// What the wall could not count, in one line under the header; nothing when all answered.
export function ScopeNote({ data }: { data: ScreenData | undefined }) {
  const { t } = useLang();
  const { info } = useApp();
  if (!data) return null;
  const parts: string[] = [];
  // A host has no namespaces: the list is not there to be read, and the one it counts is all.
  if (data.listFailed !== null && !info.hostConfig) parts.push(t(`命名空间列表读不到（${data.listFailed || "无响应"}），只统计了 ${data.namespaces[0]}`, `The namespace list could not be read (${data.listFailed || "no answer"}); only ${data.namespaces[0]} is counted`));
  if (data.leftOut > 0 || data.truncated) parts.push(t(`只统计了前 ${data.namespaces.length} 个命名空间`, `Only the first ${data.namespaces.length} namespaces are counted`) + (data.leftOut > 0 ? t(`（上限 ${MAX_NAMESPACES}，另有 ${data.leftOut} 个未统计）`, ` (limit ${MAX_NAMESPACES}, ${data.leftOut} more left out)`) : t("（列表本身不完整）", " (the list itself is incomplete)")));
  const byNs = new Map<string, string[]>();
  for (const f of data.failed) byNs.set(f.namespace, [...(byNs.get(f.namespace) ?? []), `${f.what === "events" ? t("事件", "events") : t("应用", "routes")} ${f.status || t("无响应", "no answer")}`]);
  if (byNs.size) parts.push(t("读取失败：", "Could not read: ") + [...byNs].map(([ns, w]) => t(`${ns}（${w.join("、")}）`, `${ns} (${w.join(", ")})`)).join(t("，", ", ")));
  for (const i of data.incomplete) parts.push(t(`${i.namespace}：`, `${i.namespace}: `) + incompleteText(i.code, t));
  const quiet = data.unserved.length > 0 && (
    <p className="scr-note quiet">
      <span title={data.unserved.join(", ")}>{t(`${data.unserved.length} 个命名空间没有被网关服务的路由，不计入`, `${data.unserved.length} namespaces have no route a gateway serves and are not counted`)}</span>
    </p>
  );
  if (!parts.length) return quiet || null;
  const served = data.namespaces.filter((ns) => !data.unserved.includes(ns)).length;
  const counted = data.namespaces.filter((ns) => !data.unserved.includes(ns) && !byNs.has(ns)).length;
  return (
    <>
      <p className="scr-note" role="status">
        <I name="info" />
        <span>{parts.join(t("；", "; "))}</span>
        <span className="faint">{t(`已统计 ${counted} / ${served} 个命名空间`, `${counted} / ${served} namespaces counted`)}</span>
      </p>
      {quiet}
    </>
  );
}

// An empty panel and one line on what will appear here. A full-size calm panel ("nothing
// blocked") shows the console's quiet spot; the small and warning ones keep the icon disc.
export function Placeholder({ icon, children, tone = "brand", small }: { icon: IconName; children: ReactNode; tone?: "brand" | "ok" | "muted" | "bad" | "warn"; small?: boolean }) {
  return (
    <div className={`scr-ph t-${tone}${small ? " small" : ""}`}>
      {tone === "ok" && !small ? <Spot kind="quiet" /> : <span className="disc"><i /><I name={icon} /></span>}
      <p>{children}</p>
    </div>
  );
}

// Flags in the address bar, for development with the sample backend only: ?screen-empty
// shows the wall with no events; ?screen-partial makes the first namespace answer "gateway
// not ready" and the last one refuse (403). Ignored when there is no sample backend.
export function devMode(backend: Backend): "empty" | "partial" | null {
  if (!backend.draft) return null;
  try {
    const q = new URLSearchParams(window.location.search);
    return q.has("screen-empty") ? "empty" : q.has("screen-partial") ? "partial" : null;
  } catch {
    return null;
  }
}

export function simulated(backend: Backend, mode: "empty" | "partial"): Backend {
  // Chained, not spread: methods on a class prototype would be lost by a spread.
  const b = Object.create(backend) as Backend;
  if (mode === "empty") return Object.assign(b, { listEvents: async () => ({ items: [] }) });
  return Object.assign(b, {
    listEvents: async (ns: string, q: EventQuery, signal?: AbortSignal) => {
      const names = (await backend.namespaces()).items;
      if (ns === names[names.length - 1] && names.length > 1) throw new ApiError(403, "forbidden");
      const p = await backend.listEvents(ns, q, signal);
      return ns === names[0] ? { ...p, items: [], incomplete: ["gateway-not-ready"] } : p;
    },
  });
}

// Beside a count that is a lower bound: some namespace failed or answered incompletely.
export function PartialMark() {
  const { t } = useLang();
  return <span className="scr-partial" title={t("部分命名空间读取失败或数据不完整，见上方提示；实际可能更多", "Some namespaces failed or answered incompletely (see the note above); the real figure may be higher")}>{t("不完整", "partial")}</span>;
}

// The empty state of an events panel when the counts are partial: never the green "nothing
// blocked", as the missing namespaces may well have blocked something.
export function PartialEmpty({ what }: { what: string }) {
  const { t } = useLang();
  return <Placeholder icon="alert" tone="warn">{t(`数据不完整：已读到的部分里没有${what}，不代表没有攻击`, `Data incomplete: no ${what} in what could be read, which does not mean there were none`)}</Placeholder>;
}

// Blocked since `sinceMs`, counted on the server for every namespace in scope (lib/blocks.ts):
// the same figure as the other pages. Asked again once a minute at most.
export function useWallBlocked(namespaces: string[] | undefined, sinceMs: number): BlockCount | null {
  const { backend, info } = useApp();
  const scope = namespaces?.join("\n") ?? "";
  const minute = Math.floor(sinceMs / 60_000);
  const state = useLoad(async (): Promise<BlockCount | null> => {
    if (!namespaces || !info.eventStore || sinceMs === 0) return null;
    const since = new Date(minute * 60_000).toISOString();
    let count = 0;
    let partial = false;
    for (const ns of namespaces) {
      const b = await blockedSince(backend, info, ns, since);
      count += b.count;
      partial ||= b.partial;
    }
    return { count, partial, source: "events" };
    // eslint-disable-next-line
  }, [backend, scope, info.eventStore, minute]);
  return state.data ?? null;
}

// Why the traffic figures are empty, and what stands in for a figure. A host's switch is on
// the settings page, so the figure links there.
export function useTrafficOff(): { off: string; na: ReactNode } {
  const { info } = useApp();
  const { t } = useLang();
  if (info.traffic?.switchable) {
    const off = t("流量统计没有开启：在「设置 → 流量统计」里打开", "Traffic statistics are off: turn them on under Settings → Traffic statistics");
    return { off, na: <a className="scr-na" href={href.settings("traffic")} title={off}>{t("未开启，去设置", "Off · turn on")}</a> };
  }
  if (info.hostConfig) {
    const off = t("这个控制面不支持流量统计", "This control plane keeps no traffic statistics");
    return { off, na: <span className="scr-na">{t("不支持", "Not available")}</span> };
  }
  return { off: t("流量统计没有开启（controlplane.traffic.enabled）", "Traffic statistics are off (controlplane.traffic.enabled)"), na: "—" };
}

export interface WallPlaces {
  sources: MapSource[];
  // The protected sites: the first Gateway with a location; null when none has one.
  site: { lon: number; lat: number; name: string } | null;
  // The region database's credit, when it asks for one.
  geo: GeoIPView | null;
}

// Nothing for the sample backend: the wall draws the sample's own places there.
// Where the attacks came from, by the region the event store put each address in, drawn at
// its country; where the sites are, from the Gateways' locations.
export function useWallPlaces(events: DecisionEvent[], draft: boolean): WallPlaces {
  const { backend, info } = useApp();
  const { lang } = useLang();
  const minute = useTick(60_000);
  const gateways = useLoad(async () => (draft ? null : (await backend.listGateways()).items), [backend, draft, minute]);
  const geo = useLoad(async () => (!draft && info.traffic?.switchable ? backend.getGeoIP() : null), [backend, draft, info.traffic?.switchable, info.traffic?.regions]);
  const sources = useMemo<MapSource[]>(() => {
    if (draft) return [];
    const by = new Map<string, number>();
    for (const e of events) {
      const c = e.region?.country;
      if (c && COUNTRY_POINT[c]) by.set(c, (by.get(c) ?? 0) + 1);
    }
    return [...by.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12).map(([c, count]) => ({ ...COUNTRY_POINT[c]!, count, label: `${regionLabel(c, lang)} · ${count.toLocaleString()}` }));
  }, [draft, events, lang]);
  const located = gateways.data?.find((g) => g.location)?.location;
  const site = !draft && located ? { lon: located.lon, lat: located.lat, name: located.name } : null;
  return { sources, site, geo: geo.data ?? null };
}
