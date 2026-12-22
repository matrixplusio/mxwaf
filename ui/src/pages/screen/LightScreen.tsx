import { useEffect, useMemo, useRef, type ReactNode } from "react";
import { CountUp } from "../../components/CountUp.tsx";
import { I } from "../../components/icons.tsx";
import { LogoSymbol } from "../../components/Logo.tsx";
import { KpiIcon, NotEnabled, NotWired, Skeleton, useDraft } from "../../components/ui.tsx";
import { useApp } from "../../lib/app.tsx";
import { isPrivateAddress, regionLabel } from "../../lib/traffic.ts";
import { useLang } from "../../lib/i18n.tsx";
import { href } from "../../lib/route.ts";
import { useTick } from "../stats/common.tsx";
import { rank } from "../stats/data.ts";
import { go, LiveBars, RankList } from "../stats/widgets.tsx";
import { DotMap } from "./DotMap.tsx";
import { Attribution } from "../settings/trafficTab.tsx";
import { Freshness, PartialEmpty, PartialMark, Placeholder, ScopeNote, useTrafficOff, useWallBlocked, useWallPlaces, useWallTraffic, type ScreenState } from "./parts.tsx";
import { SAMPLE_TARGET, samplePlace, sampleSources } from "./sample.ts";
import "./screen.css";

const DAY = 24;

// The light wall: totals and the top sources on the left, a dot-matrix world in the middle,
// live attacks on the right, a thin QPS strip below. Counts come from the event store of every
// namespace in scope; geography, visitors, requests and QPS have no API yet.
export function LightScreen({ title, tools, state }: { title: string; tools: ReactNode; state: ScreenState }) {
  const { t, lang } = useLang();
  const { info } = useApp();
  const draft = useDraft();
  const second = useTick(1000);
  const store = info.eventStore;
  const data = state.data;
  const now = data?.now ?? 0;
  // Visitors, requests and the rate from traffic statistics; "—" where they are off.
  const traffic = useWallTraffic(data?.namespaces, now - DAY * 3_600_000, 90);
  const day = traffic.summary;
  const qps = traffic.rate?.values.slice(-90) ?? [];
  const { off, na } = useTrafficOff();

  const ev = useMemo(() => data?.events ?? [], [data]);
  const capped = data?.capped ?? false;
  // Counted on the server for every namespace in scope, the same figure the other pages show.
  const blocked = useWallBlocked(data?.namespaces, now ? now - DAY * 3_600_000 : 0);
  const perIp = useMemo(() => {
    const m = new Map<string, number>();
    for (const e of ev) if (e.client) m.set(e.client, (m.get(e.client) ?? 0) + 1);
    return m;
  }, [ev]);
  const top = useMemo(() => rank(ev, (e) => e.client, 5), [ev]);
  const stream = ev.filter((e) => e.outcome === "blocked").slice(0, 24);
  // Sample geography for the sample backend; the region database's otherwise, the column
  // left out without one.
  const located = draft || info.traffic?.regions === true;
  const place = (e: { client: string | null; region?: { country?: string; subdivision?: string } }) => {
    if (draft) return e.client ? samplePlace(e.client)[lang] : "—";
    const code = e.region?.subdivision ?? e.region?.country;
    if (code) return regionLabel(code, lang);
    return isPrivateAddress(e.client) ? t("内网", "Private") : "—";
  };

  // Sources by the region database's country, the sites where their Gateway says; the sample's
  // for the sample backend.
  const real = useWallPlaces(ev, Boolean(draft));
  const places = useMemo(() => {
    if (!draft) return real;
    const rows = rank(ev, (e) => e.client, 8);
    const sources = rows.length ? sampleSources(rows).map((s) => ({ lon: s.lon, lat: s.lat, count: s.count, label: `${s.ip} · ${s.place[lang]}` })) : [];
    return { sources, site: { ...SAMPLE_TARGET, name: "" }, geo: null };
  }, [draft, real, ev, lang]);
  const sources = places.sources;

  // Rows that arrive on a refresh slide in; the ones already shown stay still.
  const seen = useRef<Set<string>>(new Set());
  const ids = stream.map((e) => e.request_id).join(",");
  const fresh = new Set(stream.filter((e) => seen.current.size > 0 && !seen.current.has(e.request_id)).map((e) => e.request_id));
  useEffect(() => {
    seen.current = new Set(ids.split(",").filter(Boolean));
  }, [ids]);

  const locale = lang === "zh" ? "zh-CN" : "en-GB";
  const clock = useMemo(() => {
    const d = new Date();
    return {
      time: d.toLocaleTimeString(locale, { hour12: false }),
      date: `${d.toLocaleDateString(locale, { year: "numeric", month: "2-digit", day: "2-digit" })} ${d.toLocaleDateString(locale, { weekday: "short" })}`,
    };
  }, [second, locale]); // eslint-disable-line
  const dash = "—";
  const whole = (n: number) => Math.round(n).toLocaleString();
  const log = href.attack("log");
  // A lower bound: some namespace failed, answered incompletely, or was not queried.
  const partial = Boolean(data?.eventsPartial);

  // Every events panel goes through here: no store, still loading, nothing answered, or content.
  const events = (body: () => ReactNode, rows = 4) => {
    if (!store) return <Placeholder icon="inbox" tone="muted" small>{t("未启用事件存储；启用后这里显示拦截统计", "No event store; block statistics appear here once it is enabled")}</Placeholder>;
    if (!data) return state.error ? <Placeholder icon="alert" tone="bad" small>{t("读取失败，30 秒后重试", "Could not load; retrying in 30 s")}</Placeholder> : <Skeleton rows={rows} />;
    if (!data.events) return <Placeholder icon="alert" tone="bad" small>{t("范围内没有命名空间答复事件查询", "No namespace in scope answered the event query")}</Placeholder>;
    return body();
  };

  return (
    <div className="scr-light">
      <header className="sl-h">
        <LogoSymbol className="logo" />
        <h1>{title || t("MXWAF 安全态势", "MXWAF security wall")}</h1>
        <Freshness state={state} />
        <span className="sl-clock">
          <b className="mono">{clock.time}</b>
          <span>{clock.date}</span>
        </span>
        <div className="sl-tools">{tools}</div>
      </header>

      <ScopeNote data={data} />
      {!store && <NotEnabled what={t("拦截统计", "Block statistics")} />}

      <div className="sl-body">
        <aside className="sl-left">
          <div className="sl-kpi">
            <KpiIcon name="users" tone="brand" />
            <div>
              <span className="l" title={traffic.on ? t("估算值：按「地址 + UA」", "An estimate, from address and user agent") : off}>{t("独立访客 · 24 小时（估算）", "Unique visitors · 24 h (est.)")}</span>
              <b>{day ? <CountUp value={day.visitors} format={whole} /> : na}</b>
            </div>
          </div>
          <div className="sl-kpi">
            <KpiIcon name="pulse" tone="ok" />
            <div>
              <span className="l" title={traffic.on ? undefined : off}>{t("请求 · 24 小时", "Requests · 24 h")}</span>
              <b>{day ? <>{day.partial && "≥"}<CountUp value={day.requests} format={whole} /></> : na}</b>
            </div>
          </div>
          <div className="sl-kpi" title={capped ? t("只统计了已加载的事件", "Counted over the loaded events only") : undefined}>
            <KpiIcon name="shield" tone="bad" />
            <div>
              <span className="l">{t("拦截 · 24 小时", "Blocked · 24 h")}{partial && <PartialMark />}</span>
              <b className="bad">{blocked ? <>{blocked.partial && "≥"}<CountUp value={blocked.count} format={whole} /></> : dash}</b>
            </div>
          </div>
          <section className="sl-card sl-top">
            <h3>{t("攻击 IP Top 5", "Top 5 attacking IPs")}<span className="faint">{t("近 48 小时", "48 h")}</span>{partial && <PartialMark />}</h3>
            <div className="sl-top-b">
              {events(() =>
                top.length === 0 ? (
                  (partial ? <PartialEmpty what={t("攻击来源", "attack sources")} /> : <Placeholder icon="users" tone="ok">{t("近 48 小时没有攻击来源；有拦截后这里列出次数最多的 5 个 IP", "No attack sources in 48 hours; the five busiest IPs appear here")}</Placeholder>)
                ) : (
                  <RankList
                    tone="bad"
                    mono
                    rows={top.map((x) => ({ key: x.key, label: draft ? <>{x.key}<span className="faint sl-geo"> · {place({ client: x.key })}</span></> : x.key, title: x.key, count: x.count }))}
                    onPick={() => go(log)}
                  />
                ),
              )}
            </div>
          </section>
        </aside>

        <main className="sl-map">
          <div className="sl-map-h">
            <h3>{t("攻击来源", "Attack sources")}</h3>
            {draft
              ? <NotWired hint={t("示例数据：来源位置与防护站点位置都是示意", "Sample data: source and site positions are illustrative")} />
              : !places.site && <NotWired hint={info.hostConfig ? t("没设站点位置：在「站点与路由 → 网关设置」里选", "No site location: pick one under Sites and routes → Gateway settings") : t("没设站点位置：GatewayPolicy 的 spec.location", "No site location: a GatewayPolicy's spec.location")} />}
          </div>
          <DotMap
            sources={sources}
            target={places.site}
            targetLabel={places.site?.name || t("防护站点", "Protected site")}
            label={t("攻击来源地图", "Map of attack sources")}
          />
          {sources.length === 0 && (
            <p className="sl-map-cap">
              <I name="globe" />
              {partial
                ? t("数据不完整：已读到的部分里没有攻击来源", "Data incomplete: no attack sources in what could be read")
                : !draft && !info.traffic?.regions
                ? (info.traffic?.switchable ? t("没有可用的地区库：在「设置 → 流量统计」里下载", "No region database: download one under Settings → Traffic statistics") : t("没有地区库，来源画不到地图上", "No region database; sources cannot be placed"))
                : t("近 48 小时没有可定位的攻击来源", "No attack source to place in 48 hours")}
            </p>
          )}
          {places.geo?.attribution && <Attribution geo={places.geo} className="sl-credit" />}
        </main>

        <aside className="sl-card sl-right">
          <h3>{t("实时 Web 攻击", "Live web attacks")}{draft && <NotWired hint={t("示例数据，「位置」一列是示例", "Sample data; the Location column is a sample")} />}{partial && <PartialMark />}<span className="live push"><i /></span></h3>
          <div className={`sl-list-h${located ? "" : " no-loc"}`}>
            <span>IP</span>
            {located && <span>{t("位置", "Location")}</span>}
            <span>{t("时间", "Time")}</span>
            <span className="r" title={t("这个 IP 近 48 小时被拦截的次数", "Times this address was blocked in 48 hours")}>{t("该 IP 48 小时", "This IP, 48 h")}</span>
          </div>
          <div className={`sl-list${stream.length ? "" : " idle"}${located ? "" : " no-loc"}`}>
            {events(
              () =>
                stream.length === 0 ? (
                  (partial ? <PartialEmpty what={t("拦截", "blocks")} /> : <Placeholder icon="shield" tone="ok">{t("近 48 小时没有拦截；新的拦截会实时出现在这里", "Nothing blocked in 48 hours; new blocks appear here as they happen")}</Placeholder>)
                ) : (
                  stream.map((e) => (
                    <a key={`${e.request_id}-${e.time}`} href={log} className={fresh.has(e.request_id) ? "new" : undefined} title={`${e.namespace ? `${e.namespace} · ` : ""}${e.host}${e.path}`}>
                      <span className="mono" title={e.client ?? undefined}>{e.client ?? dash}</span>
                      {located && <span className="dim">{place(e)}</span>}
                      <span className="mono faint">{new Date(e.time).toLocaleTimeString(locale, { hour12: false })}</span>
                      <span className="num r">{e.client ? (perIp.get(e.client) ?? 1).toLocaleString() : dash}</span>
                    </a>
                  ))
                ),
              8,
            )}
          </div>
        </aside>
      </div>

      <footer className="sl-qps">
        <span className="l"><I name="gauge" />{t("实时 QPS", "Live QPS")}</span>
        <b className="num">{traffic.rate?.current != null ? <CountUp value={traffic.rate.current} format={whole} /> : na}</b>
        <div className="bars">
          {qps.length ? <LiveBars values={qps} height={36} label={t("实时 QPS", "Live QPS")} /> : <span className="sl-qps-idle"><i /><em>{traffic.on ? t("正在读取每 5 秒的请求速率", "Reading the rate every 5 s") : off}</em></span>}
        </div>
      </footer>
    </div>
  );
}
