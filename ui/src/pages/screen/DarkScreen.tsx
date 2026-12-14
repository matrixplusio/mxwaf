import { useEffect, useMemo, useRef, type ReactNode } from "react";
import { CountUp } from "../../components/CountUp.tsx";
import { I } from "../../components/icons.tsx";
import { LogoSymbol } from "../../components/Logo.tsx";
import { Badge, ConditionBadge, NotEnabled, Skeleton } from "../../components/ui.tsx";
import { useApp } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { CATEGORIES } from "../../lib/reasons.ts";
import { href } from "../../lib/route.ts";
import { useTick } from "../stats/common.tsx";
import { bucketize, categoryOf, distinct, rank } from "../stats/data.ts";
import { go, RankList, RingLegend, Trend } from "../stats/widgets.tsx";
import "../stats/stats.css";
import { Freshness, PartialEmpty, PartialMark, Placeholder, ScopeNote, useWallBlocked, useWallTraffic, type ScreenState } from "./parts.tsx";
import "./screen.css";

// The dark wall: big totals across the top, sources and gateways on the left, the hourly
// trend and attack types in the middle, the live stream on the right.
export function DarkScreen({ title, tools, state }: { title: string; tools: ReactNode; state: ScreenState }) {
  const { t, lang } = useLang();
  const { info } = useApp();
  const second = useTick(1000);
  const store = info.eventStore;
  const data = state.data;
  const now = data?.now ?? 0;
  const midnight = useMemo(() => {
    const d = new Date(now);
    d.setHours(0, 0, 0, 0);
    return d.getTime();
  }, [now]);
  // Requests since midnight and the rate from traffic statistics; "—" where they are off.
  const traffic = useWallTraffic(data?.namespaces, midnight, 24);
  const off = t("流量统计没有开启（controlplane.traffic.enabled）", "Traffic statistics are off (controlplane.traffic.enabled)");

  const ev = useMemo(() => data?.events ?? [], [data]);
  const capped = data?.capped ?? false;
  const today = useMemo(() => ev.filter((e) => Date.parse(e.time) >= midnight), [ev, midnight]);
  // Counted on the server, the same figure as the other pages.
  const blockedToday = useWallBlocked(data?.namespaces, now ? midnight : 0);
  const day = useMemo(
    () => ({ b: bucketize(ev, 24, now, (e) => e.type === "decision" && e.outcome === "blocked"), f: bucketize(ev, 24, now, (e) => e.type === "decision" && e.outcome === "flagged") }),
    [ev, now],
  );
  const types = rank(today, categoryOf, 50);
  const slices = types.length > 6 ? [...types.slice(0, 5), { key: "_rest", count: types.slice(5).reduce((n, x) => n + x.count, 0) }] : types;
  const label = (c: string) => CATEGORIES[c]?.[lang] ?? (c === "access" ? t("黑白名单", "Access list") : c === "other" ? t("其他", "Other") : c);
  const stream = ev.filter((e) => e.outcome === "blocked").slice(0, 16);
  const log = href.attack("log");

  // New arrivals slide in on refresh; rows already shown stay still.
  const seen = useRef<Set<string>>(new Set());
  const ids = stream.map((e) => e.request_id).join(",");
  const fresh = new Set(stream.filter((e) => seen.current.size > 0 && !seen.current.has(e.request_id)).map((e) => e.request_id));
  useEffect(() => {
    seen.current = new Set(ids.split(",").filter(Boolean));
  }, [ids]);

  const clock = useMemo(() => new Date().toLocaleString(lang === "zh" ? "zh-CN" : "en-GB", { hour12: false }), [second, lang]); // eslint-disable-line
  const dash = "—";
  const whole = (n: number) => Math.round(n).toLocaleString();
  const haveEvents = Boolean(store && data?.events);
  // A lower bound: some namespace failed, answered incompletely, or was not queried.
  const partial = Boolean(data?.eventsPartial);
  const atLeast = capped || partial;
  const floor = (n: number) => (haveEvents ? <>{atLeast && "≥"}<CountUp value={n} format={whole} /></> : dash);

  const events = (body: () => ReactNode, rows = 4) => {
    if (!store) return <Placeholder icon="inbox" tone="muted" small>{t("未启用事件存储；启用后这里显示拦截统计", "No event store; block statistics appear here once it is enabled")}</Placeholder>;
    if (!data) return state.error ? <Placeholder icon="alert" tone="bad" small>{t("读取失败，30 秒后重试", "Could not load; retrying in 30 s")}</Placeholder> : <Skeleton rows={rows} />;
    if (!data.events) return <Placeholder icon="alert" tone="bad" small>{t("范围内没有命名空间答复事件查询", "No namespace in scope answered the event query")}</Placeholder>;
    return body();
  };

  return (
    <div className="screen wall">
      <header className="scr-h">
        <LogoSymbol className="logo" />
        <h1>{title || t("MXWAF 安全态势", "MXWAF security wall")}</h1>
        <Freshness state={state} />
        <span className="clock">{clock}</span>
        {tools}
        <ScopeNote data={data} />
      </header>

      {!store && <NotEnabled what={t("拦截统计", "Block statistics")} />}

      <section className="big">
        <div className="panel">
          <span className="l" title={traffic.on ? undefined : off}><I name="pulse" />{t("今日请求", "Requests today")}</span>
          <b>{traffic.summary ? <>{traffic.summary.partial && "≥"}<CountUp value={traffic.summary.requests} format={whole} /></> : dash}</b>
        </div>
        <div className="panel bad" title={capped ? t("只统计了已加载的事件", "Counted over the loaded events only") : undefined}>
          <span className="l"><I name="shield" />{t("今日拦截", "Blocked today")}{partial && <PartialMark />}</span>
          <b>{blockedToday ? <>{blockedToday.partial && "≥"}<CountUp value={blockedToday.count} format={whole} /></> : dash}</b>
        </div>
        <div className="panel">
          <span className="l"><I name="alert" />{t("今日攻击 IP", "Attacking IPs today")}{partial && <PartialMark />}</span>
          <b>{floor(distinct(today, (e) => e.client))}</b>
        </div>
        <div className="panel">
          <span className="l" title={traffic.on ? t("约晚 5–10 秒", "About 5–10 s behind") : off}><I name="gauge" />{t("实时 QPS", "Live QPS")}</span>
          <b>{traffic.rate?.current != null ? <CountUp value={traffic.rate.current} format={whole} /> : dash}</b>
        </div>
        <div className="panel">
          <span className="l"><I name="server" />{t("防护应用 · 网关", "Applications · Gateways")}{data?.routesPartial && <PartialMark />}</span>
          <b>{data?.routes ? <>{data.routesPartial && "≥"}{data.routes.length}</> : dash}<span className="sep"> · </span>{data?.gateways ? data.gateways.items.length : dash}</b>
        </div>
      </section>

      <section className="grid3">
        <div className="col">
          <div className="panel grow ips">
            <h3>{t("攻击来源 IP", "Top source IPs")}<span className="faint">{t("近 48 小时", "48 h")}</span>{partial && <PartialMark />}</h3>
            <div className="scroll-free">
              {events(() => {
                const rows = rank(ev, (e) => e.client, 8);
                return rows.length ? <RankList tone="bad" mono initial={8} rows={rows.map((x) => ({ key: x.key, label: x.key, count: x.count }))} onPick={() => go(log)} /> : (partial ? <PartialEmpty what={t("攻击来源", "attack sources")} /> : <Placeholder icon="users" tone="ok">{t("近 48 小时没有攻击来源；有拦截后这里列出次数最多的 IP", "No attack sources in 48 hours; the busiest IPs appear here")}</Placeholder>);
              })}
            </div>
          </div>
          <div className="panel grow">
            <h3>{t("受攻击应用", "Attacked applications")}<span className="faint">{t("近 48 小时", "48 h")}</span>{partial && <PartialMark />}</h3>
            <div className="scroll-free">
              {events(() => {
                const rows = rank(ev, (e) => (e.route ? `${e.namespace ? `${e.namespace}/` : ""}${e.route}` : null), 5);
                return rows.length ? <RankList tone="s2" initial={5} rows={rows.map((x) => ({ key: x.key, label: x.key, count: x.count }))} onPick={() => go(log)} /> : (partial ? <PartialEmpty what={t("受攻击的应用", "attacked applications")} /> : <Placeholder icon="app" tone="ok">{t("没有应用受到攻击；有拦截后这里按应用排名", "No application attacked; blocked applications are ranked here")}</Placeholder>);
              })}
            </div>
          </div>
          <div className="panel">
            <h3>{t("网关", "Gateways")}</h3>
            {!data ? (
              <Skeleton rows={2} />
            ) : !data.gateways ? (
              <Placeholder icon="alert" tone="bad" small>{t(`网关列表读取失败（${data.gatewaysFailed || "无响应"}）`, `Could not read the Gateways (${data.gatewaysFailed || "no answer"})`)}</Placeholder>
            ) : data.gateways.items.length === 0 ? (
              <Placeholder icon="server" tone="muted" small>{t("没有可见的网关", "No visible Gateways")}</Placeholder>
            ) : (
              <div className="nodes">
                {data.gateways.items.slice(0, 4).map((x) => (
                  <div className="node" key={`${x.metadata.namespace}/${x.metadata.name}`}>
                    <ConditionBadge c={x.conditions?.find((c) => c.type === "Programmed")} />
                    <span className="mono">{x.metadata.namespace}/{x.metadata.name}</span>
                    {x.configVersion && <span className="faint mono cfg">{x.configVersion.slice(0, 8)}</span>}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="col mid">
          <div className="panel grow big-chart">
            <h3>{t("每小时拦截", "Blocks per hour")}<span className="faint">{t("近 24 小时", "Last 24 hours")}</span>{capped && <span className="faint">{t(`· 按已加载的 ${ev.length} 条`, `· over ${ev.length} loaded`)}</span>}{partial && <PartialMark />}</h3>
            <div className="fill">
              {events(() => (
                <Trend
                  height="100%"
                  times={day.b.times}
                  step={day.b.step}
                  series={[
                    { name: t("拦截", "Blocked"), color: 1, values: day.b.values },
                    { name: t("观测命中", "Would block"), color: 0, values: day.f.values },
                  ]}
                  label={t("每小时拦截", "Blocks per hour")}
                />
              ))}
            </div>
          </div>
          <div className="panel scr-types">
            <h3>{t("今日攻击类型", "Attack types today")}<span className="faint">{t("含本来会拦", "includes would-block")}</span>{partial && <PartialMark />}</h3>
            <div className="fill-auto">
              {events(() =>
                slices.length === 0 ? (
                  (partial ? <PartialEmpty what={t("攻击", "attacks")} /> : <Placeholder icon="layers" tone="ok">{t("今天还没有攻击；命中后这里按攻击类型分布", "No attacks today; hits are broken down by type here")}</Placeholder>)
                ) : (
                  <RingLegend
                    outer={slices.map((x) => ({ key: x.key, label: x.key === "_rest" ? t("其他", "Other") : label(x.key), count: x.count }))}
                    center={{ value: today.length.toLocaleString(), label: t("今日命中", "hits today") }}
                    label={t("今日攻击类型", "Attack types today")}
                    onPick={() => go(log)}
                    height={150}
                  />
                ),
              )}
            </div>
          </div>
        </div>

        <div className="col">
          <div className="panel grow">
            <h3>{t("实时攻击", "Live attacks")}{partial && <PartialMark />}<span className="live push"><i /></span></h3>
            <div className="stream-box">
              {events(
                () =>
                  stream.length === 0 ? (
                    (partial ? <PartialEmpty what={t("拦截", "blocks")} /> : <Placeholder icon="shield" tone="ok">{t("近 48 小时没有拦截；新的拦截会实时出现在这里", "Nothing blocked in 48 hours; new blocks appear here as they happen")}</Placeholder>)
                  ) : (
                    <div className="stream">
                      {stream.map((e) => (
                        <a key={`${e.request_id}-${e.time}`} href={log} className={fresh.has(e.request_id) ? "new" : undefined} title={new Date(e.time).toLocaleString()}>
                          <span className="mono faint">{new Date(e.time).toLocaleTimeString(lang === "zh" ? "zh-CN" : "en-GB", { hour12: false })}</span>
                          <Badge tone="bad">{label(categoryOf(e))}</Badge>
                          <span className="who">
                            <span className="mono">{e.client ?? "—"}</span>
                            <span className="faint">{e.namespace ? `${e.namespace} · ` : ""}{e.host}{e.path}</span>
                          </span>
                        </a>
                      ))}
                    </div>
                  ),
                8,
              )}
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
