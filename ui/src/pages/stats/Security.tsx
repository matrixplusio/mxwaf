import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { CountUp } from "../../components/CountUp.tsx";
import type { IconName } from "../../components/icons.tsx";
import { Async, Badge, KpiIcon, NotBuilt, NotEnabled, NotWired, Panel, WiredEmpty, useDraft, type Tone } from "../../components/ui.tsx";
import type { DecisionEvent } from "../../api/types.ts";
import { useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { CATEGORIES } from "../../lib/reasons.ts";
import { href } from "../../lib/route.ts";
import { atLeast, Incomplete, StatsTabs, useTick } from "./common.tsx";
import { bucketize, categoryOf, distinct, loadBlocked, loadPasses, moduleOf, rank, sinceHours, type Module } from "./data.ts";
import { trafficSample } from "./sample.ts";
import { go, RankList, RingLegend, Trend } from "./widgets.tsx";
import { dateTime } from "../../lib/time.ts";

interface ModCell {
  icon: IconName;
  tone?: "brand" | "bad" | "warn" | "ok";
  label: string;
  value: ReactNode;
  link?: string;
  mark?: ReactNode;
  hint?: string;
}

// One strip for every protection module, each number marked when it is not real.
function ModStrip({ items }: { items: ModCell[] }) {
  return (
    <div className="panel strip mod-strip">
      {items.map((c) => {
        const body = (
          <>
            <span className="hd"><KpiIcon name={c.icon} tone={c.tone} />{c.mark}</span>
            <span className="l">{c.label}</span>
            <span className="v num">{c.value}</span>
          </>
        );
        return c.link ? <a key={c.label} href={c.link} title={c.hint}>{body}</a> : <div key={c.label} title={c.hint}>{body}</div>;
      })}
    </div>
  );
}

const whole = (n: number) => Math.round(n).toLocaleString();

export function Security() {
  const { t, lang } = useLang();
  const { backend, info, namespace, hours } = useApp();
  const draft = useDraft();
  const [route, setRoute] = useState("");
  const tick = useTick(30_000);
  const now = useMemo(() => Date.now(), [tick, hours, route, namespace]);
  const since = sinceHours(hours, now);
  const r = route || undefined;
  const store = info.eventStore;

  const blocked = useLoad(async () => (store ? loadBlocked(backend, namespace, since, r) : null), [backend, store, namespace, since, r]);
  const passes = useLoad(async () => (store ? loadPasses(backend, namespace, since, r) : null), [backend, store, namespace, since, r]);
  // null on a real control plane: no rate limit, challenge or per-rule API, so dashes and empty panels.
  const sample = useLoad(async () => (draft ? trafficSample(draft, namespace, hours, r, now) : null), [draft, namespace, hours, r, now]);

  const real = blocked.data;
  const ev = useMemo(() => real?.events ?? [], [real]);
  const capped = real?.capped ?? false;
  const label = (c: string) => CATEGORIES[c]?.[lang] ?? (c === "access" ? t("黑白名单", "Access list") : c === "other" ? t("其他", "Other") : c);
  const attack = useMemo(() => ev.filter((e) => moduleOf(e) === "attack"), [ev]);
  const acl = useMemo(() => ev.filter((e) => moduleOf(e) === "acl"), [ev]);
  const trends = useMemo(
    () => ({
      attack: bucketize(attack, hours, now),
      acl: bucketize(acl, hours, now),
    }),
    [attack, acl, hours, now],
  );
  const types = rank(attack, categoryOf, 50);
  const slices = types.length > 6 ? [...types.slice(0, 5), { key: "_rest", count: types.slice(5).reduce((n, x) => n + x.count, 0) }] : types;
  const log = href.attack("log");
  const toLog = () => go(log);

  // Rows that arrived since the previous refresh slide in; the rest stay put.
  const seen = useRef<Set<string>>(new Set());
  const recent = ev.slice(0, 10);
  const ids = recent.map((e) => e.request_id).join(",");
  const fresh = new Set(recent.filter((e) => seen.current.size > 0 && !seen.current.has(e.request_id)).map((e) => e.request_id));
  useEffect(() => {
    seen.current = new Set(ids.split(",").filter(Boolean));
  }, [ids]);

  const dash = "—";
  const realNum = (n: number) => (real ? <>{capped && "≥ "}<CountUp value={n} format={whole} /></> : dash);
  const loadedNote = capped ? t(`统计的是已加载的 ${ev.length.toLocaleString()} 条事件（最多 5 页），实际更多`, `Counts are of the ${ev.length.toLocaleString()} events loaded (5 pages at most); there are more`) : undefined;
  const modName: Record<Module, string> = { attack: t("攻击防护", "Attack"), acl: t("黑白名单", "Access list"), rate: t("频率限制", "Rate limit"), challenge: t("人机验证", "Challenge") };
  const modTone: Record<Module, Tone> = { attack: "bad", acl: "info", rate: "warn", challenge: "muted" };
  const clock = (iso: string) => new Date(iso).toLocaleTimeString(lang === "zh" ? "zh-CN" : "en-GB", { hour12: false });
  const ipRows = (list: DecisionEvent[]) => rank(list, (e) => e.client, 10).map((x) => ({ key: x.key, label: x.key, count: x.count }));
  const noStore = <p className="faint small">{t("未启用事件存储。", "No event store.")}</p>;

  const trendPanel = (title: string, chart: ReactNode, ips: ReactNode, sampleMark?: boolean) => (
    <Panel title={<>{title}{sampleMark && <> <NotWired /></>}</>} className={sampleMark && draft ? "sample" : undefined}>
      <div className={`mt${ips === null ? " solo" : ""}`}>
        <div className="mt-chart">{chart}</div>
        {ips !== null && <div className="mt-ips">
          <div className="mt-h"><span>{t("攻击源 IP", "Top source IPs")}</span>{!sampleMark && <a className="faint" href={log}>{t("查看更多", "More")}</a>}</div>
          {ips}
        </div>}
      </div>
    </Panel>
  );

  return (
    <>
      <StatsTabs active="security" route={route} setRoute={setRoute} />
      {!store && <NotEnabled what={t("安全事件统计", "Security event statistics")} />}
      {real && <Incomplete codes={[...real.incomplete, ...(passes.data?.incomplete ?? [])].filter((c, i, a) => a.indexOf(c) === i)} />}
      {loadedNote && <div className="callout callout-warn" role="status">{loadedNote}</div>}

      <ModStrip
        items={[
          { icon: "shield", tone: "bad", label: t("攻击防护", "Attack protection"), value: realNum(attack.length), link: log, hint: t("规则与语义层的拦截与观测命中", "Blocks and would-blocks by rules and semantics") },
          { icon: "list", label: t("黑白名单", "Access lists"), value: realNum(acl.length), link: href.acl("lists"), hint: t("名单拒绝的请求", "Refused by an access list") },
          { icon: "gauge", tone: "warn", label: t("频率限制", "Rate limits"), value: sample.data ? <CountUp value={sample.data.rateLimited} format={whole} /> : dash, link: href.rate, mark: <NotWired /> },
          { icon: "clock", tone: "warn", label: t("等候室", "Waiting room"), value: dash, link: href.room, mark: <NotBuilt /> },
          { icon: "user", label: t("人机验证", "Challenges"), value: sample.data ? <CountUp value={sample.data.challenged} format={whole} /> : dash, link: href.captcha, mark: <NotWired /> },
          { icon: "key", label: t("身份认证", "Sign-in gate"), value: dash, link: href.auth, mark: <NotWired hint={t("登录可配置，但网关不产生登录事件，没有可数的", "Sign-ins can be set up, but the gateway makes no sign-in events to count")} /> },
          {
            icon: "inbox",
            tone: "warn",
            label: t("判断不了放行", "Passed unjudged"),
            value: passes.data ? <CountUp value={passes.data.passed} format={whole} /> : dash,
            link: href.attack("passes"),
            hint: passes.data ? t(`另有 ${passes.data.refused} 次按配置拒绝`, `${passes.data.refused} more refused by configuration`) : undefined,
          },
        ]}
      />

      <div className="row c21 sec-grid">
        <div className="sec-col">
          {trendPanel(
            t("攻击防护趋势", "Attack protection"),
            store ? <Async state={blocked}>{() => <Trend height={220} times={trends.attack.times} step={trends.attack.step} series={[{ name: t("攻击", "Attacks"), color: 0, values: trends.attack.values }]} label={t("攻击防护趋势", "Attack protection trend")} />}</Async> : noStore,
            store ? <Async state={blocked} rows={4}>{() => <RankList tone="bad" mono rows={ipRows(attack)} onPick={toLog} empty={t("没有攻击", "No attacks")} />}</Async> : null,
          )}
          {trendPanel(
            t("黑白名单趋势", "Access lists"),
            store ? <Async state={blocked}>{() => <Trend height={220} times={trends.acl.times} step={trends.acl.step} series={[{ name: t("名单拒绝", "Refused"), color: 2, values: trends.acl.values }]} label={t("黑白名单趋势", "Access list trend")} />}</Async> : noStore,
            store ? <Async state={blocked} rows={4}>{() => <RankList tone="s3" mono rows={ipRows(acl)} onPick={toLog} empty={t("没有名单拒绝", "Nothing refused")} />}</Async> : null,
          )}
          <Async state={sample}>
            {(s) =>
              !s ? trendPanel(
                t("频率限制趋势", "Rate limits"),
                <WiredEmpty what={t("封禁期间挡下的请求趋势", "Requests refused while banned, over time")} missing={t("控制面还没有封禁记录接口", "The control plane has no ban record API yet")} />,
                null,
                true,
              ) : trendPanel(
                t("频率限制趋势", "Rate limits"),
                <Trend height={220} times={trends.attack.times} step={trends.attack.step} series={[{ name: t("封禁期间挡下", "Refused while banned"), color: 3, values: s.rateTrend }]} label={t("频率限制趋势，示例数据", "Rate limit trend, sample data")} />,
                <RankList tone="s4" mono rows={s.rateTop.map((x) => ({ key: x.key, label: x.key, count: x.count }))} />,
                true,
              )
            }
          </Async>
          <Async state={sample}>
            {(s) =>
              !s ? trendPanel(
                t("人机验证趋势", "Challenges"),
                <WiredEmpty what={t("发出的人机验证趋势", "Challenges issued, over time")} missing={t("控制面还没有人机验证记录接口", "The control plane has no challenge record API yet")} />,
                null,
                true,
              ) : trendPanel(
                t("人机验证趋势", "Challenges"),
                <Trend height={220} times={trends.attack.times} step={trends.attack.step} series={[{ name: t("发出的验证", "Challenges issued"), color: 4, values: s.challengeTrend }]} label={t("人机验证趋势，示例数据", "Challenge trend, sample data")} />,
                <RankList tone="s5" mono rows={s.challengeTop.map((x) => ({ key: x.key, label: x.key, count: x.count }))} />,
                true,
              )
            }
          </Async>
        </div>

        <div className="sec-col">
          <Panel title={t("实时事件", "Live events")} actions={<span className="live"><i />{t("每 30 秒", "30 s")}</span>} flush>
            {!store ? (
              <div className="pad">{noStore}</div>
            ) : (
              <Async state={blocked} rows={6}>
                {() =>
                  recent.length === 0 ? (
                    <p className="faint small pad">{t("这段时间没有事件。", "No events in this period.")}</p>
                  ) : (
                    <div className="feed">
                      {recent.map((e) => {
                        const m = moduleOf(e);
                        return (
                          <a key={`${e.request_id}-${e.time}`} href={log} className={fresh.has(e.request_id) ? "new" : undefined} title={`${dateTime(e.time)} · ${e.method} ${e.host}${e.path}`}>
                            <Badge tone={modTone[m]} icon={null}>{modName[m]}</Badge>
                            <span className="what">
                              <span>{m === "attack" ? label(categoryOf(e)) : e.route ?? e.host}{e.outcome === "flagged" && <span className="faint"> · {t("观测", "observed")}</span>}</span>
                              <span className="mono faint">{e.client ?? "—"} → {e.path}</span>
                            </span>
                            <span className="mono faint when">{clock(e.time)}</span>
                          </a>
                        );
                      })}
                    </div>
                  )
                }
              </Async>
            )}
          </Panel>

          <Panel title={t("Web 攻击分布", "Web attacks")} sub={t("按事件里第一个攻击类别", "By first attack category")}>
            {!store ? noStore : (
              <Async state={blocked}>
                {() =>
                  slices.length === 0 ? (
                    <p className="faint small">{t("这段时间没有攻击事件。", "No attack events in this period.")}</p>
                  ) : (
                    <RingLegend
                      outer={slices.map((x) => ({ key: x.key, label: x.key === "_rest" ? t("其他", "Other") : label(x.key), count: x.count }))}
                      center={{ value: atLeast(attack.length, capped), label: t("攻击", "attacks") }}
                      label={t("Web 攻击分布", "Web attack types")}
                      onPick={toLog}
                      height={170}
                    />
                  )
                }
              </Async>
            )}
          </Panel>

          <Panel
            className={draft ? "sample" : undefined}
            title={<>{t("名单规则命中分布", "Access list rule hits")} <NotWired hint={t("接口还没有按规则的命中计数，这里是示例", "No per-rule hit counts in the API yet; sample data shown")} /></>}
          >
            <Async state={sample}>
              {(s) => !s ? (
                <WiredEmpty what={t("各条名单规则的命中占比", "Each list rule's share of hits")} missing={t("控制面还没有按规则的命中计数", "The control plane has no per-rule hit counts yet")} />
              ) : (
                <RingLegend
                  outer={s.aclRules.map((x) => ({ key: x.key, label: x.key, count: x.count }))}
                  center={{ value: s.aclRules.reduce((n, x) => n + x.count, 0).toLocaleString(), label: t("命中", "hits") }}
                  label={t("名单规则命中分布，示例数据", "Access list rule hits, sample data")}
                  height={170}
                />
              )}
            </Async>
          </Panel>
        </div>
      </div>

      {store && (
        <Async state={blocked}>
          {() => (
            <div className="row c2">
              <Panel title={t("受攻击路径", "Attacked paths")} actions={<span className="dim">{t(`攻击 IP ${atLeast(distinct(ev, (e) => e.client), capped)}`, `Attacking IPs ${atLeast(distinct(ev, (e) => e.client), capped)}`)}</span>}>
                <RankList tone="s2" mono rows={rank(ev, (e) => e.path, 10).map((x) => ({ key: x.key, label: x.key, title: x.key, count: x.count }))} onPick={toLog} empty={t("没有", "None")} />
              </Panel>
              <Panel title={t("受攻击应用", "Attacked applications")}>
                <RankList rows={rank(ev, (e) => e.route ?? null, 10).map((x) => ({ key: x.key, label: x.key, count: x.count }))} onPick={toLog} empty={t("没有", "None")} />
              </Panel>
            </div>
          )}
        </Async>
      )}
    </>
  );
}
