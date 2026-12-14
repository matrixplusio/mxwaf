import { Tooltip } from "@arco-design/web-react";
import type { EventOutputPart, EventOutputReplica, ForwardingGateway, ForwardingInstance } from "../../api/types.ts";
import { Async, Badge, Empty, KpiIcon, Panel } from "../../components/ui.tsx";
import { useApp, useLoad } from "../../lib/app.tsx";
import { compact } from "../../lib/events.ts";
import { useLang } from "../../lib/i18n.tsx";
import { When } from "./parts.tsx";
import { outputProblems, outputText } from "./rules.ts";

// How events fare: in the event store (each replica's counters since it started) and on their
// way there. Nothing is made up: a part that cannot be had says why.

const sum = (r?: Record<string, number>) => Object.values(r ?? {}).reduce((n, v) => n + v, 0);
const dropped = (c: EventOutputReplica["counts"]) => Object.values(c.dropped ?? {}).reduce((n, k) => n + sum(k), 0);

export function EventOutputs() {
  const { t } = useLang();
  const { backend, info } = useApp();
  const state = useLoad(async () => (info.eventStore ? backend.eventOutput() : null), [backend, info.eventStore]);
  return (
    <Panel title={t("事件输出", "Event outputs")} sub={t("跟不上时丢弃并计数，不拖慢网关；计数为各副本启动以来", "When behind, events are dropped and counted; the Gateway is never slowed. Counts since each replica started")}>
      <Async state={state}>
        {(d) => d === null ? (
          <Empty>{t("没有配置事件存储。用 Helm 打开 eventStore 后，这里显示送达与丢弃计数。", "No event store is configured. With eventStore on in Helm, delivered and dropped counts show here.")}</Empty>
        ) : (
          <div className="set-outputs">
            <Part name={t("事件存储", "Event store")} icon="server" part={d.store} />
            <Forwarding part={d.forwarding} />
          </div>
        )}
      </Async>
    </Panel>
  );
}

function Part({ name, icon, part }: { name: string; icon: "server" | "layers"; part: EventOutputPart }) {
  const { t } = useLang();
  const tone = !part.available ? "muted" : part.health === "down" ? "bad" : part.health === "degraded" || part.health === "unknown" ? "warn" : "good";
  return (
    <div className={`set-output${tone === "bad" ? " bad" : ""}`}>
      <div className="set-output-h">
        <span className="set-name"><KpiIcon name={icon} tone={tone === "bad" ? "bad" : "brand"} /><b>{name}</b></span>
        {!part.available ? <Badge tone="muted" icon={null}>{t("不可用", "Unavailable")}</Badge>
          : part.health === "down" ? <Badge tone="bad">{t("中断", "Down")}</Badge>
          : part.health === "degraded" ? <Badge tone="warn">{t("降级", "Degraded")}</Badge>
          : part.health === "unknown" ? <Badge tone="warn">{t("近期无上报", "No recent report")}</Badge>
          : <Badge tone="good">{t("正常", "OK")}</Badge>}
      </div>
      {!part.available && <span className="faint">{outputText(part.reasonCode, part.reason, t) ?? t("控制面没有说明原因", "No reason given")}</span>}
      {(part.problems ?? []).length > 0 && <ul className="set-problems">{outputProblems(part.problems, part.codes, t).map((p) => <li key={p}>{p}</li>)}</ul>}
      {part.available && (part.replicas ?? []).length === 0 && <span className="faint">{t("还没有副本上报", "No replica has reported yet")}</span>}
      {(part.replicas ?? []).map((r) => <Replica key={r.replica} r={r} />)}
    </div>
  );
}

function Replica({ r }: { r: EventOutputReplica }) {
  const { t } = useLang();
  const c = r.counts;
  const lost = dropped(c);
  const received = c.received ?? 0;
  const rate = received ? (lost / received) * 100 : 0;
  const reasons = Object.entries(c.dropped ?? {}).map(([why, kinds]) => `${why} ${sum(kinds).toLocaleString()}`).join(", ");
  return (
    <div className="set-output-r">
      <div className="set-name">
        <span className="mono set-ell" title={r.replica}>{r.replica}</span>
        {r.stale && <Badge tone="warn" icon="alert">{t("超过一分钟没更新", "No update for a minute")}</Badge>}
        {c.databaseConnected === false && <Badge tone="bad">{t("连不上数据库", "Database unreachable")}</Badge>}
        {c.full && <Badge tone="bad">{t("存储已满", "Store full")}</Badge>}
        {c.passesStopped && <Badge tone="warn">{t("放行事件已停写", "Passes no longer written")}</Badge>}
        <span className="faint">{t("更新于", "Updated")} <When iso={r.updated} /></span>
      </div>
      <div className="set-output-n">
        <div><span className="dim">{t("收到", "Received")}</span><b className="num">{compact(received)}</b></div>
        <div><span className="dim">{t("已写入", "Written")}</span><b className="num">{compact(sum(c.written))}</b></div>
        <div><Tooltip content={t("没有发现，不必保存；不算丢失", "Nothing found, so not kept; not a loss")}><span className="dim">{t("普通请求", "Ordinary")}</span></Tooltip><b className="num">{compact(c.ordinary ?? 0)}</b></div>
        <div><Tooltip content={reasons || t("没有丢弃", "None dropped")}><span className="dim">{t("已丢弃", "Dropped")}</span></Tooltip><b className={`num${lost ? " warn" : ""}`}>{lost.toLocaleString()}</b></div>
        <div><span className="dim">{t("丢弃率", "Drop rate")}</span><b className="num">{rate > 0 && rate < 0.01 ? "<0.01" : rate.toFixed(2)}%</b></div>
        {c.queued !== undefined && <div><span className="dim">{t("排队中", "Queued")}</span><b className="num">{c.queued.toLocaleString()}</b></div>}
      </div>
    </div>
  );
}

// What each gateway's event sidecar says of its own deliveries: its word, not measured by the
// store, so for operations only. A gateway whose sidecar is of a version that does not report
// is named with no number. Names come from the reports and are shown as plain text.
function Forwarding({ part }: { part: EventOutputPart }) {
  const { t } = useLang();
  const gateways = part.gateways ?? [];
  const tone = !part.available ? "muted" : part.health === "degraded" || part.health === "unknown" ? "warn" : "good";
  return (
    <div className="set-output">
      <div className="set-output-h">
        <span className="set-name"><KpiIcon name="layers" tone="brand" /><b>{t("网关转发", "Forwarding from gateways")}</b></span>
        {tone === "muted" ? <Badge tone="muted" icon={null}>{t("不可用", "Unavailable")}</Badge>
          : part.health === "unknown" ? <Badge tone="warn">{t("近期无上报", "No recent report")}</Badge>
          : part.health === "degraded" ? <Badge tone="warn">{t("降级", "Degraded")}</Badge>
          : <Badge tone="good">{t("正常", "OK")}</Badge>}
      </div>
      <span className="faint">{t("各网关事件边车自报的计数，仅作运维参考。", "Counts each gateway's event sidecar reports of itself: for operations only.")}</span>
      {!part.available && <span className="faint">{outputText(part.reasonCode, part.reason, t) ?? t("控制面没有说明原因", "No reason given")}</span>}
      {(part.problems ?? []).length > 0 && <ul className="set-problems">{outputProblems(part.problems, part.codes, t).map((p) => <li key={p}>{p}</li>)}</ul>}
      {part.truncated && <span className="faint">{t("上报较多，只读了一部分。", "There were more reports than were read.")}</span>}
      {part.available && gateways.length === 0 && <span className="faint">{t("还没有网关上报", "No gateway has reported yet")}</span>}
      {gateways.map((g) => <Gateway key={g.gateway} g={g} />)}
    </div>
  );
}

function Gateway({ g }: { g: ForwardingGateway }) {
  const { t } = useLang();
  return (
    <div className="set-output-r">
      <div className="set-name">
        <b className="mono set-ell" title={g.gateway}>{g.gateway}</b>
        {g.unreported && <Badge tone="muted" icon={null}>{t("该网关版本未上报", "This gateway's version does not report")}</Badge>}
        {g.unreported && g.unreportedSeen && <span className="faint">{t("最近收到它的事件", "Its events last came")} <When iso={g.unreportedSeen} /></span>}
      </div>
      {g.instances.map((i) => <Instance key={i.instance} i={i} />)}
    </div>
  );
}

function Instance({ i }: { i: ForwardingInstance }) {
  const { t } = useLang();
  const c = i.counts;
  const lost = (c.store_buffer_full ?? 0) + (c.store_failed ?? 0);
  const kafkaLost = (c.kafka_buffer_full ?? 0) + (c.kafka_failed ?? 0);
  return (
    <div className={`set-output-i${i.stopped ? " stopped" : ""}`}>
      <div className="set-name">
        <span className="mono set-ell" title={i.instance}>{i.instance}</span>
        {i.stopped
          ? <Tooltip content={t("网关退回了不上报的旧版本，这是它最后一次上报的数字，不计入健康状态，一天后清掉", "The gateway went back to a version that does not report: its last numbers, left out of health, gone after a day")}><span><Badge tone="muted" icon={null}>{t("已停更", "Stopped")}</Badge></span></Tooltip>
          : i.stale && <Badge tone="warn" icon="alert">{t("10 分钟没有批次", "No batch for 10 minutes")}</Badge>}
        <span className="faint">{t("更新于", "Updated")} <When iso={i.updated} /></span>
      </div>
      <div className="set-output-n">
        <div><span className="dim">{t("收到", "Received")}</span><b className="num">{compact(c.received ?? 0)}</b></div>
        <div><span className="dim">{t("送达存储", "To the store")}</span><b className="num">{compact(c.store_delivered ?? 0)}</b></div>
        <div><Tooltip content={t(`缓冲满 ${(c.store_buffer_full ?? 0).toLocaleString()}，失败 ${(c.store_failed ?? 0).toLocaleString()}`, `buffer full ${(c.store_buffer_full ?? 0).toLocaleString()}, failed ${(c.store_failed ?? 0).toLocaleString()}`)}><span className="dim">{t("已丢弃", "Dropped")}</span></Tooltip><b className={`num${lost ? " warn" : ""}`}>{lost.toLocaleString()}</b></div>
        {(c.invalid ?? 0) > 0 && <div><span className="dim">{t("格式不对", "Invalid")}</span><b className="num warn">{(c.invalid ?? 0).toLocaleString()}</b></div>}
        {i.kafka && <div><span className="dim">Kafka</span><b className={`num${kafkaLost ? " warn" : ""}`}>{compact(c.kafka_delivered ?? 0)}{kafkaLost ? ` / −${kafkaLost.toLocaleString()}` : ""}</b></div>}
      </div>
    </div>
  );
}
