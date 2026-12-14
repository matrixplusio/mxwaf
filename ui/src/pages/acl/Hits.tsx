import { Button, Input, Radio, Table, Tooltip } from "@arco-design/web-react";
import type { ColumnProps } from "@arco-design/web-react/es/Table/interface";
import { useMemo, useState } from "react";
import type { AccessPolicy, DecisionEvent, WafEvent } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { Async, Badge, Empty, NotEnabled, Panel } from "../../components/ui.tsx";
import { useApp, type Loaded } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { href } from "../../lib/route.ts";
import { AppLink, EventDrawer, Incomplete } from "../attack/events.tsx";
import { CopyButton, ReqLine, When } from "../attack/overview.tsx";
import { bucketize } from "../stats/data.ts";
import { Trend } from "../stats/widgets.tsx";
import { matchedEntry, type PolicyHits } from "./hitData.ts";

type View = "events" | "log";

interface Source {
  client: string;
  count: number;
  routes: string[];
  first: string;
  last: string;
}

function bySource(events: DecisionEvent[]): Source[] {
  const m = new Map<string, Source>();
  for (const e of events) {
    const k = e.client ?? "—";
    const s = m.get(k) ?? { client: k, count: 0, routes: [], first: e.time, last: e.time };
    s.count++;
    if (e.route && !s.routes.includes(e.route)) s.routes.push(e.route);
    if (e.time < s.first) s.first = e.time;
    if (e.time > s.last) s.last = e.time;
    m.set(k, s);
  }
  return [...m.values()].sort((a, b) => b.count - a.count || b.last.localeCompare(a.last));
}

function minutes(a: string, b: string): number {
  return Math.max(0, Math.round((Date.parse(b) - Date.parse(a)) / 60_000));
}

// Refusals by access policies: real, read from the event store (decisions with a policy signal).
export function AclHits({ hits, policies }: { hits: Loaded<PolicyHits | null>; policies: AccessPolicy[] }) {
  const { info } = useApp();
  const { t } = useLang();
  const [view, setView] = useState<View>("events");
  const [ip, setIp] = useState("");
  const [open, setOpen] = useState<WafEvent | null>(null);
  if (!info.eventStore) return <NotEnabled what={t("名单命中记录", "List hit records")} />;
  return (
    <Panel
      className="acl-hits"
      title={t("命中记录", "Hits")}
      sub={t("近 24 小时被访问策略拒绝的请求", "Requests refused by an access policy in the last 24 hours")}
      actions={
        <Radio.Group type="button" size="small" value={view} onChange={(v: View) => setView(v)}
          options={[{ label: t("命中事件", "By source"), value: "events" }, { label: t("命中日志", "Log"), value: "log" }]} />
      }
    >
      <Async state={hits} rows={6}>
        {(d) => {
          if (!d) return null;
          return <HitsBody d={d} view={view} setView={setView} ip={ip} setIp={setIp} policies={policies} onOpen={setOpen} />;
        }}
      </Async>
      {open && <EventDrawer event={open} onClose={() => setOpen(null)} related={hits.data?.events ?? []} onPick={setOpen} onClient={(c) => { setIp(c); setView("log"); setOpen(null); }} />}
    </Panel>
  );
}

function HitsBody({ d, view, setView, ip, setIp, policies, onOpen }: {
  d: PolicyHits;
  view: View;
  setView: (v: View) => void;
  ip: string;
  setIp: (s: string) => void;
  policies: AccessPolicy[];
  onOpen: (e: WafEvent) => void;
}) {
  const { t } = useLang();
  const series = useMemo(() => bucketize(d.events, 24, d.now), [d]);
  const sources = useMemo(() => bySource(d.events), [d]);
  const q = ip.trim();
  const log = useMemo(() => (q ? d.events.filter((e) => (e.client ?? "").includes(q)) : d.events), [d, q]);
  if (d.events.length === 0) {
    return (
      <>
        <Incomplete reasons={d.incomplete} />
        <Empty kind="quiet">
          {t("近 24 小时没有被访问策略拒绝的请求。在下面的拒绝名单里加地址或网段并保存后，被拒绝的请求会出现在这里。", "No request was refused by an access policy in the last 24 hours. Add an address or prefix to a deny list below and save; refused requests then show here.")}
        </Empty>
      </>
    );
  }
  const srcCols: ColumnProps<Source>[] = [
    { title: t("源 IP", "Source IP"), render: (_, s) => <span className="acl-ip"><span className="mono">{s.client}</span>{s.client !== "—" && <CopyButton text={s.client} label={t("复制地址", "Copy address")} />}</span> },
    { title: t("命中条目", "Matched entry"), render: (_, s) => { const m = matchedEntry(s.client, policies); return m ? <span className="acl-entry-tag mono">{m}</span> : <Tooltip content={t("当前名单里没有包含它的条目，可能已被移除", "No current entry covers it; it may have been removed")}><span className="faint">—</span></Tooltip>; } },
    { title: t("应用", "Applications"), render: (_, s) => <span className="dim">{s.routes.join("、") || "—"}</span> },
    { title: t("次数", "Count"), align: "right", width: 90, sorter: (a, b) => a.count - b.count, render: (_, s) => <b className="num">{s.count.toLocaleString()}</b> },
    { title: t("持续", "Duration"), width: 110, render: (_, s) => <span className="dim num">{minutes(s.first, s.last) < 1 ? t("单次", "once") : t(`${minutes(s.first, s.last)} 分钟`, `${minutes(s.first, s.last)} min`)}</span> },
    { title: t("最近", "Last"), width: 120, render: (_, s) => <When iso={s.last} /> },
    { title: "", width: 110, align: "right", render: (_, s) => <Button size="mini" type="text" onClick={() => { setIp(s.client === "—" ? "" : s.client); setView("log"); }}>{t("查看日志", "See log")}</Button> },
  ];
  const logCols: ColumnProps<DecisionEvent>[] = [
    { title: t("动作", "Action"), width: 96, render: (_, e) => (e.outcome === "blocked" ? <Badge tone="bad" icon="ban">{t("拒绝", "Refused")}</Badge> : <Badge tone="warn" icon="eye">{t("本来会拒", "Would refuse")}</Badge>) },
    { title: t("请求", "Request"), render: (_, e) => <ReqLine e={e} /> },
    { title: t("源 IP", "Source IP"), render: (_, e) => <span className="acl-ip"><span className="mono">{e.client ?? "—"}</span>{e.client && <CopyButton text={e.client} label={t("复制地址", "Copy address")} />}</span> },
    { title: t("命中条目", "Matched entry"), render: (_, e) => { const m = matchedEntry(e.client, policies, e.route); return m ? <span className="acl-entry-tag mono">{m}</span> : <span className="faint">—</span>; } },
    { title: t("应用", "Application"), render: (_, e) => <AppLink e={e} /> },
    { title: t("时间", "Time"), width: 120, render: (_, e) => <When iso={e.time} /> },
  ];
  return (
    <div className="acl-hits-b">
      <Incomplete reasons={d.incomplete} />
      <div className="acl-hits-chart">
        <Trend times={series.times} step={series.step} series={[{ name: t("拒绝", "Refused"), values: series.values, color: 0 }]} bars height={170} label={t("近 24 小时每小时被名单拒绝的请求数", "Requests refused by lists per hour, last 24 hours")} />
      </div>
      {d.capped && <p className="faint acl-cap">{t("命中超过一次能读取的数量，下面只统计已读取的部分。", "More hits exist than one read returns; the figures cover what was read.")}</p>}
      {view === "events" ? (
        <Table rowKey="client" columns={srcCols} data={sources} border={false} pagination={sources.length > 10 ? { pageSize: 10, size: "mini" } : false} />
      ) : (
        <>
          <div className="toolbar acl-log-bar">
            <Input allowClear size="small" style={{ width: 200 }} prefix={<I name="search" />} placeholder={t("源 IP", "Source IP")} value={ip} onChange={setIp} />
            <span className="faint acl-hint">{t(`${log.length} 条，点一行看详情`, `${log.length} rows; click one for details`)}</span>
            <span className="grow" />
            <a className="acl-more" href={href.attack("log")}>{t("全部攻击日志", "All attack logs")}<I name="chev" /></a>
          </div>
          <Table rowKey="request_id" columns={logCols} data={log} border={false} rowClassName={() => "acl-click"}
            onRow={(e) => ({ onClick: () => onOpen(e) })}
            pagination={log.length > 12 ? { pageSize: 12, size: "mini" } : false}
            noDataElement={<Empty kind="filter">{t("这个地址近 24 小时没有被名单拒绝。", "This address was not refused by a list in the last 24 hours.")}</Empty>} />
        </>
      )}
    </div>
  );
}
