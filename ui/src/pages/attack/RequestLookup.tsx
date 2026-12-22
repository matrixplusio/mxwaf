import { Button, Input, Select, Table } from "@arco-design/web-react";
import { useMemo, useState, type KeyboardEvent } from "react";
import type { EventQuery, Page, WafEvent } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { Async, Empty } from "../../components/ui.tsx";
import { useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { AppLink, EventDrawer, MoreBar, ResultBadge, useMoreEvents } from "./events.tsx";
import { ReqLine, When } from "./overview.tsx";
import { isRequestId, RID_DAYS, ridSince } from "./requestId.ts";
import { openAccessLog } from "../accesslog/query.ts";

// One request's events, every kind (blocked, would block, passed unjudged, refused), looked up
// by the server rather than among the loaded page: a request ID from a block page or a log line
// is usually older than what is loaded.
// list: a Gateway's events instead of the namespace's.
export function RequestLookup({ rid, list }: { rid: string; list?: (q: EventQuery) => Promise<Page<WafEvent>> }) {
  const { backend, namespace, info } = useApp();
  const { t } = useLang();
  const [days, setDays] = useState<number>(RID_DAYS[0]);
  // Fixed per look-up, so that re-rendering does not refetch with a moving window.
  const since = useMemo(() => ridSince(days), [days]);
  const query = { since, requestId: rid, limit: 100 };
  const state = useLoad(() => (list ? list(query) : backend.listEvents(namespace, query)), [backend, namespace, since, rid, list]);
  const more = useMoreEvents(state.data, query, list);
  const [open, setOpen] = useState<WafEvent | null>(null);
  const wider = RID_DAYS.find((d) => d > days);
  return (
    <>
      <div className="atk-filters">
        <span className="faint">{t("查找范围", "Looking back")}</span>
        <Select size="small" style={{ width: 110 }} value={days} onChange={(v: number) => setDays(v)}
          options={RID_DAYS.map((d) => ({ value: d, label: t(`近 ${d} 天`, `Last ${d} days`) }))} />
        {/* Every request has a line there, a plain pass too; the page itself is for administrators. */}
        {info.accessLog && <Button size="small" type="text" onClick={() => openAccessLog(rid)}>{t("在访问日志里查 →", "Look in the access log →")}</Button>}
      </div>
      <Async state={state}>
        {() => (
          <>
            <Table
              className="atk-table"
              rowKey={(e: WafEvent) => `${e.request_id}-${e.type}-${e.time}`}
              data={more.items}
              pagination={false}
              noDataElement={
                <Empty kind="filter">
                  {t(`近 ${days} 天没有这个请求 ID 的事件。请求 ID 区分大小写；只有拦截、本来会拦和放行采集的请求有事件，正常放行的没有。`, `No events with this request ID in the last ${days} days. Request IDs are case-sensitive; only blocked, would-block and collected passes have events; plain passes have none.`)}
                  {wider && <> <Button size="mini" type="text" onClick={() => setDays(wider)}>{t(`放宽到近 ${wider} 天`, `Widen to ${wider} days`)}</Button></>}
                </Empty>
              }
              rowClassName={(e: WafEvent) => (open === e ? "sel" : "")}
              onRow={(e: WafEvent) => ({ onClick: () => setOpen(e), onKeyDown: (k: KeyboardEvent) => { if (k.key === "Enter") setOpen(e); }, tabIndex: 0 })}
              columns={[
                { title: t("动作", "Action"), width: 104, render: (_: unknown, e: WafEvent) => <ResultBadge e={e} /> },
                { title: t("请求", "Request"), render: (_: unknown, e: WafEvent) => <ReqLine e={e} /> },
                { title: t("源 IP", "Source IP"), render: (_: unknown, e: WafEvent) => e.client ? <span className="mono">{e.client}</span> : <span className="faint">—</span> },
                { title: t("应用", "Application"), render: (_: unknown, e: WafEvent) => <AppLink e={e} /> },
                { title: t("时间", "Time"), render: (_: unknown, e: WafEvent) => <When iso={e.time} /> },
                { title: "", align: "right", render: (_: unknown, e: WafEvent) => <Button size="mini" type="text" onClick={(ev) => { ev.stopPropagation(); setOpen(e); }}>{t("详情", "Details")}</Button> },
              ]}
            />
            <MoreBar more={more} />
          </>
        )}
      </Async>
      {open && <EventDrawer event={open} related={more.items} onPick={setOpen} onClose={() => setOpen(null)} onClient={() => setOpen(null)} />}
    </>
  );
}

// The box a request ID is typed into: checked as typed, looked up on Enter or Find.
export function RequestIdBox({ rid, onFind, back }: { rid: string; onFind: (rid: string) => void; back?: string }) {
  const { t } = useLang();
  const [draft, setDraft] = useState(rid);
  const bad = draft !== "" && !isRequestId(draft);
  const find = () => { if (!bad) onFind(draft); };
  return (
    <div className="atk-filters atk-rid">
      <Input size="small" allowClear style={{ width: 300 }} prefix={<I name="search" />} status={bad ? "error" : undefined}
        placeholder={t("按请求 ID 查找，回车", "Find by request ID, then Enter")} value={draft}
        onChange={(v) => { setDraft(v.trim()); if (v.trim() === "") onFind(""); }} onPressEnter={find} onClear={() => { setDraft(""); onFind(""); }} />
      <Button size="small" disabled={draft === "" || bad} onClick={find}>{t("查找", "Find")}</Button>
      {bad && <span className="atk-rid-bad">{t("请求 ID 只含字母、数字和连字符，最长 64 位", "A request ID is letters, digits and hyphens, at most 64")}</span>}
      {rid && back && <Button size="small" type="text" onClick={() => { setDraft(""); onFind(""); }}>{back}</Button>}
    </div>
  );
}
