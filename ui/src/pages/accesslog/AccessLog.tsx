import { Alert, Button, Input, Message, Select, Table, Tooltip } from "@arco-design/web-react";
import { useEffect, useRef, useState } from "react";
import { ApiError } from "../../api/backend.ts";
import type { AccessLogEntry, AccessLogList, AccessLogWaf } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { Badge, Empty, LoadError, PageHead, Panel, Tip } from "../../components/ui.tsx";
import { asApiError, useApp } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { regionLabel } from "../../lib/traffic.ts";
import { openRequestEvents } from "../attack/Attack.tsx";
import { time } from "../attack/events.tsx";
import { CopyButton } from "../attack/overview.tsx";
import { bytes } from "../settings/retention.ts";
import { ExportButton } from "./Export.tsx";
import { buildQuery, curlOf, emptyForm, LIMITS, rawRequest, RANGES, statusTone, takeHandoff, type AccessLogForm } from "./query.ts";
import "../attack/attack.css";
import "./accesslog.css";

// A host's access log: every HTTP request the gateways served, searched on the control plane's
// disk. Searched on demand rather than as typed: each search reads files, and the API takes
// two at a time.
export function AccessLog() {
  const { backend } = useApp();
  const { t } = useLang();
  const [form, setForm] = useState<AccessLogForm>(() => {
    const rid = takeHandoff();
    // A request ID from an event may be days old: look back the longest the API allows.
    return rid ? { ...emptyForm(), requestId: rid, minutes: 10080 } : emptyForm();
  });
  const [problems, setProblems] = useState<string[]>([]);
  const [result, setResult] = useState<AccessLogList | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const running = useRef<AbortController | null>(null);

  const search = async (f: AccessLogForm = form) => {
    const { query, problems: p } = buildQuery(f, t);
    setProblems(p);
    if (p.length) return;
    running.current?.abort();
    const ac = new AbortController();
    running.current = ac;
    setBusy(true);
    try {
      const r = await backend.accessLog(query, ac.signal);
      if (ac.signal.aborted) return;
      setResult(r);
      setError(null);
    } catch (e) {
      if (ac.signal.aborted) return;
      setError(asApiError(e));
    } finally {
      if (running.current === ac) setBusy(false);
    }
  };

  // The first search runs on arrival: the last hour, or the request ID handed over.
  useEffect(() => {
    void search();
    return () => running.current?.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const set = (k: keyof AccessLogForm) => (v: string) => setForm((f) => ({ ...f, [k]: v }));
  const field = (k: "requestId" | "host" | "path" | "status" | "client" | "method", label: string, placeholder: string, width: number) => (
    <Input size="small" allowClear style={{ width }} addBefore={label} placeholder={placeholder} value={form[k]} onChange={set(k)} onPressEnter={() => void search()} />
  );
  const clear = () => {
    const f = { ...emptyForm(), minutes: form.minutes, limit: form.limit };
    setForm(f);
    void search(f);
  };

  return (
    <>
      <PageHead title={t("访问日志", "Access log")} sub={t("网关处理的每个 HTTP 请求一行，新到旧。只给管理员；请求体不记，请求头与查询串按设置记录。", "One line for each HTTP request the gateways served, newest first. Administrators only; no body is kept, headers and query strings as the settings say.")} />
      <Panel flush>
        <div className="alog-filters">
          {field("requestId", t("请求 ID", "Request ID"), t("拦截页上的请求 ID", "As on a block page"), 300)}
          {field("host", t("域名", "Host"), "shop.example.test", 240)}
          {field("path", t("路径前缀", "Path prefix"), "/api/", 220)}
          {field("status", t("状态", "Status"), "404 / 5xx", 150)}
          {field("client", t("客户端", "Client"), t("IP 或网段", "IP or CIDR"), 230)}
          {field("method", t("方法", "Method"), "GET", 150)}
          <Select size="small" style={{ width: 120 }} value={form.minutes} onChange={(v: number) => setForm((f) => ({ ...f, minutes: v }))}
            options={RANGES.map((m) => ({ value: m, label: m < 60 ? t(`近 ${m} 分钟`, `Last ${m} min`) : m < 1440 ? t(`近 ${m / 60} 小时`, `Last ${m / 60} h`) : t(`近 ${m / 1440} 天`, `Last ${m / 1440} d`) }))} />
          <Select size="small" style={{ width: 110 }} value={form.limit} onChange={(v: number) => setForm((f) => ({ ...f, limit: v }))}
            options={LIMITS.map((n) => ({ value: n, label: t(`最多 ${n} 条`, `Up to ${n}`) }))} />
          <Button size="small" type="primary" icon={<I name="search" />} loading={busy} onClick={() => void search()}>{t("查询", "Search")}</Button>
          <Button size="small" type="text" onClick={clear}>{t("清空条件", "Clear")}</Button>
          <span className="alog-grow" />
          <ExportButton form={form} />
        </div>
        {problems.length > 0 && <Alert className="alog-alert" type="error" content={<ul className="set-list">{problems.map((p) => <li key={p}>{p}</li>)}</ul>} />}
        {error ? <SearchError error={error} /> : <Results result={result} busy={busy} />}
      </Panel>
    </>
  );
}

function SearchError({ error }: { error: ApiError }) {
  const { t } = useLang();
  if (error.status === 503) return <div className="alog-pad"><Empty kind="quiet">{t("这台主机没有开访问日志。", "This host keeps no access log.")}</Empty></div>;
  if (error.status === 403) return <div className="alog-pad"><Empty kind="quiet">{t("只有管理员能查看访问日志。", "Only administrators may read the access log.")}</Empty></div>;
  if (error.status === 429) return <Alert className="alog-alert" type="warning" content={t("同时进行的查询太多，稍后再点一次查询。", "Too many searches at once; search again in a moment.")} />;
  return <div className="alog-pad"><LoadError error={error} /></div>;
}

function Results({ result, busy }: { result: AccessLogList | null; busy: boolean }) {
  const { t } = useLang();
  const items = result?.items ?? [];
  return (
    <>
      {result?.wafUnavailable && (
        <Alert className="alog-alert" type="info" content={result.wafReason === "not-configured"
          ? t("没有配置事件存储，WAF 结果暂不可用；请求本身照常列出。", "No event store is configured, so WAF results are not available; the requests are listed as usual.")
          : t("事件存储现在读不了，WAF 结果暂不可用；请求本身照常列出。", "The event store cannot be read now, so WAF results are not available; the requests are listed as usual.")} />
      )}
      {result?.partial && (
        <Alert className="alog-alert" type="warning" content={result.scannedFrom
          ? t(`没查完（${result.reason === "timeout" ? "超时" : "单次读取量用完"}）：只查到 ${time(result.scannedFrom)} 之后。缩小时间范围或加条件再查。`, `Not searched to the end (${result.reason === "timeout" ? "timed out" : "read budget spent"}): only from ${time(result.scannedFrom)} on. Narrow the range or add a condition.`)
          : t("没查完：结果可能缺少较早的记录。缩小时间范围或加条件再查。", "Not searched to the end: older entries may be missing. Narrow the range or add a condition.")} />
      )}
      <Table
        className="alog-table"
        loading={busy}
        rowKey={(e: AccessLogEntry) => `${e.time}-${e.requestId ?? ""}-${e.path ?? ""}`}
        data={items}
        pagination={{ pageSize: 50, hideOnSinglePage: true, size: "small", showTotal: true }}
        noDataElement={<Empty kind="filter">{result ? t("这段时间没有符合条件的请求。", "No requests match in this range.") : t("读取中…", "Reading…")}</Empty>}
        expandedRowRender={(e: AccessLogEntry) => <Detail e={e} unknown={result?.wafUnavailable === true} />}
        columns={[
          { title: t("时间", "Time"), width: 180, render: (_: unknown, e: AccessLogEntry) => <span className="mono nowrap">{time(e.time)}</span> },
          { title: t("状态", "Status"), width: 120, render: (_: unknown, e: AccessLogEntry) => <StatusBadge e={e} /> },
          {
            title: t("请求", "Request"),
            render: (_: unknown, e: AccessLogEntry) => (
              <span className="atk-req">
                {e.method && <span className={`m m-${e.method.toLowerCase()}`}>{e.method}</span>}
                <span className="u"><span className="h">{e.host}</span><span className="p">{e.path}</span></span>
                {e.truncated && <Tooltip content={t("此条过长已截断", "Cut short: too long")}><span className="alog-cut">{t("已截断", "cut")}</span></Tooltip>}
              </span>
            ),
          },
          { title: t("耗时", "Time taken"), width: 100, align: "right", render: (_: unknown, e: AccessLogEntry) => <span className="num">{e.durationMs.toLocaleString()} ms</span> },
          { title: t("客户端", "Client"), width: 170, render: (_: unknown, e: AccessLogEntry) => <Client e={e} /> },
          { title: "WAF", width: 170, render: (_: unknown, e: AccessLogEntry) => <WafCell e={e} unknown={result?.wafUnavailable === true} /> },
          {
            title: t("请求 ID", "Request ID"), width: 200,
            render: (_: unknown, e: AccessLogEntry) => e.requestId
              ? <span className="alog-rid"><span className="mono">{e.requestId}</span><CopyButton text={e.requestId} label={t("复制请求 ID", "Copy the request ID")} /></span>
              : <span className="faint">—</span>,
          },
        ]}
      />
      {result && (
        <div className="alog-foot faint">
          {t(`${items.length.toLocaleString()} 条`, `${items.length.toLocaleString()} found`)}
          {" · "}{t(`读了 ${bytes(result.scannedBytes)}`, `${bytes(result.scannedBytes)} read`)}
          {result.skippedLines > 0 && <>{" · "}{t(`跳过 ${result.skippedLines.toLocaleString()} 行读不出的`, `${result.skippedLines.toLocaleString()} unreadable lines skipped`)}<Tip>{t("进程中断时写了一半的行，或过长的行；不显示。", "Lines cut short when a process stopped, or too long; not shown.")}</Tip></>}
        </div>
      )}
    </>
  );
}

function StatusBadge({ e }: { e: AccessLogEntry }) {
  const { t } = useLang();
  const badge = <Badge tone={statusTone(e.status)} icon={null}>{e.status === 0 ? t("无应答", "None") : e.status}</Badge>;
  return e.responseFlags ? <Tooltip content={t(`Envoy 应答标志：${e.responseFlags}`, `Envoy response flags: ${e.responseFlags}`)}><span className="nowrap">{badge}<span className="alog-flags mono">{e.responseFlags}</span></span></Tooltip> : badge;
}

function Client({ e }: { e: AccessLogEntry }) {
  const { lang } = useLang();
  if (!e.client) return <span className="faint">—</span>;
  const where = countryText(e.country, lang);
  return <span className="alog-client"><span className="mono">{e.client}</span>{where && <span className="faint">{where}</span>}</span>;
}

function countryText(c: string | undefined, lang: "zh" | "en"): string | undefined {
  if (!c) return undefined;
  if (c === "internal") return lang === "zh" ? "内网" : "Internal";
  return regionLabel(c, lang);
}

// What the WAF made of the request. A request it passed without a judgement has no result;
// a rule number opens the request's events, found by the request ID they share.
function WafCell({ e, unknown }: { e: AccessLogEntry; unknown: boolean }) {
  const { t } = useLang();
  const w = e.waf;
  if (!w) return unknown ? <span className="faint">{t("暂不可用", "Not available")}</span> : <span className="faint">—</span>;
  const badge = <Badge tone={w.action === "blocked" ? "bad" : "warn"} icon={null}>{wafLabel(w, t)}</Badge>;
  if (!w.ruleIds.length) return badge;
  const rules = w.ruleIds.slice(0, 2).join(", ") + (w.ruleIds.length > 2 ? ` +${w.ruleIds.length - 2}` : "");
  return (
    <span className="alog-waf nowrap">
      {badge}
      {e.requestId
        ? <Tooltip content={t("查看这个请求的攻击事件", "Open this request's events")}><a className="mono" onClick={(ev) => { ev.stopPropagation(); openRequestEvents(e.requestId!); }}>{rules}</a></Tooltip>
        : <span className="mono">{rules}</span>}
    </span>
  );
}

function wafLabel(w: AccessLogWaf, t: (zh: string, en: string) => string): string {
  return w.action === "blocked" ? t("拦截", "Blocked") : t("只记录", "Flagged");
}

function ms(v: number | undefined): string | undefined {
  return v === undefined ? undefined : `${v.toLocaleString()} ms`;
}

function Detail({ e, unknown }: { e: AccessLogEntry; unknown: boolean }) {
  const { t, lang } = useLang();
  const row = (label: string, v: string | number | undefined) => v === undefined || v === "" ? null : (
    <><dt>{label}</dt><dd className="mono">{v}</dd></>
  );
  const raw = rawRequest(e, t);
  const curl = curlOf(e);
  const w = e.waf;
  return (
    <div className="alog-expand">
      {e.truncated && <Alert className="alog-trunc" type="warning" content={t("此条过长已截断：查询串、UA、Referer、XFF 与请求头没有记下，路径只留前 256 个字符。", "Too long, so cut short: the query, user agent, referer, forwarded-for and headers were not kept, and the path keeps its first 256 characters.")} />}
      <div className="alog-groups">
        <h4>{t("请求", "Request")}</h4>
        <dl className="alog-detail">
          {row(t("网关", "Gateway"), e.gateway)}
          {row(t("监听端口", "Listener port"), e.listenerPort)}
          {row(t("协议", "Protocol"), e.scheme ? `${e.scheme} · ${e.protocol ?? ""}` : e.protocol)}
          {row(t("路由", "Route"), e.route ?? t("没匹配", "None"))}
          {row(t("客户端", "Client"), e.client)}
          {row(t("国家/地区", "Country"), countryText(e.country, lang))}
          {row(t("直连地址", "Peer"), e.peer)}
          {row("X-Forwarded-For", e.forwardedFor)}
          {row(t("请求头", "Request headers"), e.requestHeaderBytes === undefined ? undefined : bytes(e.requestHeaderBytes))}
          {row(t("请求体", "Request body"), bytes(e.bytesIn))}
          {row(t("响应头", "Response headers"), e.responseHeaderBytes === undefined ? undefined : bytes(e.responseHeaderBytes))}
          {row(t("响应体", "Response body"), bytes(e.bytesOut))}
        </dl>
        {(e.tlsVersion || e.sni || e.ja3) && <>
          <h4>TLS</h4>
          <dl className="alog-detail">
            {row(t("版本", "Version"), e.tlsVersion)}
            {row(t("加密套件", "Cipher"), e.tlsCipher)}
            {row("SNI", e.sni)}
            {row("JA3", e.ja3)}
          </dl>
        </>}
        <h4>{t("上游与耗时", "Upstream and timing")}</h4>
        <dl className="alog-detail">
          {row(t("上游集群", "Upstream cluster"), e.upstreamCluster)}
          {row(t("上游地址", "Upstream host"), e.upstreamHost)}
          {row(t("尝试次数", "Attempts"), e.attempts)}
          {row(t("上游失败", "Upstream failure"), e.upstreamFailure)}
          {row(t("应答标志", "Response flags"), e.responseFlags)}
          {row(t("应答说明", "Response details"), e.responseDetails)}
          {row(t("断开说明", "Termination"), e.terminationDetails)}
          {row(t("总耗时", "Total"), ms(e.durationMs))}
          {row(t("收完请求", "Request received"), ms(e.timeToLastRxMs))}
          {row(t("开始发上游", "First byte to upstream"), ms(e.timeToFirstUpstreamTxMs))}
          {row(t("发完上游", "Last byte to upstream"), ms(e.timeToLastUpstreamTxMs))}
          {row(t("后端首字节", "Backend first byte"), ms(e.upstreamMs))}
          {row(t("收完上游", "Last byte from upstream"), ms(e.timeToLastUpstreamRxMs))}
          {row(t("开始回客户端", "First byte to client"), ms(e.timeToFirstDownstreamTxMs))}
          {row(t("回完客户端", "Last byte to client"), ms(e.timeToLastDownstreamTxMs))}
        </dl>
        <h4>WAF</h4>
        {w ? (
          <dl className="alog-detail">
            {row(t("结果", "Result"), wafLabel(w, t))}
            {row(t("应答状态", "Status"), w.status)}
            {row(t("命中规则", "Rules"), w.ruleIds.join(", "))}
            {row(t("攻击类别", "Categories"), w.categories.join(", "))}
            {row(t("检测层", "Layers"), w.layers.join(", "))}
            {row(t("策略路由", "Route"), w.route)}
          </dl>
        ) : <p className="faint alog-none">{unknown ? t("WAF 结果暂不可用。", "WAF results are not available now.") : t("没有 WAF 判断：放行，或这条路由没开 WAF。", "No WAF judgement: passed, or the route has no WAF.")}</p>}
      </div>
      <div className="alog-raw">
        <div className="alog-raw-head">
          <span>{t("原始请求", "Raw request")}<Tip>{t("请求行与记录下来的请求头，按头名排序；请求体不记录。敏感头只记长度，显示为「未记录」；打码的查询参数显示为 ***。", "The request line and the headers kept, sorted by name; no body is kept. A sensitive header is kept only by length and reads as not kept; a masked query value reads as ***.")}</Tip></span>
          <span className="alog-raw-acts">
            <Button size="mini" type="text" icon={<I name="copy" />} onClick={() => copyQuiet(raw, t("已复制原始请求", "Copied the raw request"), t)}>{t("复制", "Copy")}</Button>
            {curl && <Button size="mini" type="text" icon={<I name="copy" />} onClick={() => copyQuiet(curl, t("已复制 cURL 命令", "Copied the cURL command"), t)}>{t("复制为 cURL", "Copy as cURL")}</Button>}
            {w?.ruleIds.length && e.requestId ? <Button size="mini" type="text" onClick={() => openRequestEvents(e.requestId!)}>{t("查看攻击事件 →", "Open the events →")}</Button> : null}
          </span>
        </div>
        <pre className="alog-raw-text mono">{raw}</pre>
      </div>
    </div>
  );
}

// A copy whose message does not repeat the text: a request with its headers is long.
function copyQuiet(text: string, done: string, t: (zh: string, en: string) => string) {
  if (!navigator.clipboard) {
    Message.warning(t("这个页面不能写剪贴板，请手动复制", "This page cannot use the clipboard; copy by hand"));
    return;
  }
  navigator.clipboard.writeText(text).then(() => Message.success(done), () => Message.error(t("复制失败", "Copy failed")));
}
