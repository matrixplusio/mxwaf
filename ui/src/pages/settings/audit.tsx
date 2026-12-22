import { Button, Input, Message, Select, Switch, Tooltip } from "@arco-design/web-react";
import { useEffect, useMemo, useState } from "react";
import type { AuditEntry, AuditList, AuditQuery } from "../../api/types.ts";
import { areaLines } from "../../components/chartOptions.ts";
import { EChart, usePalette } from "../../components/EChart.tsx";
import { I } from "../../components/icons.tsx";
import { Async, Badge, Empty, Panel, Tip } from "../../components/ui.tsx";
import { asApiError, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { Avatar, CopyBtn, KpiRow, exact } from "./parts.tsx";
import { actorName, actorQuery, auditDetail, auditObjects, changeText, changeValues, eventText, mergeSent, objectText, refusalText } from "./rules.ts";
import { dateOnly, timeOnly } from "../../lib/time.ts";
import { fieldLabel, valueText } from "./loginSec.ts";

// The management API's audit log, read from the account database's copy: for administrator
// accounts (a viewer is refused, so the page says so rather than asking).

type Result = AuditEntry["result"];

const RANGES = [
  { hours: 24, zh: "近 24 小时", en: "Last 24 hours" },
  { hours: 24 * 7, zh: "近 7 天", en: "Last 7 days" },
  { hours: 24 * 31, zh: "近 31 天", en: "Last 31 days" },
];

// The events the records name, worded for the filter; others may come, and a typed one is
// asked for as typed. A host's file writes are listed on a host only.
const EVENTS: [event: string, zh: string, en: string, host?: boolean][] = [
  ["write", "写入", "Write"],
  ["write refused", "写入被拒绝", "Write refused"],
  ["write intent", "写入发出", "Write sent"],
  ["host config write", "保存主机配置", "Host configuration saved", true],
  ["host config write refused", "保存主机配置被拒绝", "Host configuration refused", true],
  ["host file upload", "上传证书或 CA 文件", "File uploaded", true],
  ["host file delete", "删除证书或 CA 文件", "File deleted", true],
  ["api token create", "新建 API 令牌", "Make an API token", true],
  ["api token revoke", "吊销 API 令牌", "Revoke an API token", true],
  ["sign-in", "登录成功", "Sign-in"],
  ["sign-in refused", "登录失败", "Sign-in refused"],
  ["sign-in challenge", "登录人机验证", "Sign-in challenge"],
  ["sign-out", "登出", "Sign-out"],
  ["password change", "修改密码", "Password change"],
  ["account create", "新建账号", "Create account"],
  ["account update", "修改账号", "Update account"],
  ["account delete", "删除账号", "Delete account"],
  ["account password reset", "重置密码", "Password reset"],
  ["account unlock", "解锁账号", "Unlock an account"],
  ["account sessions end", "让账号全部下线", "Sign an account out"],
  ["session end", "结束会话", "End a session"],
  ["sessions end others", "结束其他会话", "End other sessions"],
  ["re-authentication", "重新验证身份", "Re-authentication"],
  ["re-authentication required", "要求重新验证身份", "Re-authentication asked for"],
  ["recovery codes renewed", "重新生成恢复码", "New recovery codes"],
  ["two-step rebind", "更换验证器", "Change authenticator"],
];

function ResultBadge({ r }: { r: Result }) {
  const { t } = useLang();
  return r === "success" ? <Badge tone="good">{t("成功", "Done")}</Badge>
    : r === "refused" ? <Badge tone="bad" icon="ban">{t("被拒绝", "Refused")}</Badge>
    : r === "intent" ? <Badge tone="info" icon={null}>{t("发出", "Sent")}</Badge>
    : <Badge tone="warn" icon="alert">{t("结果未知", "Unknown")}</Badge>;
}

// The part of a record a person reads: who, when, what, the outcome, why and what changed.
function Detail({ a, who, obj }: { a: AuditEntry; who: string; obj: string }) {
  const { t } = useLang();
  const d = auditDetail(a);
  const rows: [string, React.ReactNode][] = [
    [t("操作人", "Person"), <span className="mono">{who}</span>],
    [t("时间", "Time"), <span className="num">{exact(a.time)}</span>],
    [t("对象", "Object"), obj || "—"],
    [t("结果", "Outcome"), <ResultBadge r={a.result} />],
  ];
  if (a.source) rows.push([t("来源", "Source"), <span className="mono">{a.source}</span>]);
  if (d.reason) rows.push([t("原因", "Reason"), d.reason]);
  if (d.refusal) rows.push([t("拒绝原因", "Refused because"), refusalText(d.refusal, t) === d.refusal ? <span className="mono">{d.refusal}</span> : refusalText(d.refusal, t)]);
  return (
    <div className="set-tl-detail">
      <dl className="set-dl">{rows.map(([k, v]) => <div key={k}><dt className="dim">{k}</dt><dd>{v}</dd></div>)}</dl>
      {d.changes.length > 0 && (
        <div>
          <div className="dim set-tl-sub">{t(`改动（${d.changes.length}）`, `Changes (${d.changes.length})`)}</div>
          <ul className="set-list">{d.changes.map((c) => {
            const x = changeText(c, t);
            const v = changeValues(x.where, d);
            // The sign-in rules' fields have names and units on the page; others show as kept.
            const signIn = a.resource === "settings/login-security";
            const name = signIn ? fieldLabel(x.where, t) : x.where;
            // Absent is the default for these two (false, 0): say what that means rather than "unset".
            const absent = signIn && x.where === "allowWeakPasswords" ? false : signIn && x.where === "passwordCharClasses" ? 0 : undefined;
            const show = (val: unknown) => val === undefined ? (absent !== undefined ? valueText(x.where, absent, t) : t("未设", "unset")) : signIn && (typeof val === "number" || typeof val === "boolean") ? valueText(x.where, val, t) : String(val);
            return <li key={c}><span className={signIn ? undefined : "mono"}>{name}</span> {x.what && <Badge tone="muted" icon={null}>{x.what}</Badge>}{v && <span className="dim"> {show(v.from)} → {show(v.to)}</span>}</li>;
          })}</ul>
        </div>
      )}
      {d.relaxations.length > 0 && (
        <div>
          <div className="dim set-tl-sub">{t("放宽了什么", "What it loosened")}</div>
          <ul className="set-list">{d.relaxations.map((r) => <li key={r} className="mono">{r}</li>)}</ul>
        </div>
      )}
    </div>
  );
}

export function Audit() {
  const { t } = useLang();
  const { info, account } = useApp();
  if (!info.auditLog) {
    return <Empty>{t("这个控制面没有审计日志查询（文件模式，或没有开界面账号）。审计记录仍写在控制面的标准输出里。", "This control plane has no audit query (file mode, or no UI accounts). Records are still written to its standard output.")}</Empty>;
  }
  // Administrators alone: an admin account over every namespace (a token's caller is judged
  // by the server: one that may update WAF policies cluster-wide).
  if (account && !(account.role === "admin" && account.allNamespaces)) {
    return <Empty>{t("无权查看：审计日志只给管理全部命名空间的管理员账号。", "Not allowed: the audit log is for administrator accounts of all namespaces.")}</Empty>;
  }
  return <AuditLog />;
}

function AuditLog() {
  const { t, lang } = useLang();
  const { backend, info } = useApp();
  const p = usePalette();
  const [hours, setHours] = useState(24 * 7);
  const [actor, setActor] = useState("");
  const [event, setEvent] = useState<string>("");
  const [resource, setResource] = useState<string>("");
  const [operation, setOperation] = useState<AuditQuery["operation"] | "">("");
  const [result, setResult] = useState<Result | "">("");
  const [relaxOnly, setRelaxOnly] = useState(false);
  const [applied, setApplied] = useState(0);
  const [rows, setRows] = useState<AuditEntry[]>([]);
  const [more, setMore] = useState<string | undefined>(undefined);
  const [loadingMore, setLoadingMore] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const query = useMemo((): AuditQuery => ({
    since: new Date(Date.now() - hours * 3_600_000).toISOString(),
    ...(actor.trim() ? { actor: actorQuery(actor) } : {}),
    ...(event ? { event } : {}),
    ...(operation ? { operation } : {}),
    ...(result ? { result } : {}),
    ...(relaxOnly ? { relaxes: true } : {}),
    ...(resource ? { resource } : {}),
    limit: 100,
    // The actor box is asked for when submitted (`applied`), not at every key.
  }), [hours, event, resource, operation, result, relaxOnly, applied]);
  const state = useLoad(() => backend.listAudit(query), [backend, query]);
  useEffect(() => {
    if (state.data) {
      setRows(state.data.items);
      setMore(state.data.continue);
    }
  }, [state.data]);
  const tz = -new Date().getTimezoneOffset();
  const daily = useLoad(() => backend.auditDaily(tz), [backend, tz]);

  const loadMore = async () => {
    if (!more) return;
    setLoadingMore(true);
    try {
      const next: AuditList = await backend.listAudit({ ...query, continue: more });
      setRows((r) => [...r, ...next.items]);
      setMore(next.continue);
    } catch (e) {
      Message.error(asApiError(e).message);
    } finally {
      setLoadingMore(false);
    }
  };

  const chart = useMemo(() => {
    const days = daily.data?.days ?? [];
    const labels = days.map((d) => dateOnly(`${d.date}T00:00:00`).slice(5));
    return areaLines(p, labels, [
      { name: t("成功", "Done"), values: days.map((d) => d.success), color: 0 },
      { name: t("被拒绝", "Refused"), values: days.map((d) => d.refused), color: 1 },
      { name: t("结果未知", "Unknown"), values: days.map((d) => d.unknown), color: 3 },
    ], { bars: true, stack: true });
  }, [daily.data, p, t, lang]);

  const week = daily.data?.days.reduce((a, d) => ({ success: a.success + d.success, refused: a.refused + d.refused, unknown: a.unknown + d.unknown }), { success: 0, refused: 0, unknown: 0 });
  const filtered = actor.trim() !== "" || event !== "" || resource !== "" || operation !== "" || result !== "" || relaxOnly;

  // Grouped by calendar day for the timeline, a write's sent and outcome records as one row.
  const merged = mergeSent(rows);
  const shown = merged.length;
  const days: { day: string; items: { a: AuditEntry; sent?: AuditEntry }[] }[] = [];
  for (const r of merged) {
    const d = new Date(r.a.time).toLocaleDateString(lang === "zh" ? "zh-CN" : "en", { year: "numeric", month: "long", day: "numeric", weekday: "short" });
    const last = days[days.length - 1];
    if (last && last.day === d) last.items.push(r);
    else days.push({ day: d, items: [r] });
  }

  return (
    <>
      <KpiRow items={[
        { icon: "list", label: t("近 7 天记录", "Records, 7 days"), value: week ? week.success + week.refused + week.unknown : undefined, missing: daily.error ? daily.error.message : t("加载中", "Loading") },
        { icon: "check", tone: "ok", label: t("成功", "Done"), value: week?.success, missing: t("加载中", "Loading") },
        { icon: "ban", tone: "bad", label: t("被拒绝", "Refused"), value: week?.refused, missing: t("加载中", "Loading") },
        { icon: "info", tone: "warn", label: t("结果未知", "Unknown outcome"), value: week?.unknown, foot: t("请求发出但没等到结果", "Sent, but no outcome came back"), missing: t("加载中", "Loading") },
      ]} />
      <Panel title={t("近 7 天操作", "Last 7 days")} sub={t("按天，按结果分（本地时区）", "Per day, by outcome (local time)")}>
        <Async state={daily}>{() => <EChart option={chart} height={180} label={t("近 7 天审计记录数", "Audit records in the last 7 days")} />}</Async>
      </Panel>
      <Panel title={<>{t("审计记录", "Audit records")}<Tip>{t("登录与失败、登出、改密、账号的增删改、页面外观修改，以及每一次策略写入（带「放宽」标记）。记录里没有密码、会话号、CSRF 值与令牌。默认保留 180 天。", "Sign-ins and failures, sign-outs, password changes, account changes, page look changes and every policy write (with the relaxes mark). Records hold no passwords, session ids, CSRF values or tokens. Kept 180 days by default.")}</Tip></>} flush>
        <div className="toolbar set-toolbar">
          <Select size="small" value={hours} onChange={(v: number) => setHours(v)} className="set-sel" options={RANGES.map((r) => ({ label: t(r.zh, r.en), value: r.hours }))} />
          <Input size="small" allowClear prefix={<I name="search" />} placeholder={t("操作人（账号名，回车）", "Person (account name, Enter)")} value={actor} onChange={setActor} onPressEnter={() => setApplied((n) => n + 1)} onClear={() => setApplied((n) => n + 1)} className="set-search" />
          <Select size="small" allowClear showSearch allowCreate placeholder={t("全部事件", "All events")} value={event || undefined} onChange={(v?: string) => setEvent(v ?? "")} options={EVENTS.filter(([, , , host]) => !host || info.hostConfig).map(([value, zh, en]) => ({ label: t(zh, en), value }))} className="set-sel" />
          <Select size="small" allowClear placeholder={t("全部对象", "All objects")} value={resource || undefined} onChange={(v?: string) => setResource(v ?? "")} options={auditObjects(info.hostConfig === true).map((o) => ({ label: t(o.label[0], o.label[1]), value: o.value }))} className="set-sel" />
          <Select size="small" allowClear placeholder={t("全部操作", "All operations")} value={operation || undefined} onChange={(v?: AuditQuery["operation"]) => setOperation(v ?? "")} className="set-sel" options={[
            { label: t("新建", "Create"), value: "create" },
            { label: t("修改", "Update"), value: "update" },
            { label: t("删除", "Delete"), value: "delete" },
          ]} />
          <Select size="small" allowClear placeholder={t("全部结果", "All outcomes")} value={result || undefined} onChange={(v?: Result) => setResult(v ?? "")} className="set-sel" options={[
            { label: t("成功", "Done"), value: "success" },
            { label: t("被拒绝", "Refused"), value: "refused" },
            { label: t("结果未知", "Unknown"), value: "unknown" },
            { label: t("发出", "Sent"), value: "intent" },
          ]} />
          <label className="set-check"><Switch size="small" checked={relaxOnly} onChange={setRelaxOnly} />{t("只看放宽", "Relaxing only")}</label>
          {filtered && <Button size="mini" type="text" onClick={() => { setActor(""); setEvent(""); setResource(""); setOperation(""); setResult(""); setRelaxOnly(false); setApplied((n) => n + 1); }}>{t("清除筛选", "Clear filters")}</Button>}
          <span className="right faint">{t(`${shown}${more ? "+" : ""} 条`, `${shown}${more ? "+" : ""} records`)}</span>
        </div>
        <Async state={state}>
          {() => days.length === 0 ? (
            <Empty kind={filtered ? "filter" : "records"}>{filtered ? t("没有符合筛选的记录，换个条件试试。", "No record matches; try other filters.") : t("这段时间没有审计记录。", "No audit records in this range.")}</Empty>
          ) : (
            <div className="set-tl">
              {days.map((d) => (
                <section key={d.day}>
                  <h4 className="set-tl-day">{d.day}<span className="faint">{t(`${d.items.length} 条`, `${d.items.length}`)}</span></h4>
                  {d.items.map(({ a, sent }, i) => {
                    const who = actorName(a.actor);
                    const key = `${a.request ?? ""}/${a.time}/${a.event}/${i}`;
                    const what = eventText(a, t);
                    const obj = objectText(a, t);
                    return (
                      <div key={key}>
                        <div className={`set-tl-it o-${a.result === "success" ? "applied" : a.result}`}>
                          <span className="set-tl-dot" aria-hidden="true" />
                          <Tooltip content={exact(a.time)}><span className="num dim set-tl-time">{timeOnly(a.time).slice(0, 5)}</span></Tooltip>
                          <span className="set-name set-tl-who">{a.actor
                            ? <><Avatar name={who.name} /><span className="mono set-ell" title={a.actor}>{who.name}</span>{!who.account && <Badge tone="muted" icon={null}>{t("令牌", "Token")}</Badge>}</>
                            : <span className="faint">{t("未登录", "Not signed in")}</span>}</span>
                          <span className="set-tl-what">
                            <span className="set-op" title={a.event}>{what}</span>
                            <span className="set-tl-obj" title={obj}>{obj}</span>
                            {a.relaxes && <Badge tone="warn" icon="alert">{t("放宽", "Relaxes")}</Badge>}
                            {a.class === "signin" && !a.event.startsWith("sign-in") && <Badge tone="muted" icon={null}>{t("登录", "Sign-in")}</Badge>}
                          </span>
                          <span className="set-tl-res"><ResultBadge r={a.result} /></span>
                          <span className="set-tl-id">
                            {a.request && <><Tooltip content={<span className="mono">{a.request}</span>}><span className="mono faint set-tl-req">{a.request}</span></Tooltip><CopyBtn text={a.request} /></>}
                            {a.record && <Button size="mini" type="text" onClick={() => setOpen(open === key ? null : key)}>{open === key ? t("收起", "Hide") : t("详情", "Details")}</Button>}
                          </span>
                        </div>
                        {open === key && a.record && (
                          <div className="set-tl-records">
                            <Detail a={a} who={a.actor ? who.name : t("未登录", "Not signed in")} obj={obj} />
                            <details className="set-tl-raw">
                              <summary className="faint">{t("原始记录", "Raw record")}</summary>
                              <pre className="set-tl-record mono">{JSON.stringify({ source: a.source, status: a.status, ...a.record }, null, 2)}</pre>
                              {sent?.record && <>
                                <div className="faint set-tl-sent">{t("发出时的记录", "As sent")} · {exact(sent.time)}</div>
                                <pre className="set-tl-record mono">{JSON.stringify({ source: sent.source, ...sent.record }, null, 2)}</pre>
                              </>}
                            </details>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </section>
              ))}
              {more && <div className="set-more"><Button size="small" loading={loadingMore} onClick={() => void loadMore()}>{t("加载更多", "Load more")}</Button></div>}
            </div>
          )}
        </Async>
      </Panel>
    </>
  );
}
