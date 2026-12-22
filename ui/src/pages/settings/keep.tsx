import { Alert, Button, Checkbox, Input, InputNumber, Message, Select, Switch, Table, Tooltip } from "@arco-design/web-react";
import { useEffect, useState, type ReactNode } from "react";
import { PROBLEM_SHORTENS } from "../../api/backend.ts";
import type { ApiError } from "../../api/backend.ts";
import type { AccessLogUsage, AuditRetention, CertificateUse, EventRetention, HostRetention, RetentionShorten, TrafficRetention } from "../../api/types.ts";
import type { IconName } from "../../components/icons.tsx";
import { Async, Badge, Empty, KpiIcon, LoadError, Panel, Tip } from "../../components/ui.tsx";
import { asApiError, isGlobalAdmin, useApp, useLoad } from "../../lib/app.tsx";
import { certName, certStateLabel, dateOf, daysText, firstNames } from "../../lib/certs.ts";
import { useLang } from "../../lib/i18n.tsx";
import { dateTime } from "../../lib/time.ts";
import { compact } from "../../lib/events.ts";
import { href } from "../../lib/route.ts";
import { exact, When } from "./parts.tsx";
import { accessLogFields, auditClassBound, auditClassName, bytes, duration, hostProblems, hostSettings, hoursField, hoursOf, measuredAgo, switchedOn, passesStopPercent, rowsText, shortenKind, shortenText, usage, type AccessLogFields, type HoursField, type Usage } from "./retention.ts";
import { MAX_REASON, reasonProblem } from "./defaults.ts";
import { AccessLogKeep } from "./accessLogKeep.tsx";

// What the installation keeps, for how long, and the certificates it serves: read only. Both
// are installation parameters (the chart's values): the page says how to change them, with
// no control to do so.

type T = (zh: string, en: string) => string;

// 404: a control plane without the route (file mode, or older); 503: nothing to read.
// 429: past the caller's bound of queries under way; asked again on a click.
function Unavailable({ error, what, retry }: { error: ApiError; what: string; retry: () => void }) {
  const { t } = useLang();
  if (error.status === 429) {
    return (
      <Empty kind="quiet">
        <b>{t("请求太频繁，稍后再试", "Too many requests; try again shortly")}</b>
        <div><Button size="small" onClick={retry}>{t("重试", "Retry")}</Button></div>
      </Empty>
    );
  }
  if (error.status === 404 || error.status === 503) {
    return (
      <Empty kind="quiet">
        <b>{t(`这个控制面不提供${what}`, `This control plane does not serve ${what}`)}</b>
        <div>{t("文件模式、较旧的控制面，或安装没有读取它所需的数据。", "File mode, an older control plane, or the installation reads nothing for it.")}</div>
      </Empty>
    );
  }
  return <LoadError error={error} />;
}

export function Retention() {
  const { t } = useLang();
  const { backend, info } = useApp();
  const state = useLoad(() => backend.retention(), [backend]);
  // The event store reads a saved retention within a minute: read the page again after that,
  // or the cards below keep showing the old value until a reload.
  const [saves, setSaves] = useState(0);
  const { reload } = state;
  useEffect(() => {
    if (!saves) return;
    const id = setTimeout(reload, 65_000);
    return () => clearTimeout(id);
  }, [saves, reload]);
  const saved = () => { reload(); setSaves((n) => n + 1); };
  if (state.error) return <Panel title={t("数据保留", "Retention")}><Unavailable error={state.error} what={t("数据保留信息", "retention")} retry={state.reload} /></Panel>;
  return (
    <Async state={state}>
      {(d) => (
        <>
          {d.host && <HostRetentionEdit key={d.host.resourceVersion} host={d.host} inEffect={{ events: hoursIn(d.events?.retentionSeconds), audit: hoursIn(d.audit?.retentionSeconds) }} onSaved={saved} />}
          <Panel title={t("数据保留", "Retention")} sub={d.host ? t("现在生效的保留时长与占用", "The retentions in effect, and what is used") : t("只读：保留多久、最多占多少，由安装参数决定", "Read-only: how long and how much is kept is set at installation")}>
            <div className="set-outputs">
              <EventsCard events={d.events} problem={d.eventsProblem} host={Boolean(d.host)} />
              <TrafficCard events={d.events} problem={d.eventsProblem} host={Boolean(d.host)} />
              <AuditCard audit={d.audit} host={Boolean(d.host)} />
              {d.host?.accessLog && <AccessLogCard log={d.host.accessLog} maxMiB={d.host.settings.accessLogMaxMiB ?? d.host.defaults.accessLogMaxMiB} hours={d.host.settings.accessLogHours ?? d.host.defaults.accessLogHours} />}
            </div>
          </Panel>
          {d.host && info.accessLog && <AccessLogKeep />}
        </>
      )}
    </Async>
  );
}

function Card({ icon, name, badge, children, how, tip }: { icon: IconName; name: string; badge?: ReactNode; children: ReactNode; how?: ReactNode; tip?: string }) {
  return (
    <div className="set-output">
      <div className="set-output-h">
        <span className="set-name"><KpiIcon name={icon} tone="brand" /><b>{name}</b>{tip && <Tip>{tip}</Tip>}</span>
        {badge}
      </div>
      {children}
      {how}
    </div>
  );
}

function Bar({ label, u, measured }: { label: string; u: Usage; measured?: string }) {
  const { t } = useLang();
  const tone = u.tone === "bad" ? "bad" : u.tone === "warn" ? "warn" : "ok";
  return (
    <div className="set-use">
      <div className="set-use-h">
        <span className="dim">{label}</span>
        <span className={`num${u.tone === "bad" ? " bad" : u.tone === "warn" ? " warn" : ""}`}>{u.text}{u.percent && <span className="faint"> · {u.percent}</span>}</span>
      </div>
      <div className={`set-use-track${u.ratio === undefined ? " none" : ""}`} role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={u.ratio === undefined ? undefined : Math.round(u.ratio * 100)} aria-valuetext={u.text}>
        {u.ratio !== undefined && <i className={`t-${tone}`} style={{ width: `${Math.max(u.ratio * 100, u.ratio > 0 ? 1 : 0)}%` }} />}
      </div>
      {u.tone === "unknown" && <span className="faint">{t("用量未知：还没测过，或现在连不上数据库", "Usage unknown: not measured yet, or the database is out of reach now")}</span>}
      {measured && <span className="faint">{measured}</span>}
    </div>
  );
}

function Keep({ label, seconds }: { label: string; seconds: number }) {
  const { t } = useLang();
  return <div><span className="dim">{label}</span><b className="num">{duration(seconds, t)}</b></div>;
}

// How to change it: the chart's keys or flags, and what shortening does.
function How({ keys }: { keys: { key: string; note?: string }[] }) {
  const { t } = useLang();
  return (
    <div className="set-how">
      <span className="dim">{t("修改方式（只读，界面不能改）：", "To change (read-only here):")}</span>
      <ul>{keys.map((k) => <li key={k.key}><code className="mono">{k.key}</code>{k.note && <span className="faint"> {k.note}</span>}</li>)}</ul>
      <span className="faint">{t("用 helm upgrade 改值，进程重启后生效。", "Change the values with helm upgrade; it takes effect when the process restarts.")}</span>
      <span className="set-how-warn">{t("改短会永久删除超出的部分，回退也找不回来。", "Shortened, what is past it is deleted for good: a rollback does not bring it back.")}</span>
    </div>
  );
}

function EventsCard({ events, problem, host }: { events?: EventRetention; problem?: string; host: boolean }) {
  const { t } = useLang();
  const how = host ? undefined : <How keys={[{ key: "eventStore.retention" }, { key: "eventStore.maxBytes", note: t("（0 为不设上限）", "(0 for no limit)") }]} />;
  if (!events) {
    return (
      <Card icon="server" name={t("事件", "Events")} badge={<Badge tone="muted" icon={null}>{t("不可用", "Unavailable")}</Badge>} how={how}>
        <span className="faint">{noEvents(problem, t)}</span>
      </Card>
    );
  }
  const stopAt = passesStopPercent(events.passesStopAt);
  return (
    <Card icon="server" name={t("事件", "Events")} how={how} badge={
      events.full ? <Badge tone="bad">{t("已满：新事件丢弃", "Full: new events dropped")}</Badge>
        : events.passesStopped ? <Badge tone="warn">{t(`已满 ${stopAt}%：只收拦截事件`, `${stopAt}% full: blocked events only`)}</Badge>
        : undefined
    }>
      <div className="set-output-n">
        <Keep label={t("保留", "Kept for")} seconds={events.retentionSeconds} />
      </div>
      {events.retentionUnreadable && <Unreadable />}
      <Bar label={t("占用", "Used")} u={usage(events.bytes, events.maxBytes, bytes, t, events.full)} measured={measured(events.measured, t)} />
      {events.full && events.passesStopped && <span className="faint">{t(`超过 ${stopAt}% 时已停写放行事件。`, `Passes stopped being written past ${stopAt}%.`)}</span>}
    </Card>
  );
}

function TrafficCard({ events, problem, host }: { events?: EventRetention; problem?: string; host: boolean }) {
  const { t } = useLang();
  const how = host ? undefined : <How keys={[{ key: "eventStore.traffic.minuteRetention" }, { key: "eventStore.traffic.hourRetention" }, { key: "eventStore.traffic.maxBytes" }]} />;
  const tr: TrafficRetention | undefined = events?.traffic;
  if (!tr) {
    return (
      <Card icon="layers" name={t("流量汇总", "Traffic summaries")} badge={<Badge tone="muted" icon={null}>{t("不可用", "Unavailable")}</Badge>} how={how}>
        <span className="faint">{events ? t("未开启流量统计。", "Traffic statistics are off.") : noEvents(problem, t)}</span>
      </Card>
    );
  }
  return (
    <Card icon="layers" name={t("流量汇总", "Traffic summaries")} how={how} badge={tr.full ? <Tooltip content={t("汇总存满时提前删最旧的小时数据", "When full, the oldest hours are deleted early")}><span><Badge tone="bad">{t("已满", "Full")}</Badge></span></Tooltip> : undefined}>
      <div className="set-output-n">
        <Keep label={t("分钟汇总保留", "Minutes kept for")} seconds={tr.minuteRetentionSeconds} />
        <Keep label={t("小时汇总保留", "Hours kept for")} seconds={tr.hourRetentionSeconds} />
        {tr.oldestHour && <div><span className="dim">{t("最早的小时", "Oldest hour")}</span><Tooltip content={exact(tr.oldestHour)}><b className="num set-small">{dateOf(tr.oldestHour)}</b></Tooltip></div>}
      </div>
      <Bar label={t("占用", "Used")} u={usage(tr.bytes, tr.maxBytes, bytes, t, tr.full)} measured={measured(tr.measured, t)} />
    </Card>
  );
}

function AuditCard({ audit, host }: { audit?: AuditRetention; host: boolean }) {
  const { t } = useLang();
  const bounds = (audit?.classes ?? []).map((c) => auditClassBound(c.class)).filter((b) => b !== undefined);
  const list = bounds.length ? bounds : ["normal", "refused", "signin"].map((c) => auditClassBound(c)!);
  const how = host ? undefined : <How keys={[{ key: "controlplane.api.ui.auditRetention" }, ...list.map((b) => ({ key: b.flag, note: t(`（控制面参数，Helm 用 ${b.helm}）`, `(control plane flag; in Helm, ${b.helm})`) }))]} />;
  if (!audit) {
    return (
      <Card icon="book" name={t("审计日志", "Audit log")} badge={<Badge tone="muted" icon={null}>{t("不可用", "Unavailable")}</Badge>} how={how}>
        <span className="faint">{t("没有可显示的审计用量：未开启账号库（审计记录只写在控制面的标准输出里），或你没有读审计日志的权限。", "No audit usage to show: there is no account database (audit records go to the control plane's standard output only), or you may not read the audit log.")}</span>
      </Card>
    );
  }
  return (
    <Card icon="book" name={t("审计日志", "Audit log")} how={how} tip={t("三类各自裁剪：超过条数上限时删本类最旧的。", "Each class is trimmed on its own: past its bound, its oldest are deleted.")} badge={audit.problem ? <Badge tone="warn" icon="alert">{t("用量未知", "Usage unknown")}</Badge> : undefined}>
      <div className="set-output-n">
        <Keep label={t("保留", "Kept for")} seconds={audit.retentionSeconds} />
      </div>
      {audit.retentionUnreadable && <Unreadable />}
      {audit.problem && <span className="faint">{audit.problem === "not-reached" ? t("还没连上账号库，各类条数未知。", "The account database is not reached yet; counts are unknown.") : t("读不出账号库里的条数。", "The counts cannot be read from the account database.")}</span>}
      {audit.classes.map((c) => (
        <div key={c.class}>
          <Bar label={auditClassName(c.class, t)} u={usage(audit.problem ? null : c.rows, c.limit, rowsText, t)} />
          {c.oldest && <span className="faint">{t("最早一条", "Oldest")} <When iso={c.oldest} /></span>}
        </div>
      ))}
    </Card>
  );
}

// The access log's files: what they take against the bound in effect, and what was dropped.
function AccessLogCard({ log, maxMiB, hours }: { log: AccessLogUsage; maxMiB?: number; hours?: number }) {
  const { t } = useLang();
  const u = usage(log.bytes, log.effectiveMaxBytes ?? (maxMiB ?? 0) * 2 ** 20, bytes, t);
  const dropped = Object.entries(log.dropped).filter(([, n]) => (n ?? 0) > 0);
  const reason = (k: string) => (k === "off" ? t("已停止", "stopped") : k === "queue-full" ? t("队列满", "queue full") : k === "full" ? t("写满", "full") : k === "write-error" ? t("写入出错", "write error") : k);
  return (
    <Card icon="inbox" name={t("访问日志", "Access log")} tip={t(`文件在 ${log.dir}；计数从控制面启动算起。`, `Files in ${log.dir}; counts since the control plane started.`)}
      badge={log.on ? <Badge tone="good">{t("记录中", "Writing")}</Badge> : <Badge tone="warn">{t("已停止", "Stopped")}</Badge>}>
      <div className="set-output-n">
        {hours !== undefined && <Keep label={t("保留", "Kept for")} seconds={hours * 3600} />}
        <div><span className="dim">{t("文件", "Files")}</span><b className="num">{log.files === null ? t("未知", "Unknown") : log.files.toLocaleString()}</b></div>
        <div><span className="dim">{t("已写", "Written")}</span><b className="num">{compact(log.written)}</b></div>
      </div>
      {log.oldestHour && <span className="faint">{t("最早的文件", "Oldest file")} {dateTime(log.oldestHour)}</span>}
      <Bar label={t("占用", "Used")} u={u} measured={measured(log.measuredAt, t)} />
      {log.limitedBy === "disk" && log.effectiveMaxBytes !== undefined && (
        <span className="set-how-warn">{t(`磁盘剩余空间不足，实际上限只有 ${bytes(log.effectiveMaxBytes)}${log.diskFreeBytes !== undefined ? `（剩余 ${bytes(log.diskFreeBytes)}）` : ""}。`, `Too little free disk: the bound in effect is only ${bytes(log.effectiveMaxBytes)}${log.diskFreeBytes !== undefined ? ` (${bytes(log.diskFreeBytes)} free)` : ""}.`)}</span>
      )}
      {log.limitedBySize && log.keptHours !== undefined && (hours === undefined || log.keptHours < hours) && (
        <span className="set-how-warn">{t(`磁盘保护上限先满：按天数保不住，只留了 ${keptText(log.keptHours, t)}。`, `The disk bound filled first: the age is not kept, only ${keptText(log.keptHours, t)}.`)}</span>
      )}
      {dropped.length > 0 && <span className={dropped.some(([k]) => k !== "off") ? "set-how-warn" : "faint"}>{t("丢弃：", "Dropped: ")}{dropped.map(([k, n]) => `${reason(k)} ${(n ?? 0).toLocaleString()}`).join("，")}</span>}
    </Card>
  );
}

// Whole days once there are two or more, hours below that.
function keptText(hours: number, t: T): string {
  return hours >= 48 ? t(`${Math.floor(hours / 24)} 天`, `${Math.floor(hours / 24)} days`) : t(`${hours} 小时`, `${hours} hours`);
}

function Unreadable() {
  const { t } = useLang();
  return <span className="set-how-warn">{t("保存的保留设置读不出：现在不按时间删除，在上面重新保存一次即可恢复。", "The stored retention cannot be read: nothing is deleted by age until it is saved again above.")}</span>;
}

// ---------- the host's stored retentions ----------

const hoursIn = (s: number | undefined) => (s && s > 0 ? s / 3600 : undefined);

function HostRetentionEdit({ host, inEffect, onSaved }: { host: HostRetention; inEffect: { events?: number; audit?: number }; onSaved: () => void }) {
  const { t } = useLang();
  const { backend, info, account, demo } = useApp();
  const canWrite = Boolean(info.retentionWrite) && isGlobalAdmin(account, demo) && host.problem !== "unavailable";
  const [events, setEvents] = useState<HoursField>(() => hoursField(host.settings.eventsHours));
  const [audit, setAudit] = useState<HoursField>(() => hoursField(host.settings.auditHours));
  // Always sent back as read, so a save here never drops them; edited only on a host keeping one.
  const [log, setLog] = useState<AccessLogFields>(() => accessLogFields(host.settings));
  const hasLog = host.limits.minAccessLogHours !== undefined;
  const [shortens, setShortens] = useState<RetentionShorten[] | null>(null);
  const kinds = (shortens ?? []).map(shortenKind);
  const [confirm, setConfirm] = useState(false);
  const [reason, setReason] = useState("");
  const [serverProblems, setServerProblems] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const next = hostSettings(events, audit, log);
  const dirty = JSON.stringify(next) !== JSON.stringify(hostSettings(hoursField(host.settings.eventsHours), hoursField(host.settings.auditHours), accessLogFields(host.settings)));
  const problems = hostProblems(events, audit, host.limits, t, log);
  const reasonIssue = shortens ? reasonProblem(reason, t) : null;
  const touch = () => {
    setShortens(null);
    setConfirm(false);
    setServerProblems([]);
  };

  const save = async () => {
    setBusy(true);
    try {
      await backend.putRetention({ settings: next, resourceVersion: host.resourceVersion, ...(shortens ? { confirmShorten: true, reason: reason.trim() } : {}) });
      Message.success(t("已保存，几分钟内生效", "Saved; it takes effect within minutes"));
      onSaved();
    } catch (e) {
      const err = asApiError(e);
      if (err.type === PROBLEM_SHORTENS) {
        setShortens(err.shortens ?? []);
        setConfirm(false);
      } else if (err.status === 409) {
        Message.warning(t("保留设置在你读取之后被改过，已重新读取。", "The retention changed since it was read; it is read again."));
        onSaved();
      } else if (err.status === 422 || err.status === 400) setServerProblems(err.problems.length ? err.problems : [err.message]);
      else if (err.status === 403) Message.error(t("只有管理全部命名空间的管理员账号能修改。", "Only an administrator account of all namespaces may change it."));
      else Message.error(err.message);
    } finally {
      setBusy(false);
    }
  };

  const field = (label: string, f: HoursField, set: (f: HoursField) => void, unsetText: string, min: number, max: number, current: number | undefined) => (
    <div className="set-f"><span>{label}<Tip>{t(`可设 ${duration(min * 3600, t)} 到 ${duration(max * 3600, t)}。`, `${duration(min * 3600, t)} to ${duration(max * 3600, t)}.`)}</Tip></span>
      <div className="set-hd-row">
        {/* On is a length of one's own; off keeps the default. Named, so off does not read as "not kept". */}
        <label className="set-check"><Switch size="small" disabled={!canWrite} checked={f.set} onChange={(v) => { touch(); set(v ? switchedOn(f, current, min, max) : { ...f, set: false }); }} />{t("自定义", "Custom")}</label>
        {f.set ? (
          <>
            <InputNumber size="small" style={{ width: 140 }} disabled={!canWrite} min={1} precision={0} value={f.amount} onChange={(n) => { touch(); set({ ...f, amount: typeof n === "number" ? n : undefined }); }} />
            <Select size="small" style={{ width: 90 }} disabled={!canWrite} value={f.unit} onChange={(u: HoursField["unit"]) => { touch(); set({ ...f, unit: u }); }}
              options={[{ label: t("天", "days"), value: "d" }, { label: t("小时", "hours"), value: "h" }]} />
            {hoursOf(f) !== undefined && <span className="faint">{duration((hoursOf(f) ?? 0) * 3600, t)}</span>}
          </>
        ) : <span className="faint">{unsetText}</span>}
      </div>
    </div>
  );

  return (
    <Panel title={t("保留时长", "How long it is kept")} sub={t("改了不用重启；改短会永久删除超出的部分，几分钟内生效。保存在本机设置，事件存储每分钟、控制面约每 10 分钟重读一次；每次修改都记进审计日志。", "Changed with no restart; shortened, what is past it is deleted for good within minutes. Kept in this host's settings, read again by the event store every minute and the control plane about every 10 minutes; every change is audited.")}>
      <div className="set-form set-hd">
        {host.problem === "unreadable" && <Alert type="warning" content={t("本机保存的保留设置读不出：现在不按时间删除。保存一次会改回可用的内容。", "This host's stored retention settings cannot be read: nothing is deleted by age. Saving once makes them usable again.")} />}
        {host.problem === "unavailable" && <Alert type="error" content={t("控制面现在读不了保留设置，稍后再试。", "The control plane cannot read the retention settings now; try again later.")} />}
        {!canWrite && host.problem !== "unavailable" && <p className="faint set-note">{t("只读：只有管理员账号能修改。", "Read only: only an administrator account may change it.")}</p>}
        {field(t("事件保留", "Events kept for"), events, setEvents, t("用事件存储默认", "The event store's default"), host.limits.minEventsHours, host.limits.maxEventsHours, inEffect.events)}
        {field(t("审计日志保留", "Audit records kept for"), audit, setAudit,
          host.defaults.auditHours ? t(`用控制面默认（${duration(host.defaults.auditHours * 3600, t)}）`, `The control plane's default (${duration(host.defaults.auditHours * 3600, t)})`) : t("用控制面默认", "The control plane's default"),
          host.limits.minAuditHours, host.limits.maxAuditHours, inEffect.audit ?? host.defaults.auditHours)}
        {hasLog && (
          <>
            {field(t("访问日志保留", "Access log kept for"), log.hours, (h) => setLog((l) => ({ ...l, hours: h })),
              host.defaults.accessLogHours ? t(`用默认（${duration(host.defaults.accessLogHours * 3600, t)}）`, `The default (${duration(host.defaults.accessLogHours * 3600, t)})`) : t("用默认", "The default"),
              host.limits.minAccessLogHours ?? 1, host.limits.maxAccessLogHours ?? 8760, host.defaults.accessLogHours)}
            <div className="set-f"><span>{t("磁盘保护上限", "Disk bound")}<Tip>{t(`访问日志最多占这么多磁盘，可设 ${host.limits.minAccessLogMiB} 到 ${host.limits.maxAccessLogMiB} MiB。先满时从最旧的文件删起（保留天数因此变短），新请求照常记。`, `The most disk the access log takes, ${host.limits.minAccessLogMiB} to ${host.limits.maxAccessLogMiB} MiB. Filled first, the oldest files are deleted (so fewer days are kept) and new requests are still written.`)}</Tip></span>
              <div className="set-hd-row">
                <label className="set-check"><Switch size="small" disabled={!canWrite} checked={log.maxSet} onChange={(v) => { touch(); setLog((l) => ({ ...l, maxSet: v, maxMiB: l.maxMiB ?? host.defaults.accessLogMaxMiB ?? 4096 })); }} />{t("自定义", "Custom")}</label>
                {log.maxSet ? (
                  <>
                    <InputNumber size="small" style={{ width: 140 }} disabled={!canWrite} min={1} precision={0} value={log.maxMiB} suffix="MiB" onChange={(n) => { touch(); setLog((l) => ({ ...l, maxMiB: typeof n === "number" ? n : undefined })); }} />
                    {log.maxMiB !== undefined && <span className="faint">{bytes(log.maxMiB * 2 ** 20)}</span>}
                  </>
                ) : <span className="faint">{host.defaults.accessLogMaxMiB ? t(`用默认（${bytes(host.defaults.accessLogMaxMiB * 2 ** 20)}）`, `The default (${bytes(host.defaults.accessLogMaxMiB * 2 ** 20)})`) : t("用默认", "The default")}</span>}
              </div>
            </div>
            <div className="set-f"><span>{t("停止记录", "Stop writing")}<Tip>{t("停了之后新请求不写进访问日志（按「已停止」计数），已有文件照常按期限和上限删除。", "New requests are no longer written (counted as dropped, off); the files kept are deleted by age and size as before.")}</Tip></span>
              <div className="set-hd-row">
                <label className="set-check"><Switch size="small" disabled={!canWrite} checked={log.off} onChange={(v) => { touch(); setLog((l) => ({ ...l, off: v })); }} />{log.off ? t("已停止", "Stopped") : t("记录中", "Writing")}</label>
                {log.off && <span className="set-how-warn">{t("停止期间的请求查不到", "Requests while stopped cannot be found")}</span>}
              </div>
            </div>
          </>
        )}
        {(problems.length > 0 || serverProblems.length > 0) && <Alert type="error" content={<ul className="set-list">{[...problems, ...serverProblems].map((p) => <li key={p}>{p}</li>)}</ul>} />}
        {shortens && (
          <>
            <Alert type="warning" title={kinds.every((k) => k === "delete") ? t("这次修改可能永久删除记录", "This change may delete records for good") : t("这次修改需要确认", "This change needs confirming")}
              content={<ul className="set-list">{shortens.map((x) => <li key={x.field}>{shortenText(x, t)}</li>)}</ul>} />
            <Checkbox checked={confirm} onChange={setConfirm}>{kinds.every((k) => k === "fill")
              ? t("我确认事件库可能写满、写满后新事件会被丢弃；原因写在下面并记进审计日志", "I understand the event store may fill and new events are then dropped; the reason below goes into the audit log")
              : kinds.every((k) => k === "delete")
                ? t("我确认上面列出的后果（删除的记录找不回来）；原因写在下面并记进审计日志", "I accept what is listed above (deleted records cannot be brought back); the reason below goes into the audit log")
                : t("我确认上面列出的后果（删除的记录找不回来，事件库可能写满、写满后新事件会被丢弃）；原因写在下面并记进审计日志", "I accept what is listed above (deleted records cannot be brought back; the event store may fill and new events are then dropped); the reason below goes into the audit log")}</Checkbox>
            <Input.TextArea className="ta-grow" value={reason} onChange={setReason} maxLength={MAX_REASON} placeholder={t("原因", "Reason")} />
            {reasonIssue && confirm && <span className="faint">{reasonIssue}</span>}
          </>
        )}
        {canWrite && (
          <div className="set-hd-row">
            <Button type="primary" size="small" loading={busy} disabled={!dirty || problems.length > 0 || (shortens !== null && (!confirm || reasonIssue !== null))} onClick={() => void save()}>
              {shortens ? t("确认并保存", "Confirm and save") : t("保存", "Save")}
            </Button>
            {dirty && <Button size="small" type="text" onClick={() => { touch(); setEvents(hoursField(host.settings.eventsHours)); setAudit(hoursField(host.settings.auditHours)); setLog(accessLogFields(host.settings)); }}>{t("撤销修改", "Discard changes")}</Button>}
          </div>
        )}
      </div>
    </Panel>
  );
}

function noEvents(problem: string | undefined, t: T): string {
  return problem === "off" ? t("未开启事件存储。", "No event store is configured.")
    : problem === "unknown" ? t("事件存储还没上报状态。", "The event store has not reported its state yet.")
    : t("没有事件存储的信息。", "Nothing is known of the event store.");
}

const measured = (iso: string | undefined, t: T) => measuredAgo(iso, t);

// ---------- 证书 ----------

export function Certificates() {
  const { t } = useLang();
  const { backend, info } = useApp();
  const host = info.hostConfig === true;
  const state = useLoad(() => backend.certificates(), [backend]);
  if (state.error) return <Panel title={t("证书", "Certificates")}><Unavailable error={state.error} what={t("证书信息", "certificates")} retry={state.reload} /></Panel>;
  return (
    <Panel title={<>{t("证书", "Certificates")} {state.data && <span className="faint set-count">{t(`（${state.data.items.length} 张）`, `(${state.data.items.length})`)}</span>}</>}
      sub={state.data ? <>{t(`提醒按告警设置：提前 ${state.data.warnDays} 天警告、${state.data.criticalDays} 天严重`, `Reminders follow the alert settings: warning ${state.data.warnDays} days ahead, critical at ${state.data.criticalDays}`)} · <a href={href.settings("alerting")}>{t("告警通知", "Alert notifications")}</a></> : undefined}
      flush>
      <Async state={state}>
        {(d) => d.items.length === 0 ? <Empty>{host ? t("没有在用的证书。在「站点与路由」给 HTTPS 监听器选了证书后，它会出现在这里。", "No certificates in use. One appears here once an HTTPS listener has it under Sites and routes.") : t("没有在用的证书。网关的 HTTPS 监听引用 TLS Secret 后，它会出现在这里。", "No certificates in use. A TLS Secret appears here once a Gateway's HTTPS listener refers to it.")}</Empty> : (
          <>
            {d.stale && <p className="set-note bad">{t(`证书列表没能重新读取，下面是 ${measuredAgo(d.measured, t) ?? "之前"} 的结果，可能已过时。`, `The certificates could not be read again; below is what was read ${measuredAgo(d.measured, t) ?? "before"}, and may be out of date.`)}</p>}
            {!d.stale && d.measured && <p className="faint set-note">{measuredAgo(d.measured, t)}</p>}
            {d.truncated && <p className="faint set-note">{t(`证书较多，只列出了前 ${d.items.length} 张（最需要处理的在前）。`, `There are more; only the first ${d.items.length} are listed, the most urgent first.`)}</p>}
            <Table rowKey={(c: CertificateUse) => c.file ? `file:${c.file}` : `${c.namespace}/${c.name}`} data={d.items} pagination={d.items.length > 50 ? { pageSize: 50, size: "small" } : false} border={false} scroll={{ x: 820 }} columns={[
              { title: t("证书", "Certificate"), render: (_, c: CertificateUse) => <span className="set-name"><span className="mono">{certName(c, t)}</span>{c.platform && !c.file && !host && <Badge tone="info" icon={null}>{t("平台", "Platform")}</Badge>}</span> },
              { title: t("使用它的网关", "Gateways"), width: 150, render: (_, c: CertificateUse) => c.file ? <span className="faint">{t("控制面自身", "The control plane")}</span> : <><Names items={c.gateways ?? []} link />{(c.gatewaysTotal ?? 0) > (c.gateways?.length ?? 0) && <span className="faint">{t(` 等共 ${c.gatewaysTotal} 个`, ` ${c.gatewaysTotal} in all`)}</span>}</> },
              { title: t("域名", "Names"), render: (_, c: CertificateUse) => <Names items={c.dnsNames ?? []} /> },
              { title: t("到期时间", "Expires"), render: (_, c: CertificateUse) => c.notAfter ? <Tooltip content={exact(c.notAfter)}><span className="num nowrap">{dateOf(c.notAfter)}</span></Tooltip> : <span className="faint">—</span> },
              { title: t("剩余", "Left"), render: (_, c: CertificateUse) => <span className="num nowrap">{daysText(c.daysLeft, c.state, t)}</span> },
              { title: t("状态", "State"), width: 90, render: (_, c: CertificateUse) => <CertState c={c} /> },
            ]} />
          </>
        )}
      </Async>
    </Panel>
  );
}

export function CertState({ c }: { c: Pick<CertificateUse, "state"> }) {
  const { t } = useLang();
  const { info } = useApp();
  const l = certStateLabel(c.state, t, info.hostConfig === true);
  return <Badge tone={l.tone} icon={l.tone === "good" ? "check" : l.tone === "muted" ? null : "alert"}>{l.text}</Badge>;
}

// A few names, the rest on hover. Gateways are namespace/name and link to their page.
function Names({ items, link }: { items: string[]; link?: boolean }) {
  // A host has one gateway namespace, "file": the name alone says it.
  const host = useApp().info.hostConfig === true;
  const label = (n: string) => (host && n.startsWith("file/") ? n.slice(5) : n);
  const { shown, rest } = firstNames(items);
  if (shown.length === 0) return <span className="faint">—</span>;
  return (
    <span className="set-chips">
      {shown.map((n) => {
        const i = n.indexOf("/");
        return link && i > 0 ? <a key={n} className="set-chip mono" href={href.gateway(n.slice(0, i), n.slice(i + 1))}>{label(n)}</a> : <span key={n} className="set-chip mono">{label(n)}</span>;
      })}
      {rest > 0 && <Tooltip content={items.slice(shown.length).map(label).join(", ")}><span className="set-chip more">+{rest}</span></Tooltip>}
    </span>
  );
}
