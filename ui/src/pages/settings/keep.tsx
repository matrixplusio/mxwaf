import { Button, Table, Tooltip } from "@arco-design/web-react";
import type { ReactNode } from "react";
import type { ApiError } from "../../api/backend.ts";
import type { AuditRetention, CertificateUse, EventRetention, TrafficRetention } from "../../api/types.ts";
import type { IconName } from "../../components/icons.tsx";
import { Async, Badge, Empty, KpiIcon, LoadError, Panel } from "../../components/ui.tsx";
import { useApp, useLoad } from "../../lib/app.tsx";
import { certName, certStateLabel, dateOf, daysText, firstNames } from "../../lib/certs.ts";
import { useLang } from "../../lib/i18n.tsx";
import { href } from "../../lib/route.ts";
import { exact, When } from "./parts.tsx";
import { auditClassBound, auditClassName, bytes, duration, measuredAgo, passesStopPercent, rowsText, usage, type Usage } from "./retention.ts";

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
  const { backend } = useApp();
  const state = useLoad(() => backend.retention(), [backend]);
  if (state.error) return <Panel title={t("数据保留", "Retention")}><Unavailable error={state.error} what={t("数据保留信息", "retention")} retry={state.reload} /></Panel>;
  return (
    <Panel title={t("数据保留", "Retention")} sub={t("只读：保留多久、最多占多少，由安装参数决定", "Read-only: how long and how much is kept is set at installation")}>
      <Async state={state}>
        {(d) => (
          <div className="set-outputs">
            <EventsCard events={d.events} problem={d.eventsProblem} />
            <TrafficCard events={d.events} problem={d.eventsProblem} />
            <AuditCard audit={d.audit} />
          </div>
        )}
      </Async>
    </Panel>
  );
}

function Card({ icon, name, badge, children, how }: { icon: IconName; name: string; badge?: ReactNode; children: ReactNode; how?: ReactNode }) {
  return (
    <div className="set-output">
      <div className="set-output-h">
        <span className="set-name"><KpiIcon name={icon} tone="brand" /><b>{name}</b></span>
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

function EventsCard({ events, problem }: { events?: EventRetention; problem?: string }) {
  const { t } = useLang();
  const how = <How keys={[{ key: "eventStore.retention" }, { key: "eventStore.maxBytes", note: t("（0 为不设上限）", "(0 for no limit)") }]} />;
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
      <Bar label={t("占用", "Used")} u={usage(events.bytes, events.maxBytes, bytes, t, events.full)} measured={measured(events.measured, t)} />
      {events.full && events.passesStopped && <span className="faint">{t(`超过 ${stopAt}% 时已停写放行事件。`, `Passes stopped being written past ${stopAt}%.`)}</span>}
    </Card>
  );
}

function TrafficCard({ events, problem }: { events?: EventRetention; problem?: string }) {
  const { t } = useLang();
  const how = <How keys={[{ key: "eventStore.traffic.minuteRetention" }, { key: "eventStore.traffic.hourRetention" }, { key: "eventStore.traffic.maxBytes" }]} />;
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

function AuditCard({ audit }: { audit?: AuditRetention }) {
  const { t } = useLang();
  const bounds = (audit?.classes ?? []).map((c) => auditClassBound(c.class)).filter((b) => b !== undefined);
  const list = bounds.length ? bounds : ["normal", "refused", "signin"].map((c) => auditClassBound(c)!);
  const how = <How keys={[{ key: "controlplane.api.ui.auditRetention" }, ...list.map((b) => ({ key: b.flag, note: t(`（控制面参数，Helm 用 ${b.helm}）`, `(control plane flag; in Helm, ${b.helm})`) }))]} />;
  if (!audit) {
    return (
      <Card icon="book" name={t("审计日志", "Audit log")} badge={<Badge tone="muted" icon={null}>{t("不可用", "Unavailable")}</Badge>} how={how}>
        <span className="faint">{t("没有可显示的审计用量：未开启账号库（审计记录只写在控制面的标准输出里），或你没有读审计日志的权限。", "No audit usage to show: there is no account database (audit records go to the control plane's standard output only), or you may not read the audit log.")}</span>
      </Card>
    );
  }
  return (
    <Card icon="book" name={t("审计日志", "Audit log")} how={how} badge={audit.problem ? <Badge tone="warn" icon="alert">{t("用量未知", "Usage unknown")}</Badge> : undefined}>
      <div className="set-output-n">
        <Keep label={t("保留", "Kept for")} seconds={audit.retentionSeconds} />
      </div>
      {audit.problem && <span className="faint">{audit.problem === "not-reached" ? t("还没连上账号库，各类条数未知。", "The account database is not reached yet; counts are unknown.") : t("读不出账号库里的条数。", "The counts cannot be read from the account database.")}</span>}
      {audit.classes.map((c) => (
        <div key={c.class}>
          <Bar label={auditClassName(c.class, t)} u={usage(audit.problem ? null : c.rows, c.limit, rowsText, t)} />
          {c.oldest && <span className="faint">{t("最早一条", "Oldest")} <When iso={c.oldest} /></span>}
        </div>
      ))}
      <span className="faint">{t("三类各自裁剪：超过条数上限时删本类最旧的。", "Each class is trimmed on its own: past its bound, its oldest are deleted.")}</span>
    </Card>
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
  const { backend } = useApp();
  const state = useLoad(() => backend.certificates(), [backend]);
  if (state.error) return <Panel title={t("证书", "Certificates")}><Unavailable error={state.error} what={t("证书信息", "certificates")} retry={state.reload} /></Panel>;
  return (
    <Panel title={<>{t("证书", "Certificates")} {state.data && <span className="faint set-count">{t(`（${state.data.items.length} 张）`, `(${state.data.items.length})`)}</span>}</>}
      sub={state.data ? <>{t(`提醒按告警设置：提前 ${state.data.warnDays} 天警告、${state.data.criticalDays} 天严重`, `Reminders follow the alert settings: warning ${state.data.warnDays} days ahead, critical at ${state.data.criticalDays}`)} · <a href={href.settings("alerting")}>{t("告警通知", "Alert notifications")}</a></> : undefined}
      flush>
      <Async state={state}>
        {(d) => d.items.length === 0 ? <Empty>{t("没有在用的证书。网关的 HTTPS 监听引用 TLS Secret 后，它会出现在这里。", "No certificates in use. A TLS Secret appears here once a Gateway's HTTPS listener refers to it.")}</Empty> : (
          <>
            {d.stale && <p className="set-note bad">{t(`证书列表没能重新读取，下面是 ${measuredAgo(d.measured, t) ?? "之前"} 的结果，可能已过时。`, `The certificates could not be read again; below is what was read ${measuredAgo(d.measured, t) ?? "before"}, and may be out of date.`)}</p>}
            {!d.stale && d.measured && <p className="faint set-note">{measuredAgo(d.measured, t)}</p>}
            {d.truncated && <p className="faint set-note">{t(`证书较多，只列出了前 ${d.items.length} 张（最需要处理的在前）。`, `There are more; only the first ${d.items.length} are listed, the most urgent first.`)}</p>}
            <Table rowKey={(c: CertificateUse) => c.file ? `file:${c.file}` : `${c.namespace}/${c.name}`} data={d.items} pagination={d.items.length > 50 ? { pageSize: 50, size: "small" } : false} border={false} columns={[
              { title: t("证书", "Certificate"), render: (_, c: CertificateUse) => <span className="set-name"><span className="mono">{certName(c, t)}</span>{c.platform && !c.file && <Badge tone="info" icon={null}>{t("平台", "Platform")}</Badge>}</span> },
              { title: t("使用它的网关", "Gateways"), render: (_, c: CertificateUse) => c.file ? <span className="faint">{t("控制面自身", "The control plane")}</span> : <><Names items={c.gateways ?? []} link />{(c.gatewaysTotal ?? 0) > (c.gateways?.length ?? 0) && <span className="faint">{t(` 等共 ${c.gatewaysTotal} 个`, ` ${c.gatewaysTotal} in all`)}</span>}</> },
              { title: t("域名", "Names"), render: (_, c: CertificateUse) => <Names items={c.dnsNames ?? []} /> },
              { title: t("到期时间", "Expires"), render: (_, c: CertificateUse) => c.notAfter ? <Tooltip content={exact(c.notAfter)}><span className="num">{dateOf(c.notAfter)}</span></Tooltip> : <span className="faint">—</span> },
              { title: t("剩余", "Left"), render: (_, c: CertificateUse) => <span className="num">{daysText(c.daysLeft, c.state, t)}</span> },
              { title: t("状态", "State"), render: (_, c: CertificateUse) => <CertState c={c} /> },
            ]} />
          </>
        )}
      </Async>
    </Panel>
  );
}

export function CertState({ c }: { c: Pick<CertificateUse, "state"> }) {
  const { t } = useLang();
  const l = certStateLabel(c.state, t);
  return <Badge tone={l.tone} icon={l.tone === "good" ? "check" : l.tone === "muted" ? null : "alert"}>{l.text}</Badge>;
}

// A few names, the rest on hover. Gateways are namespace/name and link to their page.
function Names({ items, link }: { items: string[]; link?: boolean }) {
  const { shown, rest } = firstNames(items);
  if (shown.length === 0) return <span className="faint">—</span>;
  return (
    <span className="set-chips">
      {shown.map((n) => {
        const i = n.indexOf("/");
        return link && i > 0 ? <a key={n} className="set-chip mono" href={href.gateway(n.slice(0, i), n.slice(i + 1))}>{n}</a> : <span key={n} className="set-chip mono">{n}</span>;
      })}
      {rest > 0 && <Tooltip content={items.slice(shown.length).join(", ")}><span className="set-chip more">+{rest}</span></Tooltip>}
    </span>
  );
}
