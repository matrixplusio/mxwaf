import { Alert, Button, Checkbox, Input, InputNumber, Message, Modal, Popconfirm, Select, Switch, Table, Tooltip } from "@arco-design/web-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import type { AlertCategory, AlertChannel, AlertChannelType, AlertDelivery, AlertRules, AlertingView, AlertTestResult } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { Async, Badge, Drawer, Empty, LoadError, Panel, Tip } from "../../components/ui.tsx";
import { asApiError, isGlobalAdmin, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import {
  CATEGORIES,
  MAX_CHANNELS,
  MAX_NAME,
  MAX_RECIPIENTS,
  channelProblems,
  channelWarnings,
  cleanSettings,
  draftsOf,
  parseAllowed,
  recipientLines,
  secretChanges,
  secretFields,
  secretKey,
  secretProblem,
  settingsProblems,
  type AllowedHost,
  type DraftChannel,
  type SecretField,
} from "./alerts.ts";
import { Chips, When } from "./parts.tsx";

// Alert notifications (controlplane/alerting): where the control plane's leader sends alerts,
// and the conditions it looks at. Global administrator accounts write; secrets are write-only.

type T = (zh: string, en: string) => string;

const EMPTY_RULES: AlertRules = { attack: {}, gateway: {}, certificate: {}, events: {} };

function typeName(type: string, t: T): string {
  return type === "webhook" ? "Webhook" : type === "feishu" ? t("飞书", "Feishu") : type === "wecom" ? t("企业微信", "WeCom") : type === "email" ? t("邮件", "Email") : type === "dingtalk" ? t("钉钉", "DingTalk") : type;
}

function categoryName(c: string, t: T): string {
  return c === "gateway" ? t("网关异常", "Gateway trouble") : c === "certificate" ? t("证书将到期", "Certificates expiring") : c === "events" ? t("事件丢失", "Events lost") : c === "attack" ? t("攻击突增", "Attack surge") : c === "test" ? t("测试", "Test") : c;
}

function severityName(s: string | undefined, t: T): string {
  return s === "critical" ? t("仅严重", "Critical only") : s === "warning" ? t("警告及以上", "Warning and up") : t("全部（警告与严重）", "All (warning and critical)");
}

function fieldName(f: SecretField, type: AlertChannelType, t: T): string {
  return f === "url" ? (type === "webhook" ? t("Webhook 地址", "Webhook URL") : t("机器人 Webhook 地址", "Robot webhook URL")) : f === "signingKey" ? (type === "feishu" ? t("签名校验密钥", "Signing secret") : t("签名密钥", "Signing key")) : t("SMTP 口令", "SMTP password");
}

function fieldHelp(f: SecretField, type: AlertChannelType, t: T): string {
  if (f === "url") {
    return type === "wecom"
      ? t("企业微信群机器人的 Webhook 地址。地址里的 key 就是凭据，按密钥保管。", "The WeCom group robot's webhook URL. The key in it is the credential: keep it as a secret.")
      : type === "feishu"
        ? t("飞书群自定义机器人的 Webhook 地址。", "The Feishu custom robot's webhook URL.")
        : t("接收告警的 https 地址，以 JSON POST 发送。", "The https address alerts are POSTed to as JSON.");
  }
  if (f === "signingKey") {
    return type === "feishu"
      ? t("可选：机器人「安全设置 · 签名校验」里的密钥；机器人开了签名校验就必须填。", "Optional: the secret of the robot's signature check; required when the robot has it on.")
      : t("可选：设置后每个请求带 X-Mxwaf-Timestamp（Unix 秒）与 X-Mxwaf-Signature: v1=<hex>，即用此密钥对「时间戳.请求体」做的 HMAC-SHA256，接收端据此确认消息来自 MXWAF。", "Optional: each request then carries X-Mxwaf-Timestamp (Unix seconds) and X-Mxwaf-Signature: v1=<hex>, the HMAC-SHA256 of \"timestamp.body\" under this key, so the receiver can tell it came from MXWAF.");
  }
  return t("SMTP 登录口令；服务器不要求登录时不用填。", "The SMTP sign-in password; leave it unset when the server needs no sign-in.");
}

// The installation's state, as the view says it.
function Status({ view, writable, host }: { view: AlertingView; writable: boolean; host: boolean }) {
  const { t } = useLang();
  // Where the installation's own settings live: Helm values in a cluster,
  // /etc/sysconfig/mxwaf on a host.
  const sw = host ? "MXWAF_ALERTING" : "alerting.enabled";
  const unavailable = view.unavailable.filter((c) => c === "attack" || c === "events");
  return (
    <Panel sub={writable ? undefined : t("只读", "Read only")} title={<>{t("告警通知", "Alert notifications")}<Tip>
      {host ? t("控制面观察网关、证书、事件与攻击，发到下面的渠道。", "The control plane watches gateways, certificates, events and attacks, and tells the channels below.") : t("控制面主副本观察网关、证书、事件与攻击，发到下面的渠道。", "The control plane's leader watches gateways, certificates, events and attacks, and tells the channels below.")}{"\n"}
      {host ? t("渠道、规则、地址、密钥与口令都在本机设置里，只有控制面能读；每次修改记审计日志。", "Channels, rules, URLs, keys and passwords are kept in this host's settings, readable by the control plane alone. Every change is in the audit log.") : t(`设置在 ConfigMap ${view.configMap}，地址、密钥与口令在 Secret ${view.secret}；每次修改记审计日志。另一种告警方式是 chart 自带的 Prometheus 规则加 Alertmanager，两种都打开时同一件事会收到两遍，一般只用一种。`, `Settings in the ConfigMap ${view.configMap}; URLs, keys and passwords in the Secret ${view.secret}. Every change is in the audit log. The other way to be alerted is the chart's Prometheus rules with Alertmanager; with both on, the same thing is told twice, so use one.`)}
    </Tip></>}>
      <div className="set-form">
        {!view.enabled && <Alert type="warning" content={t(`安装开关 ${sw} 关着：不会发出任何告警（测试消息也不会）。设置仍可先在这里准备好，打开开关后生效。`, `The installation's switch ${sw} is off: no alert is sent, nor a test. Settings can still be prepared here and take effect once it is on.`)} />}
        {!host && view.problem === "missing" && <Alert type="warning" content={t(`保存告警设置的 ConfigMap ${view.configMap} 或 Secret ${view.secret} 不存在，保存会失败。重新运行 helm upgrade 会建回它们。`, `The ConfigMap ${view.configMap} or the Secret ${view.secret} that keeps the settings is gone, so a save fails. Running helm upgrade again makes them.`)} />}
        {view.unreadable && <Alert type="warning" content={host ? t("本机的告警设置被直接改成了读不了的内容，这里按空设置显示、不会按它发送。在这里保存一次会替换成可用的内容。", "This host's alert settings were changed into what cannot be read: shown empty here and not sent by. Saving here once replaces it.") : t(`ConfigMap ${view.configMap} 里的告警设置被直接改成了读不了的内容，这里按空设置显示、不会按它发送。在这里保存一次会替换成可用的内容。`, `The alerting settings in the ConfigMap ${view.configMap} were written past the API with what cannot be read: shown empty here and not sent by. Saving here once replaces them.`)} />}
        <dl className="kv set-kv al-kv">
          <dt>{t("安装开关", "Switch")}</dt>
          <dd>{view.enabled ? <Badge tone="good">{t(`已打开（${sw}）`, `On (${sw})`)}</Badge> : <Badge tone="muted" icon="minus">{t(`关闭（${sw}）`, `Off (${sw})`)}</Badge>}</dd>
          <dt>{t("允许的目的地", "Allowed")}<Tip>{host ? t("告警只能发到这些主机与端口，地址在连接时再查一次，不能指向本机与未放行的内网。", "Alerts can go only to these hosts and ports; the address is checked again as it is connected to, and may not be this host or a private network not allowed.") : t("告警只能发到这些主机与端口，地址在连接时再查一次，不能指向集群内网。", "Alerts can go only to these hosts and ports; the address is checked again as it is connected to, and may not be the cluster's own.")}</Tip></dt>
          <dd>
            {view.allowedHosts.length > 0 ? (
              <span className="al-hosts"><Chips items={view.allowedHosts} max={6} /></span>
            ) : (
              <span><Badge tone="warn" icon="alert">{t("没有", "None")}</Badge> <span className="faint set-help">{host ? t("主机没有配允许的目的地，任何告警都发不出去。请在 /etc/sysconfig/mxwaf 的 MXWAF_ALERTING_HOSTS 里列出要用的主机，再重启 mxwaf-controlplane。", "The host allows no destination, so no alert can be sent. List the hosts to use in MXWAF_ALERTING_HOSTS in /etc/sysconfig/mxwaf, then restart mxwaf-controlplane.") : t("安装没有配允许的目的地，任何告警都发不出去。请在 Helm 的 alerting.allowedHosts 里列出要用的主机。", "The installation allows no destination, so no alert can be sent. List the hosts to use under alerting.allowedHosts in Helm.")}</span></span>
            )}
          </dd>
          {unavailable.length > 0 && (
            <>
              <dt>{t("不可用", "Unavailable")}<Tip>{host ? t("这两类要读事件存储，这台主机没有事件存储。", "These two read the event store, and this host has none.") : t("这两类要读事件存储，这个安装没有配事件存储（eventStore.enabled）。", "These two read the event store, and this installation has none (eventStore.enabled).")}</Tip></dt>
              <dd><span className="set-chips">{unavailable.map((c) => <Badge key={c} tone="warn" icon={null}>{categoryName(c, t)}</Badge>)}</span></dd>
            </>
          )}
        </dl>
      </div>
    </Panel>
  );
}

// One secret field: whether it is set, the redacted URL, an input to replace and a way to clear.
// Nothing is ever filled in from the server: it has no way to give a value back.
function SecretInput({ d, field, view, disabled, onChange }: { d: DraftChannel; field: SecretField; view: AlertingView; disabled: boolean; onChange: (v: string | undefined) => void }) {
  const { t } = useLang();
  const fresh = !d.origin || d.origin.type !== d.channel.type;
  const stored = fresh ? undefined : view.secrets[secretKey(d.channel.id, field)];
  const typed = d.secrets[field];
  const state = typed === "" ? <Badge tone="warn" icon={null}>{t("保存后清除", "Cleared on save")}</Badge>
    : typed !== undefined ? <Badge tone="info" icon={null}>{stored?.set ? t("保存后替换", "Replaced on save") : t("保存后设置", "Set on save")}</Badge>
    : stored?.set ? <Badge tone="good">{t("已设置", "Set")}</Badge>
    : <Badge tone="muted" icon={null}>{t("未设置", "Not set")}</Badge>;
  const url = field === "url" && !fresh ? view.urls[d.channel.id] : undefined;
  return (
    <div className="set-f">
      <span className="al-sec-h">
        {fieldName(field, d.channel.type, t)}<Tip>{fieldHelp(field, d.channel.type, t)}</Tip> {state}
        {stored?.set && stored.updated && typed === undefined && <span className="faint set-help">{t("更新于", "Updated")} <When iso={stored.updated} /></span>}
      </span>
      {url && typed === undefined && <span className="mono dim al-url">{url}</span>}
      <span className="al-sec-row">
        <Input.Password disabled={disabled} value={typed ?? ""} autoComplete="new-password" placeholder={stored?.set ? t("输入新值以替换；留空保持不变", "Type a new value to replace it; empty keeps it") : t("输入值", "Type the value")}
          onChange={(v) => onChange(v === "" ? undefined : v)} />
        {stored?.set && typed === undefined && <Button size="small" disabled={disabled} onClick={() => onChange("")}>{t("清除", "Clear")}</Button>}
        {typed !== undefined && <Button size="small" type="text" disabled={disabled} onClick={() => onChange(undefined)}>{t("撤销", "Undo")}</Button>}
      </span>
    </div>
  );
}

const NEW_EMAIL = { host: "", port: 465, from: "", to: [] as string[] };

function ChannelEditor({ initial, others, view, allowed, writable, onClose, onDone }: {
  initial: DraftChannel; others: string[]; view: AlertingView; allowed: AllowedHost[]; writable: boolean;
  onClose: () => void; onDone: (d: DraftChannel) => void;
}) {
  const { t } = useLang();
  const [d, setD] = useState<DraftChannel>(() => structuredClone(initial));
  const [toText, setToText] = useState((initial.channel.email?.to ?? []).join("\n"));
  const c = d.channel;
  const set = (patch: Partial<AlertChannel>) => setD((x) => ({ ...x, channel: { ...x.channel, ...patch } }));
  const setEmail = (patch: Partial<NonNullable<AlertChannel["email"]>>) => setD((x) => ({ ...x, channel: { ...x.channel, email: { ...(x.channel.email ?? NEW_EMAIL), ...patch } } }));
  const setType = (type: AlertChannelType) => setD((x) => {
    const next: AlertChannel = { ...x.channel, type };
    if (type === "email") next.email = x.channel.email ?? structuredClone(NEW_EMAIL);
    else delete next.email;
    // The fields differ by type; what was typed for the old one does not carry over.
    return { ...x, channel: next, secrets: {} };
  });
  const setSecret = (f: SecretField, v: string | undefined) => setD((x) => {
    const secrets = { ...x.secrets };
    if (v === undefined) delete secrets[f];
    else secrets[f] = v;
    return { ...x, secrets };
  });
  const fields = secretFields(c.type);
  const problems = [
    ...channelProblems(c, others, t),
    ...fields.flatMap((f) => {
      const p = secretProblem(f, d.secrets[f] ?? "", allowed, t);
      return p ? [`${fieldName(f, c.type, t)}${t("：", ": ")}${p}`] : [];
    }),
  ];
  const warnings = channelWarnings(d, view, allowed, t);
  // A new channel is checked when it is first offered, not while it is still empty; an
  // existing one from the start.
  const [tried, setTried] = useState(Boolean(d.origin));
  const typeOptions = [
    ...view.types.filter((x): x is AlertChannelType => x === "webhook" || x === "feishu" || x === "wecom" || x === "email").map((x) => ({ value: x, label: typeName(x, t) })),
    {
      value: "dingtalk",
      disabled: true,
      label: (
        <Tooltip content={t("钉钉机器人的加签算法还没对照它的官方文档核对，核对完再开放；现在可以先经自己的中转用 Webhook。", "DingTalk's signing is still to be checked against its documentation; meanwhile, use a webhook through your own relay.")}>
          <span>{t("钉钉 · 未实现", "DingTalk · not yet")}</span>
        </Tooltip>
      ),
    },
  ];
  return (
    <Drawer
      width={560}
      title={d.origin ? t(`编辑渠道 ${d.origin.id}`, `Edit channel ${d.origin.id}`) : t("添加渠道", "Add a channel")}
      onClose={onClose}
      footer={
        <div className="al-drawer-f">
          <Button onClick={onClose}>{t("取消", "Cancel")}</Button>
          {writable && <Button type="primary" disabled={tried && problems.length > 0} onClick={() => { setTried(true); if (problems.length === 0) onDone(d); }}>{t("确定（保存页面后生效）", "Done (takes effect on save)")}</Button>}
        </div>
      }
    >
      <div className="set-form">
        <div className="set-f"><span>{t("类型", "Type")}</span>
          <Select disabled={!writable} value={c.type} onChange={(v: AlertChannelType) => setType(v)} options={typeOptions} />
          {d.origin && c.type !== d.origin.type && <span className="faint set-help">{t("换了类型：原来的地址与密钥保存时清掉，要重新填。", "The type changed: the old URL and keys are cleared on save; fill them again.")}</span>}
        </div>
        <label className="set-f"><span>{t("标识", "ID")}<Tip>{d.origin ? t("保存后不能改：密钥与历史按它记。要换就删掉再加一个。", "Fixed once saved: secrets and history go by it. Delete and add another to change it.") : t("1–32 个小写字母、数字，中间可有连字符；密钥与历史按它记，保存后不能改。", "1 to 32 lower-case letters, digits and inner hyphens; secrets and history go by it, fixed once saved.")}</Tip></span>
          <Input disabled={!writable || Boolean(d.origin)} value={c.id} maxLength={32} placeholder="ops" onChange={(v) => set({ id: v.trim() })} />
        </label>
        <label className="set-f"><span>{t("名称", "Name")}</span>
          <Input disabled={!writable} value={c.name ?? ""} maxLength={MAX_NAME} showWordLimit placeholder={t("可选，如「运维值班群」", "Optional, as “Ops on call”")} onChange={(v) => set({ name: v })} />
        </label>
        <label className="set-check"><Switch size="small" disabled={!writable} checked={c.enabled} onChange={(v) => set({ enabled: v })} />{t("启用", "Enabled")}</label>
        <div className="set-f"><span>{t("类别", "Categories")}<Tip>{t("都不选就是全部类别。", "None ticked sends every category.")}</Tip></span>
          <Checkbox.Group disabled={!writable} value={c.categories ?? []} onChange={(v: AlertCategory[]) => set({ categories: v })} options={CATEGORIES.map((x) => ({ value: x, label: categoryName(x, t) }))} />
        </div>
        <div className="set-f"><span>{t("最低级别", "Minimum severity")}</span>
          <Select disabled={!writable} value={c.minSeverity ?? ""} onChange={(v: AlertChannel["minSeverity"]) => set({ minSeverity: v })} options={["", "warning", "critical"].map((x) => ({ value: x, label: severityName(x, t) }))} />
        </div>
        {c.type === "email" && (
          <>
            <div className="al-two">
              <label className="set-f"><span>{t("SMTP 服务器", "SMTP server")}<Tip>{t("服务器与端口也要在允许的目的地里；不接受不加密的连接。", "The server and port must be allowed destinations too; unencrypted connections are refused.")}</Tip></span>
                <Input disabled={!writable} value={c.email?.host ?? ""} placeholder="smtp.example.com" onChange={(v) => setEmail({ host: v.trim() })} />
              </label>
              <div className="set-f"><span>{t("端口", "Port")}</span>
                <Select disabled={!writable} value={c.email?.port ?? 465} onChange={(v: number) => setEmail({ port: v })} options={[{ value: 465, label: t("465 · TLS", "465 · TLS") }, { value: 587, label: t("587 · STARTTLS（必须）", "587 · STARTTLS (required)") }]} />
              </div>
            </div>
            <label className="set-f"><span>{t("用户名", "User name")}</span>
              <Input disabled={!writable} value={c.email?.username ?? ""} placeholder={t("可选", "Optional")} onChange={(v) => setEmail({ username: v })} />
            </label>
            <label className="set-f"><span>{t("发件人", "From")}</span>
              <Input disabled={!writable} value={c.email?.from ?? ""} placeholder="alerts@example.com" onChange={(v) => setEmail({ from: v.trim() })} />
            </label>
            <label className="set-f"><span>{t("收件人", "To")}<Tip>{t(`每行一个地址，写成 user@domain，不带名字、逗号或尖括号；至多 ${MAX_RECIPIENTS} 个。`, `One address a line, as user@domain, with no name, comma or angle brackets; at most ${MAX_RECIPIENTS}.`)}</Tip></span>
              <Input.TextArea disabled={!writable} value={toText} rows={3} placeholder={"sec@example.com\noncall@example.com"} onChange={(v) => { setToText(v); setEmail({ to: recipientLines(v) }); }} />
            </label>
          </>
        )}
        {fields.map((f) => <SecretInput key={`${c.type}-${f}`} d={d} field={f} view={view} disabled={!writable} onChange={(v) => setSecret(f, v)} />)}
        {tried && warnings.length > 0 && <Alert type="warning" content={<ul className="set-problems">{warnings.map((w) => <li key={w}>{w}</li>)}</ul>} />}
        {tried && problems.length > 0 && <Alert type="error" content={<ul className="set-problems">{problems.map((p) => <li key={p}>{p}</li>)}</ul>} />}
      </div>
    </Drawer>
  );
}

function RuleRow({ title, watches, on, disabled, onToggle, unavailable, children }: { title: string; watches: string; on: boolean; disabled: boolean; onToggle: (v: boolean) => void; unavailable?: boolean; children?: ReactNode }) {
  const { t } = useLang();
  return (
    <div className={`al-rule${on ? "" : " off"}`}>
      <div className="al-rule-h">
        <Switch size="small" disabled={disabled} checked={on} onChange={onToggle} aria-label={title} />
        <b>{title}</b><Tip>{watches}</Tip>
        {unavailable && <Badge tone="warn" icon={null}>{t("不可用：需要事件存储", "Unavailable: needs the event store")}</Badge>}
      </div>
      {children && <div className="al-rule-f">{children}</div>}
    </div>
  );
}

function Rules({ rules, defaults, unavailable, writable, host, onChange }: { rules: AlertRules; defaults: AlertRules; unavailable: AlertCategory[]; writable: boolean; host: boolean; onChange: (r: AlertRules) => void }) {
  const { t } = useLang();
  const set = <K extends keyof AlertRules>(k: K, patch: Partial<AlertRules[K]>) => onChange({ ...rules, [k]: { ...rules[k], ...patch } });
  // Empty is the default, sent as absent.
  const num = (v: number | undefined) => (v === undefined || v === null || Number.isNaN(v) ? 0 : v);
  return (
    <Panel title={<>{t("告警规则", "Rules")}<Tip>{t("各类告警看什么、何时触发；留空用默认值。", "What each category watches and when it fires; empty keeps the default.")}</Tip></>}>
      <div className="al-rules">
        <RuleRow title={t("网关异常", "Gateway trouble")} on={!rules.gateway.disabled} disabled={!writable} onToggle={(v) => set("gateway", { disabled: !v })}
          watches={host ? t("网关 2 分钟没准备好；路由 5 分钟未检查、降级或返回 503；网关拒收配置或配置生成失败。", "The gateway not ready for 2 minutes; routes uninspected, degraded or answering 503 for 5 minutes; the gateway refusing its configuration, or builds failing.") : t("网关 2 分钟未就绪（Programmed 不为 True）；路由 5 分钟未检查、降级或返回 503；代理拒收配置或配置构建失败。", "A Gateway not Programmed for 2 minutes; routes uninspected, degraded or answering 503 for 5 minutes; proxies refusing their configuration, or builds failing.")} />
        <RuleRow title={t("证书将到期", "Certificates expiring")} on={!rules.certificate.disabled} disabled={!writable} onToggle={(v) => set("certificate", { disabled: !v })}
          watches={host ? t("监听器配置的证书文件与控制面自己的证书。", "The certificate files listeners are configured with, and the control plane's own certificates.") : t("监听器引用的 TLS Secret 与控制面自己的证书。", "The TLS Secrets listeners refer to, and the control plane's own certificates.")}>
          <label className="al-num"><span>{t("提前预警（天）", "Warn (days before)")}</span>
            <InputNumber size="small" disabled={!writable} min={1} max={90} precision={0} value={rules.certificate.warnDays || undefined} placeholder={String(defaults.certificate.warnDays ?? 14)} onChange={(v) => set("certificate", { warnDays: num(v) })} />
          </label>
          <label className="al-num"><span>{t("严重（天）", "Critical (days before)")}<Tip>{t("严重天数不能大于预警天数。", "Critical days may not exceed the warning days.")}</Tip></span>
            <InputNumber size="small" disabled={!writable} min={1} max={90} precision={0} value={rules.certificate.criticalDays || undefined} placeholder={String(defaults.certificate.criticalDays ?? 3)} onChange={(v) => set("certificate", { criticalDays: num(v) })} />
          </label>
        </RuleRow>
        <RuleRow title={t("事件丢失", "Events lost")} on={!rules.events.disabled} disabled={!writable} onToggle={(v) => set("events", { disabled: !v })} unavailable={unavailable.includes("events")}
          watches={host ? t("事件存储已满、将满、中断或连不上数据库，以及网关转发事件时丢弃，持续 10 分钟。", "The event store full, nearly full, down or without its database, and the gateway dropping events it forwards, for 10 minutes.") : t("事件存储已满、将满、中断或连不上数据库，以及网关事件边车丢弃事件，持续 10 分钟。", "The event store full, nearly full, down or without its database, and gateway sidecars dropping events, for 10 minutes.")} />
        <RuleRow title={t("攻击突增", "Attack surge")} on={!rules.attack.disabled} disabled={!writable} onToggle={(v) => set("attack", { disabled: !v })} unavailable={unavailable.includes("attack")}
          watches={host ? t("最近 5 分钟的拦截数不少于「最少拦截数」，且不少于前一小时 5 分钟平均值的「倍数」倍。", "The last 5 minutes' blocks are at least the minimum, and at least the factor times the hour before's 5-minute average.") : t("最近 5 分钟的拦截数不少于「最少拦截数」，且不少于前一小时 5 分钟平均值的「倍数」倍；整个安装与各命名空间分别判断。", "The last 5 minutes' blocks are at least the minimum, and at least the factor times the hour before's 5-minute average; for the installation and for each namespace.")}>
          <label className="al-num"><span>{t("最少拦截数", "Minimum blocks")}</span>
            <InputNumber size="small" disabled={!writable} min={1} max={10_000_000} precision={0} value={rules.attack.min || undefined} placeholder={String(defaults.attack.min ?? 300)} onChange={(v) => set("attack", { min: num(v) })} />
          </label>
          <label className="al-num"><span>{t("倍数", "Factor")}</span>
            <InputNumber size="small" disabled={!writable} min={1} max={100} precision={0} value={rules.attack.factor || undefined} placeholder={String(defaults.attack.factor ?? 3)} onChange={(v) => set("attack", { factor: num(v) })} />
          </label>
        </RuleRow>
      </div>
    </Panel>
  );
}

function ResultBadge({ r }: { r: AlertDelivery["result"] }) {
  const { t } = useLang();
  return r === "sent" ? <Badge tone="good">{t("已送达", "Sent")}</Badge>
    : r === "retrying" ? <Badge tone="warn" icon="refresh">{t("重试中", "Retrying")}</Badge>
    : r === "failed" ? <Badge tone="bad" icon="alert">{t("失败", "Failed")}</Badge>
    : <Badge tone="muted" icon={null}>{t("已丢弃", "Dropped")}</Badge>;
}

function History({ tick, host }: { tick: number; host: boolean }) {
  const { t } = useLang();
  const { backend } = useApp();
  const [n, setN] = useState(0);
  const state = useLoad((() => backend.alertingHistory()), [backend, tick, n]);
  return (
    <Panel title={<>{t("发送记录", "Deliveries")}<Tip>{host ? t("在控制面的内存里，最近 200 条，重启后清空。", "In the control plane's memory, the last 200; gone at a restart.") : t("在应答这次请求的控制面副本的内存里，最近 200 条，重启后清空。", "In the memory of the control plane replica that answered, the last 200; gone at a restart.")}</Tip></>}
      actions={<Button size="small" type="text" icon={<I name="refresh" />} loading={state.loading} onClick={() => setN((x) => x + 1)}>{t("刷新", "Refresh")}</Button>} flush>
      <Async state={state}>
        {(h) => (
          <>
            {!host && !h.sending && <p className="faint set-pad">{t("应答的副本不是正在发送告警的主副本，这里可能是空的或不全；主副本的记录只在它那里。", "The replica that answered is not the leader sending alerts, so this may be empty or partial; the leader's records are only on it.")}</p>}
            {h.items.length === 0 ? <Empty kind="quiet">{t("还没有发送记录。", "Nothing sent yet.")}</Empty> : (
              <Table<AlertDelivery> rowKey={(d) => `${d.time}/${d.channel}/${d.attempt}/${d.result}`} data={h.items} pagination={h.items.length > 20 ? { pageSize: 20, size: "small" } : false} border={false} columns={[
                { title: t("时间", "Time"), width: 110, render: (_, d) => <When iso={d.time} /> },
                { title: t("渠道", "Channel"), render: (_, d) => <span className="set-name nowrap"><span className="mono">{d.channel}</span><span className="faint">{typeName(d.type, t)}</span></span> },
                { title: t("类别", "Category"), render: (_, d) => <span className="set-name nowrap">{categoryName(d.category, t)}{d.digest && <Tooltip content={t("多条告警合并成一条消息", "Several alerts in one message")}><span><Badge tone="info" icon={null}>{t("合并", "Digest")}</Badge></span></Tooltip>}</span> },
                { title: t("告警数", "Alerts"), width: 80, render: (_, d) => <span className="num">{d.test ? "—" : d.alerts}</span> },
                { title: t("结果", "Result"), width: 170, render: (_, d) => <span className="set-name nowrap"><ResultBadge r={d.result} />{d.attempt > 1 && <span className="faint nowrap">{t(`第 ${d.attempt} 次`, `try ${d.attempt}`)}</span>}</span> },
                { title: t("错误码", "Code"), width: 90, render: (_, d) => d.code ? <span className="mono">{d.code}</span> : <span className="faint">—</span> },
                { title: t("说明", "Detail"), render: (_, d) => d.detail ? <span className="al-detail" title={d.detail}>{d.detail}</span> : <span className="faint">—</span> },
              ]} />
            )}
          </>
        )}
      </Async>
    </Panel>
  );
}

export function Alerting() {
  const { t } = useLang();
  const { backend, info, account, demo } = useApp();
  const state = useLoad(() => backend.getAlerting(), [backend]);
  const [view, setView] = useState<AlertingView | null>(null);
  const [drafts, setDrafts] = useState<DraftChannel[]>([]);
  const [rules, setRules] = useState<AlertRules>(EMPTY_RULES);
  const [editing, setEditing] = useState<{ index: number | null; draft: DraftChannel } | null>(null);
  const [busy, setBusy] = useState(false);
  const [serverProblems, setServerProblems] = useState<string[]>([]);
  const [testing, setTesting] = useState<string | null>(null);
  const [tests, setTests] = useState<Record<string, AlertTestResult & { at: string }>>({});
  const [historyTick, setHistoryTick] = useState(0);

  const reset = (v: AlertingView) => {
    setView(v);
    setDrafts(draftsOf(v.settings));
    setRules(structuredClone(v.settings.rules));
    setServerProblems([]);
  };
  useEffect(() => {
    if (state.data) reset(state.data);
  }, [state.data]);

  // Writes and tests are for administrator accounts of all namespaces; the server checks again.
  // A host's file is read-only to the console, but its alerting settings are not.
  const writable = Boolean((info.writable || info.hostConfig) && isGlobalAdmin(account, demo));
  const allowed = useMemo(() => parseAllowed(view?.allowedHosts ?? []), [view]);
  const next = useMemo(() => cleanSettings({ channels: drafts.map((d) => d.channel), rules }), [drafts, rules]);
  const secrets = useMemo(() => secretChanges(drafts), [drafts]);
  const problems = useMemo(() => {
    if (!view) return [];
    const out = settingsProblems(next, view.defaults, t);
    for (const d of drafts) {
      for (const [f, v] of Object.entries(d.secrets) as [SecretField, string][]) {
        const p = secretProblem(f, v, allowed, t);
        if (p) out.push(`${d.channel.id}: ${fieldName(f, d.channel.type, t)}${t("：", ": ")}${p}`);
      }
    }
    return out;
  }, [view, next, drafts, allowed, t]);
  const dirty = view !== null && (JSON.stringify(next) !== JSON.stringify(cleanSettings(view.settings)) || Object.keys(secrets).length > 0);

  if (state.error?.status === 503) {
    return (
      <Panel title={t("告警通知", "Alert notifications")}>
        <Empty kind="quiet">
          <b>{t("这个安装没有配置告警通知", "This installation has no alert notifications configured")}</b>
          <div>{info.hostConfig
            ? t("控制面没有带 -alerting-file 启动。用安装包的 systemd 单元（重新运行 install.sh）即可。", "The control plane was started without -alerting-file. The package's systemd unit has it: run install.sh again.")
            : t("在 Helm 里设置 alerting（alerting.enabled、alerting.allowedHosts）并升级后，这里可以配置渠道与规则。也可以用 Prometheus 规则加 Alertmanager 告警。", "Set alerting in Helm (alerting.enabled, alerting.allowedHosts) and upgrade to configure channels and rules here. The Prometheus rules with Alertmanager are the other way to be alerted.")}</div>
          {state.error.message && <div className="faint mono">{state.error.message}</div>}
        </Empty>
      </Panel>
    );
  }
  if (state.error) return <Panel title={t("告警通知", "Alert notifications")}><LoadError error={state.error} /></Panel>;

  const savedIds = new Set(view?.settings.channels.map((c) => c.id) ?? []);
  const changed = (d: DraftChannel) => {
    const saved = view?.settings.channels.find((c) => c.id === d.origin?.id);
    return !saved || JSON.stringify(cleanSettings({ channels: [d.channel], rules: EMPTY_RULES })) !== JSON.stringify(cleanSettings({ channels: [saved], rules: EMPTY_RULES })) || Object.keys(d.secrets).length > 0;
  };

  const save = () => {
    if (!view) return;
    Modal.confirm({
      title: t("保存告警设置？", "Save the alert settings?"),
      content: info.hostConfig ? t("渠道与规则一起保存，控制面下一轮检查起按新设置发送；地址、密钥与口令只写不读。", "Channels and rules are saved together; the control plane sends by them from its next round. URLs, keys and passwords are write-only.") : t("渠道与规则一起保存，主副本下一轮检查起按新设置发送；地址、密钥与口令只写不读。", "Channels and rules are saved together; the leader sends by them from its next round. URLs, keys and passwords are write-only."),
      okText: t("保存", "Save"),
      cancelText: t("取消", "Cancel"),
      onOk: async () => {
        setBusy(true);
        try {
          const v = await backend.putAlerting({ settings: next, secrets, configMapVersion: view.configMapVersion, secretVersion: view.secretVersion });
          reset(v);
          Message.success(t("已保存", "Saved"));
        } catch (e) {
          const err = asApiError(e);
          if (err.status === 422) setServerProblems(err.problems.length ? err.problems : [err.message]);
          else if (err.status === 409 && /secrets were not/.test(err.message)) {
            Modal.warning({
              title: t("设置已保存，密钥没有保存", "The settings were saved, the secrets were not"),
              content: info.hostConfig ? t("保存期间告警设置文件被别人改过，地址、密钥与口令没有写进去。页面将重新读取，请再填一次这次改的密钥并保存。", "The alerting file changed meanwhile, so the URLs, keys and passwords were not written. The page reads it again: type the secrets you changed once more and save.") : t("保存期间 Secret 被别人改过，地址、密钥与口令没有写进去。页面将重新读取，请再填一次这次改的密钥并保存。", "The Secret changed meanwhile, so the URLs, keys and passwords were not written. The page reads them again: type the secrets you changed once more and save."),
            });
            state.reload();
          } else if (err.status === 409) {
            Modal.warning({
              title: t("没有保存", "Not saved"),
              content: t(`${err.message}。请重新读取后再改。`, `${err.message}. Read them again and change them once more.`),
              okText: t("重新读取", "Read again"),
              onOk: () => state.reload(),
            });
          } else if (err.status === 403) Message.error(t("只有管理全部命名空间的管理员账号能修改告警设置。", "Only an administrator account of all namespaces may change the alert settings."));
          else Message.error(err.message);
        } finally {
          setBusy(false);
        }
      },
    });
  };

  const test = async (id: string) => {
    setTesting(id);
    try {
      const r = await backend.testAlerting(id);
      setTests((x) => ({ ...x, [id]: { ...r, at: new Date().toISOString() } }));
      if (r.sent) Message.success(t(`测试消息已发到 ${id}`, `A test was sent to ${id}`));
      else Message.error(t(`测试没有送达：${r.detail ?? ""}`, `The test was not delivered: ${r.detail ?? ""}`));
    } catch (e) {
      const err = asApiError(e);
      if (err.status === 429) Message.warning(t("刚测试过这个渠道，请 10 秒后再试。", "This channel was tested moments ago; try again in 10 seconds."));
      else if (err.status === 404) Message.warning(t("这个渠道还没保存，先保存再测试。", "This channel is not saved yet; save it first."));
      else Message.error(err.message);
    } finally {
      setTesting(null);
      setHistoryTick((n) => n + 1);
    }
  };

  const others = (index: number | null) => drafts.filter((_, i) => i !== index).map((d) => d.channel.id);

  return (
    <Async state={state}>
      {() => view && (
        <>
          <Status view={view} writable={writable} host={info.hostConfig === true} />

          <Panel
            title={<>{t("通知渠道", "Channels")} <span className="faint set-count">{t(`（${drafts.length}/${MAX_CHANNELS}）`, `(${drafts.length}/${MAX_CHANNELS})`)}</span></>}
            sub={<Tip>{t("Webhook、飞书、企业微信与邮件；测试按已保存的设置发送。", "Webhook, Feishu, WeCom and email; a test sends by the saved settings.")}</Tip>}
            actions={writable && (
              <Button size="small" type="primary" icon={<I name="plus" />} disabled={drafts.length >= MAX_CHANNELS}
                onClick={() => setEditing({ index: null, draft: { channel: { id: "", type: "webhook", enabled: true, categories: [], minSeverity: "" }, secrets: {} } })}>
                {t("添加渠道", "Add a channel")}
              </Button>
            )}
            flush
          >
            {drafts.length === 0 ? (
              <Empty>{writable ? t("还没有渠道。添加一个，告警才会有去处。", "No channels yet. Add one so alerts have somewhere to go.") : t("还没有渠道。", "No channels yet.")}</Empty>
            ) : (
              <Table<DraftChannel> rowKey={(d) => d.channel.id || "(new)"} data={drafts} pagination={false} border={false} rowClassName={(d) => (d.channel.enabled ? "" : "set-off")} columns={[
                { title: t("渠道", "Channel"), render: (_, d) => (
                  <span className="set-name">
                    <span className="al-ch"><b className="nowrap">{d.channel.name || d.channel.id}</b>{d.channel.name && <span className="mono faint">{d.channel.id}</span>}</span>
                    {!d.origin ? <Badge tone="info" icon={null}>{t("新增，未保存", "New, not saved")}</Badge> : changed(d) && <Badge tone="warn" icon={null}>{t("已修改", "Changed")}</Badge>}
                  </span>
                ) },
                { title: t("类型", "Type"), width: 100, render: (_, d) => <span className="nowrap">{typeName(d.channel.type, t)}</span> },
                { title: t("状态", "State"), width: 90, render: (_, d) => d.channel.enabled ? <Badge tone="good">{t("启用", "On")}</Badge> : <Badge tone="muted" icon="minus">{t("停用", "Off")}</Badge> },
                { title: t("类别与级别", "Categories, severity"), render: (_, d) => (
                  <span className="al-cats">
                    {(d.channel.categories ?? []).length ? <Chips items={(d.channel.categories ?? []).map((c) => categoryName(c, t))} max={2} /> : <span className="dim">{t("全部类别", "All categories")}</span>}
                    <span className="faint nowrap">{severityName(d.channel.minSeverity, t)}</span>
                  </span>
                ) },
                { title: t("目的地", "Destination"), render: (_, d) => {
                  const c = d.channel;
                  if (c.type === "email") return <span className="mono dim set-ell">{c.email ? `${c.email.host}:${c.email.port} → ${c.email.to.length}` : "—"}</span>;
                  const fresh = !d.origin || d.origin.type !== c.type;
                  const url = d.secrets.url !== undefined ? (d.secrets.url ? (fresh ? t("保存后设置", "Set on save") : t("保存后替换", "Replaced on save")) : t("保存后清除", "Cleared on save")) : fresh ? undefined : view.urls[c.id];
                  return url ? <span className="mono dim set-ell">{url}</span> : <Badge tone="warn" icon="alert">{t("未设置地址", "No URL")}</Badge>;
                } },
                { title: t("测试", "Test"), width: 150, render: (_, d) => {
                  const id = d.origin?.id;
                  const saved = id !== undefined && savedIds.has(id);
                  const last = id ? tests[id] : undefined;
                  return (
                    <span className="set-name">
                      <Tooltip content={!writable ? t("只有全局管理员账号能发送测试", "Only a global administrator account may send a test") : !saved ? t("先保存再测试", "Save it first") : changed(d) ? t("有未保存的修改：测试按已保存的设置发送", "Unsaved changes: the test sends by the saved settings") : t("现在发一条测试消息", "Send a test message now")}>
                        <span><Button size="mini" disabled={!writable || !saved || !view.enabled} loading={testing === id} onClick={() => id && test(id)}>{t("发送测试", "Send test")}</Button></span>
                      </Tooltip>
                      {last && (last.sent ? <Badge tone="good">{t("已送达", "Sent")}</Badge> : <Tooltip content={last.detail}><span><Badge tone="bad" icon="alert">{t("失败", "Failed")}</Badge></span></Tooltip>)}
                    </span>
                  );
                } },
                { title: "", width: 120, align: "right", render: (_, d, i) => (
                  <span className="set-actions">
                    <Button size="mini" type="text" onClick={() => setEditing({ index: i, draft: d })}>{writable ? t("编辑", "Edit") : t("查看", "View")}</Button>
                    {writable && (
                      <Popconfirm title={t(`删除渠道 ${d.channel.id || ""}？`, `Delete the channel ${d.channel.id || ""}?`)} content={t("保存后生效，它的地址与密钥一并删掉。", "Takes effect on save; its URL and keys go with it.")} okButtonProps={{ status: "danger" }}
                        onOk={() => setDrafts((x) => x.filter((_, j) => j !== i))}>
                        <Button size="mini" type="text" status="danger">{t("删除", "Delete")}</Button>
                      </Popconfirm>
                    )}
                  </span>
                ) },
              ]} />
            )}
            {!view.enabled && drafts.length > 0 && <p className="faint set-pad">{t("安装开关关着，测试也发不出去。", "With the installation's switch off, tests are not sent either.")}</p>}
          </Panel>

          <Rules rules={rules} defaults={view.defaults} unavailable={view.unavailable} writable={writable} host={info.hostConfig === true} onChange={setRules} />

          {writable && (dirty || serverProblems.length > 0) && (
            <div className="panel al-save" role="region" aria-label={t("保存", "Save")}>
              <div className="al-save-t">
                <b>{t("有未保存的修改", "Unsaved changes")}</b>
                <span className="faint">{t("渠道与规则一起保存。", "Channels and rules are saved together.")}</span>
                {(problems.length > 0 || serverProblems.length > 0) && <ul className="set-problems al-save-p">{[...problems, ...serverProblems].map((p) => <li key={p}>{p}</li>)}</ul>}
              </div>
              <div className="al-save-b">
                <Button size="small" type="text" onClick={() => reset(view)}>{t("撤销修改", "Discard changes")}</Button>
                <Button size="small" type="primary" loading={busy} disabled={!dirty || problems.length > 0} onClick={save}>{t("保存", "Save")}</Button>
              </div>
            </div>
          )}

          <History tick={historyTick} host={info.hostConfig === true} />


          {editing && (
            <ChannelEditor
              initial={editing.draft}
              others={others(editing.index)}
              view={view}
              allowed={allowed}
              writable={writable}
              onClose={() => setEditing(null)}
              onDone={(d) => {
                setDrafts((x) => (editing.index === null ? [...x, d] : x.map((y, j) => (j === editing.index ? d : y))));
                setEditing(null);
              }}
            />
          )}
        </>
      )}
    </Async>
  );
}
