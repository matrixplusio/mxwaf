import { Alert, Button, InputNumber, Switch, Table, Tooltip } from "@arco-design/web-react";
import type { ColumnProps } from "@arco-design/web-react/es/Table/interface";
import { useMemo, useState } from "react";
import { CaptchaArt } from "../../components/art/CaptchaArt.tsx";
import type { ChallengeStat, SourceAction, WAFPolicy } from "../../api/types.ts";
import { CountUp } from "../../components/CountUp.tsx";
import { I, type IconName } from "../../components/icons.tsx";
import { Async, Badge, Empty, Guide, NoApi, NotWired, PageHead, Panel, WiredEmpty, useDraft } from "../../components/ui.tsx";
import { useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { href } from "../../lib/route.ts";
import { targetText } from "../acl/shared.tsx";
import { CopyButton, When } from "../attack/overview.tsx";
import { SIGNALS, signalName, signalText } from "../cc/behavior.ts";
import { Cells } from "../stats/common.tsx";
import { RingLegend, Trend } from "../stats/widgets.tsx";
import "./captcha.css";
import { SAMPLE_FAILED_IPS, SAMPLE_LIFETIME_MINUTES, sampleHourly } from "./sample.ts";

type Client = ChallengeStat["client"];
type T = (zh: string, en: string) => string;
const CLIENT_ICON: Record<Client, IconName> = { pc: "monitor", h5: "phone", native: "app" };
const CLIENTS: Client[] = ["pc", "h5", "native"];

function clientName(c: Client, t: T): string {
  return { pc: t("PC 浏览器", "PC browser"), h5: t("H5 / 小程序", "H5 / mini program"), native: t("原生 App", "Native app") }[c];
}

// Short enough for the two-column legend beside the ring.
function shortName(c: Client, t: T): string {
  return { pc: "PC", h5: "H5", native: t("原生", "Native") }[c];
}

const pct = (a: number, b: number) => (b ? (a / b) * 100 : 0);

// Which policies ask for a check: real, read from the policies' behaviour thresholds.
function ChallengeRoutes() {
  const { backend, namespace } = useApp();
  const { t } = useLang();
  const state = useLoad(() => backend.listPolicies("waf", namespace), [backend, namespace]);
  return (
    <Panel title={t("哪些应用会要求验证", "Where a check is asked for")} sub={t("来自 WAF 策略里动作为「人机验证」的行为阈值", "Behaviour thresholds whose action is Challenge, from the WAF policies")} actions={<a className="cap-more" href={href.rate}>{t("频率限制", "Rate limits")}<I name="chev" /></a>}>
      <Async state={state}>
        {(d) => {
          const rows = (d.items as WAFPolicy[]).flatMap((p) => {
            const b = p.spec.behavior;
            const keys = SIGNALS.filter((k) => b?.[k]?.action === "Challenge");
            return keys.length ? [{ p, keys, on: b?.mode === "On", observe: p.spec.mode === "Observe" }] : [];
          });
          if (rows.length === 0) {
            return <Empty>{t("没有策略把动作设为人机验证。到「频率限制」给某项阈值选「人机验证」后，它会列在这里。", "No policy sets Challenge as an action. Pick Challenge for a threshold under Rate limits and it shows here.")}</Empty>;
          }
          return (
            <div className="cap-routes">
              {rows.map(({ p, keys, on, observe }) => (
                <a key={p.metadata.uid ?? p.metadata.name} className="cap-route" href={href.rate}>
                  <span className="cap-route-ic"><I name="route" /></span>
                  <span className="cap-route-b">
                    <span className="cap-route-h"><b>{p.metadata.name}</b><span className="faint">{targetText(p.spec.targetRef, t)}</span></span>
                    <span className="cap-keys">{keys.map((k) => <span key={k} className="feat on">{signalName(k, t)} ≥ {p.spec.behavior?.[k]?.threshold}</span>)}</span>
                  </span>
                  <span className="cap-route-s">
                    {on ? <Badge tone="good">{t("行为检测开启", "Behaviour on")}</Badge> : <Badge tone="muted">{t("行为检测未开启", "Behaviour not on")}</Badge>}
                    {observe && <Badge tone="warn">{t("观测：只记录", "Observing")}</Badge>}
                  </span>
                  <I name="chev" />
                </a>
              ))}
            </div>
          );
        }}
      </Async>
    </Panel>
  );
}

// The challenge page as a visitor would see it; our own drawing, nothing is sent.
function Preview({ client }: { client: Client }) {
  const { t } = useLang();
  const [v, setV] = useState(0);
  const done = v >= 100;
  if (client === "native") {
    const steps: [IconName, string, string][] = [
      ["app", t("App 发起请求", "The app sends a request"), t("网关要求验证", "The gateway asks for a check")],
      ["shield", t("SDK 在后台完成验证", "The SDK checks in the background"), t("不弹页面，用户无感", "No page, nothing for the user to do")],
      ["key", t("签发通行令牌", "A pass is issued"), t("有效期内复用", "Reused while valid")],
      ["check", t("请求头带上令牌", "Requests carry the pass"), "Mxwaf-Pass: …"],
    ];
    return (
      <div className="cap-dev phone">
        <div className="cap-notch" />
        <div className="cap-flow">
          {steps.map(([ic, a, b], i) => (
            <div key={a} className="cap-step">
              <span className="cap-step-ic"><I name={ic} /></span>
              <span className="cap-step-t"><b>{a}</b><small className={i === 3 ? "mono" : undefined}>{b}</small></span>
            </div>
          ))}
        </div>
        <span className="cap-foot">{t("由 MXWAF 保护", "Protected by MXWAF")}</span>
      </div>
    );
  }
  const body = (
    <div className="cap-page">
      <div className="cap-logo"><I name="shield" /></div>
      <b className="cap-title">{done ? t("验证通过", "Check passed") : t("请完成安全验证", "Please complete a security check")}</b>
      <span className="faint cap-small">{done ? t("正在返回你访问的页面（预览）", "Returning to your page (preview)") : t("访问过于频繁，确认你不是自动程序", "Many requests came from here; confirm you are not a bot")}</span>
      <label className={`cap-slider${done ? " done" : ""}`}>
        <span className="cap-fill" style={{ width: `calc(18px + (100% - 36px) * ${v / 100})` }} />
        <span className="cap-label">{done ? t("已通过", "Passed") : t("按住滑块，拖到最右侧", "Hold and drag to the right")}</span>
        <span className="cap-knob" style={{ left: `calc((100% - 36px) * ${v / 100})` }}><I name={done ? "check" : "chev"} /></span>
        <input type="range" min={0} max={100} value={v} aria-label={t("预览滑块", "Preview slider")}
          onChange={(e) => setV(Number(e.target.value))}
          // Snap back unless it reached the end, as the real control does.
          onPointerUp={() => setV((x) => (x >= 100 ? 100 : 0))} onKeyUp={() => setV((x) => (x >= 100 ? 100 : x))} />
      </label>
      {done ? <button type="button" className="cap-again" onClick={() => setV(0)}><I name="refresh" />{t("再试一次", "Again")}</button> : <span className="cap-again ph" aria-hidden="true" />}
      <span className="cap-foot">{t("由 MXWAF 保护", "Protected by MXWAF")} · <span className="mono">req 7f3a…c21</span></span>
    </div>
  );
  if (client === "pc") {
    return (
      <div className="cap-dev pc">
        <div className="cap-chrome"><i /><i /><i /><span className="cap-url"><I name="lock" />shop.example.test</span></div>
        {body}
      </div>
    );
  }
  return (
    <div className="cap-dev phone">
      <div className="cap-notch" />
      <div className="cap-status"><span className="num">9:41</span><span className="cap-url sm"><I name="lock" />shop.example.test</span></div>
      {body}
    </div>
  );
}

function Settings() {
  const { t } = useLang();
  const [client, setClient] = useState<Client>("pc");
  const draft = useDraft();
  const notWired = t("未接入：人机验证设置还没有接口", "Not wired: no API for challenge settings");
  const methods: [Client, string, boolean][] = [
    ["pc", t("滑块 + 环境检测", "Slider and environment check"), true],
    ["h5", t("滑块，适配触屏", "Slider, for touch screens"), true],
    ["native", t("SDK 签发令牌，不弹页面", "SDK issues a pass; no page"), false],
  ];
  return (
    <Panel title={t("验证方式", "Check methods")} sub={t("按客户端", "By client")} actions={<NotWired hint={notWired} />}>
      <div className="cap-methods">
        {methods.map(([c, d, on]) => (
          // A div, not a button: the switch inside is a button and buttons cannot nest.
          <div key={c} role="button" tabIndex={0} className={`cap-method${client === c ? " on" : ""}`} onClick={() => setClient(c)} onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && setClient(c)} aria-pressed={client === c}>
            <span className="site-ic cap-ic"><I name={CLIENT_ICON[c]} /></span>
            <span className="cap-m-t"><b>{clientName(c, t)}</b><span className="faint">{d}</span></span>
            {/* On or off is a sample setting; a real control plane has none to show. */}
            {draft
              ? <Tooltip content={notWired}><span onClick={(e) => e.stopPropagation()}><Switch size="small" checked={on} disabled /></span></Tooltip>
              : <Tooltip content={notWired}><span className="faint">—</span></Tooltip>}
          </div>
        ))}
        <label className="cap-f"><span>{t("通过后有效期", "Pass lifetime")} <NotWired hint={notWired} /></span>
          <Tooltip content={notWired}><span><InputNumber disabled value={draft ? SAMPLE_LIFETIME_MINUTES : undefined} placeholder="—" suffix={t("分钟", "min")} /></span></Tooltip>
          <span className="faint cap-tiny">{t("网关校验的上限是 challenge_max_lifetime（默认 3600 秒）。令牌在有效期内不限次数，同一 /24 可共用；需要硬约束时另配封禁。", "Gateways cap it with challenge_max_lifetime (3600 s by default). A pass is not limited in uses while valid and a /24 can share it; configure a ban where a hard stop is needed.")}</span>
        </label>
        <div className="cap-preview">
          <span className="sec-t">{t("验证页预览", "Challenge page preview")}<span className="faint">{clientName(client, t)}</span></span>
          <div className="cap-stage"><Preview key={client} client={client} /></div>
        </div>
      </div>
    </Panel>
  );
}

function Figures({ rows, client, setClient }: { rows: ChallengeStat[]; client: Client | ""; setClient: (c: Client | "") => void }) {
  const { t } = useLang();
  const [now] = useState(() => Date.now());
  const shown = client ? rows.filter((r) => r.client === client) : rows;
  const issued = shown.reduce((n, r) => n + r.issued, 0);
  const passed = shown.reduce((n, r) => n + r.passed, 0);
  // The hourly shape is sample too; scaled so it adds up to the figures above it.
  const hourly = useMemo(() => {
    const h = sampleHourly();
    const k = issued / Math.max(1, h.issued.reduce((a, b) => a + b, 0));
    return { issued: h.issued.map((x) => Math.round(x * k)), passed: h.passed.map((x) => Math.round(x * k)) };
  }, [issued]);
  const step = 3_600_000;
  const times = Array.from({ length: 24 }, (_, i) => new Date(Math.floor(now / step) * step - (23 - i) * step).toISOString());
  const rate = pct(passed, issued);
  const byClient = CLIENTS.map((c) => rows.find((r) => r.client === c)).filter((r): r is ChallengeStat => Boolean(r));
  return (
    <>
      <Cells items={[
        { icon: "user", label: t("触发验证", "Checks issued"), value: <CountUp value={issued} />, notWired: true },
        { icon: "check", iconTone: "ok", label: t("通过", "Passed"), value: <CountUp value={passed} />, notWired: true },
        { icon: "gauge", label: t("通过率", "Pass rate"), value: issued ? <CountUp value={rate} format={(n) => `${n.toFixed(1)}%`} /> : "—", notWired: true },
        { icon: "ban", iconTone: "bad", label: t("未通过的 IP", "IPs that failed"), value: <CountUp value={client ? Math.round(SAMPLE_FAILED_IPS * (issued / Math.max(1, rows.reduce((n, r) => n + r.issued, 0)))) : SAMPLE_FAILED_IPS} />, tone: "bad", notWired: true },
      ]} />
      <div className="row cap-charts">
        <Panel title={t("验证趋势", "Checks over time")} sub={client ? clientName(client, t) : t("近 24 小时，全部客户端", "Last 24 hours, all clients")} actions={<NotWired />}>
          <Trend times={times} step={step} series={[{ name: t("触发", "Issued"), values: hourly.issued, color: 0 }, { name: t("通过", "Passed"), values: hourly.passed, color: 1 }]} height={210} label={t("示例：每小时触发与通过的验证", "Sample: checks issued and passed per hour")} />
        </Panel>
        <Panel title={t("按客户端", "By client")} sub={t("外环触发，内环通过；点一项只看它", "Outer ring issued, inner passed; click one to filter")} actions={<NotWired />}>
          <RingLegend
            outer={byClient.map((r) => ({ key: r.client, label: shortName(r.client, t), count: r.issued }))}
            inner={byClient.map((r) => ({ key: r.client, label: `${shortName(r.client, t)} ${pct(r.passed, r.issued).toFixed(0)}%`, count: r.passed }))}
            outerTitle={t("触发", "Issued")}
            innerTitle={t("通过", "Passed")}
            center={{ value: `${pct(rows.reduce((n, r) => n + r.passed, 0), rows.reduce((n, r) => n + r.issued, 0)).toFixed(0)}%`, label: t("通过率", "pass rate") }}
            label={t("示例：各客户端触发与通过的验证", "Sample: checks issued and passed per client")}
            onPick={(k) => setClient(client === k ? "" : (k as Client))}
          />
        </Panel>
      </div>
    </>
  );
}

// The same cells and panels as Figures, with nothing invented in them.
function NoFigures() {
  const { t } = useLang();
  const missing = t("控制面还没有人机验证统计接口", "The control plane has no challenge figures API yet");
  const dash = <Tooltip content={missing}><span className="faint">—</span></Tooltip>;
  return (
    <>
      <Cells items={[
        { icon: "user", label: t("触发验证", "Checks issued"), value: dash, notWired: true },
        { icon: "check", iconTone: "ok", label: t("通过", "Passed"), value: dash, notWired: true },
        { icon: "gauge", label: t("通过率", "Pass rate"), value: dash, notWired: true },
        { icon: "ban", iconTone: "bad", label: t("未通过的 IP", "IPs that failed"), value: dash, notWired: true },
      ]} />
      <div className="row cap-charts">
        <Panel title={t("验证趋势", "Checks over time")} sub={t("近 24 小时，全部客户端", "Last 24 hours, all clients")} actions={<NotWired />}>
          <WiredEmpty what={t("每小时触发与通过的验证", "Checks issued and passed per hour")} missing={missing} />
        </Panel>
        <Panel title={t("按客户端", "By client")} sub={t("PC、H5 与原生 App", "PC, H5 and native apps")} actions={<NotWired />}>
          <WiredEmpty what={t("各客户端触发与通过的验证", "Checks issued and passed per client")} missing={missing} />
        </Panel>
      </div>
    </>
  );
}

function Records({ client }: { client: Client | "" }) {
  const { namespace } = useApp();
  const { t } = useLang();
  const draft = useDraft();
  // null on a real control plane: no record API, so no invented sources.
  const actions = useLoad<SourceAction[] | null>(async () => (draft ? draft.sourceActions(namespace) : null), [draft, namespace]);
  const columns: ColumnProps<SourceAction>[] = [
    { title: t("来源", "Source"), render: (_, a) => <div className="cap-two"><span className="cap-ip"><span className="mono">{a.client}</span><CopyButton text={a.client} label={t("复制地址", "Copy address")} /></span><small>{a.country}</small></div> },
    { title: t("应用", "Application"), render: (_, a) => a.route },
    { title: t("触发原因", "Why"), render: (_, a) => <div className="cap-two"><span>{signalText(a.signal, t)}</span><small>{t(`${a.windowSeconds} 秒内达到 ${a.observed}`, `reached ${a.observed} in ${a.windowSeconds} s`)}</small></div> },
    { title: t("期间拦截", "Refused"), align: "right", render: (_, a) => <span className="num">{a.hits.toLocaleString()}</span> },
    { title: t("开始时间", "Since"), render: (_, a) => <When iso={a.since} /> },
    { title: t("状态", "State"), render: (_, a) => (a.active ? <Badge tone="warn" icon="user">{t("要求验证中", "Asking")}</Badge> : <span className="faint">{t("已结束", "Ended")}</span>) },
  ];
  return (
    <section className="panel">
      <header className="panel-h">
        <h3>{t("验证记录", "Challenge records")}</h3>
        <span className="sub">{client ? t("记录不分客户端，过滤只作用于上面的统计", "Records are not split by client; the filter applies to the figures above") : t("被要求验证的来源", "Sources asked for a check")}</span>
        <div className="right"><NotWired /></div>
      </header>
      <Async state={actions}>
        {(rows) => rows === null ? (
          <WiredEmpty what={t("被要求验证的来源、原因与状态", "Sources asked for a check, why, and their state")} missing={t("控制面还没有验证记录接口", "The control plane has no challenge record API yet")} />
        ) : (
          <Table rowKey="id" columns={columns} data={rows.filter((a) => a.action === "challenge")} pagination={false} border={false}
            noDataElement={<Empty kind="quiet">{t("还没有来源被要求验证。在「频率限制」把某项阈值的动作设成「人机验证」，达到阈值的来源会出现在这里。", "No source has been asked for a check. Set a threshold's action to Challenge under Rate limits; sources that reach it show here.")}</Empty>} />
        )}
      </Async>
    </section>
  );
}

export function Captcha() {
  const { namespace, hours } = useApp();
  const { t } = useLang();
  const draft = useDraft();
  const [client, setClient] = useState<Client | "">("");
  // null on a real control plane: no figures API, so dashes and empty charts instead of samples.
  const stats = useLoad<ChallengeStat[] | null>(async () => (draft ? draft.challengeStats(namespace, hours) : null), [draft, namespace, hours]);
  return (
    <>
      <PageHead
        title={t("人机验证", "Human checks")}
        sub={t("来源达到行为阈值后，要求先通过验证才能继续访问", "A source past a behaviour threshold has to pass a check before going on")}
        actions={<Button size="small" href={href.rate} icon={<I name="sliders" />}>{t("设置触发阈值", "Set thresholds")}</Button>}
      />
      <Guide
        id="captcha"
        title={t("「人机验证」", "Human checks")}
        points={[
          t("可疑来源先过一道验证再继续访问，正常用户拖一下就过，自动程序被挡在外面。", "A suspicious source passes a check before going on: people drag once and continue, automated clients stay out."),
          t("PC 浏览器与 H5 弹验证页；原生 App 用 SDK 在后台完成，不弹页面。", "PC browsers and H5 get a check page; native apps complete it in the background through an SDK, with no page."),
          t("什么时候要求验证由「频率限制」的阈值决定，通过后在有效期内不再打扰。", "When to ask is set by the thresholds under Rate limits; once passed, the visitor is left alone while the pass is valid."),
        ]}
        action={<Button type="primary" size="small" href={href.rate}>{t("去配置阈值", "Configure thresholds")}</Button>}
        art={<CaptchaArt />}
      />
      <Alert type="warning" content={t("人机验证的挑战页、令牌签发、各客户端联调和记录查询还没有接口，正在补；这里的统计与客户端设置未接入。网关已能要求验证并校验令牌；路由要求验证而网关没配密钥时默认放行，并记 behavior-challenge-unavailable。", "The challenge page, pass issuing, client integration and record queries have no API yet and are being added; the numbers and client settings here are not wired. Gateways can already ask for a check and verify passes; a route asking for one on a gateway without keys lets requests through and records behavior-challenge-unavailable.")} />
      {!draft && <NoApi what={t("验证记录与统计", "Challenge records and figures")} />}
      <Async state={stats}>{(rows) => rows === null ? <NoFigures /> : <Figures rows={rows} client={client} setClient={setClient} />}</Async>
      <div className="row cap-grid">
        <div className="cap-left">
          <ChallengeRoutes />
          <Records client={client} />
        </div>
        <Settings />
      </div>
    </>
  );
}
