import { Button, Checkbox, Message, Modal, Radio, Tooltip } from "@arco-design/web-react";
import { useMemo, useState } from "react";
import { SemanticArt } from "../../components/art/SemanticArt.tsx";
import { areaLines } from "../../components/chartOptions.ts";
import { CountUp } from "../../components/CountUp.tsx";
import { EChart, usePalette, type ChartOption } from "../../components/EChart.tsx";
import { I, type IconName } from "../../components/icons.tsx";
import { Async, Badge, Empty, ErrorBox, Guide, NotEnabled, NotWired, PageHead, Panel, Skeleton, useDraft } from "../../components/ui.tsx";
import type { ApiError } from "../../api/backend.ts";
import type { AnyPolicy, DecisionEvent, SemanticMode, Signal, WAFPolicySpec } from "../../api/types.ts";
import { asApiError, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { wafWeakenings, withField } from "../../lib/policy.ts";
import { href } from "../../lib/route.ts";
import { currentVersion } from "../../lib/write.ts";
import { Cells } from "../stats/common.tsx";
import { Incomplete } from "./events.tsx";
import { bucketOf, makeBuckets } from "./overview.tsx";
import { hitsBy, loadDecisions, sinceHours, type Decisions } from "./rulesEvents.ts";
import { SEMANTIC_CLASSES, type ClassLevel } from "./sample.ts";
import "./attack.css";
import "./semantic.css";

type Choice = SemanticMode | "inherit";
type T = (zh: string, en: string) => string;

// The chart and the class rows count over a fixed day, whatever period other pages use.
const HOURS = 24;

function useModeText() {
  const { t } = useLang();
  return (m: Choice): string =>
    ({
      inherit: t("继承", "Inherit"),
      Off: t("关闭", "Off"),
      Record: t("只记录", "Record"),
      Combine: t("与规则组合判断", "Combine with rules"),
      Block: t("直接拦截", "Block"),
    })[m];
}

function modeHint(m: Choice, t: T): string {
  return {
    inherit: t("不在这条策略里设置，沿用上层（命名空间或网关）的值", "Not set in this policy; the layer above (namespace or Gateway) applies"),
    Off: t("不做语义分析", "No semantic analysis"),
    Record: t("分析并记录，不影响裁决；上线初期看误报", "Analyse and record without affecting the verdict; for watching false positives"),
    Combine: t("与规则层的结果组合裁决", "Decided together with the rules' result"),
    Block: t("语义层判为高危即拦截", "Blocks on the semantic layer's high verdict alone"),
  }[m];
}

// The five classes the page shows; signal categories fold into them.
const CLASS_OF: Record<string, string> = {
  sqli: "sqli",
  xss: "xss",
  "command-injection": "command-injection",
  "path-traversal": "path",
  "file-inclusion": "path",
  path: "path",
  "template-injection": "template-injection",
};
const CLASS_ICON: Record<string, IconName> = { sqli: "layers", xss: "screen", "command-injection": "server", path: "route", "template-injection": "sliders" };
const OTHER = "__other";

function classOf(s: Signal): string | null {
  if (s.layer !== "semantic") return null;
  const raw = s.category ?? s.id.replace(/^semantic-/, "");
  return CLASS_OF[raw] ?? OTHER;
}

function hasSemantic(e: DecisionEvent): boolean {
  return e.signals.some((s) => s.layer === "semantic");
}

function Target({ p }: { p: AnyPolicy }) {
  const { t } = useLang();
  const r = p.spec.targetRef;
  if (r.kind === "Namespace") return <span className="atk-two"><span>{t("整个命名空间", "Whole namespace")}</span><small>{p.metadata.namespace}</small></span>;
  if (r.kind === "Gateway") return <span className="atk-two"><span>{t("网关", "Gateway")} {r.name}</span><small>{p.metadata.namespace}</small></span>;
  return <a className="atk-two" href={href.app(p.metadata.namespace, r.name)}><span>{r.name}</span><small>{p.metadata.namespace}</small></a>;
}

// One field changes; the rest of the spec is written back as read, with its resourceVersion,
// so a concurrent edit answers 409 instead of being overwritten.
function ChangeModal({ policy, to, onClose, onSaved }: { policy: AnyPolicy; to: Choice; onClose: () => void; onSaved: () => void }) {
  const { backend, info } = useApp();
  const { t } = useLang();
  const text = useModeText();
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const before = policy.spec as WAFPolicySpec;
  const next = withField(before, "semantic", to === "inherit" ? undefined : to);
  const weak = wafWeakenings(before, next);
  const certain = weak.some((w) => w.kind === "certain");
  const ok = info.writable && !busy && (weak.length === 0 || ack);
  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await backend.replacePolicy("waf", policy.metadata.namespace, policy.metadata.name, await currentVersion(backend, "waf", policy.metadata.namespace, policy.metadata.name, policy.spec), next);
      Message.success(t("已保存并下发", "Saved and pushed"));
      onSaved();
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      visible
      unmountOnExit
      title={t("修改语义检测模式", "Change the semantic mode")}
      onCancel={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("取消", "Cancel")}</Button>
          <Button type="primary" status={certain ? "warning" : undefined} disabled={!ok} loading={busy} onClick={() => void save()}>{t("保存并下发", "Save and push")}</Button>
        </>
      }
    >
      <div className="atk-modal-b">
        <p>
          {t("策略", "Policy")} <span className="mono">{policy.metadata.namespace}/{policy.metadata.name}</span>：
          <b> {text(before.semantic ?? "inherit")} → {text(to)}</b>
        </p>
        {weak.length > 0 && (
          <div className="atk-callout warn">
            <I name="alert" />
            <div>
              <strong>{certain ? t("这次修改会放宽防护", "This change weakens protection") : t("可能削弱上层更严的设置", "May weaken a stricter layer above")}</strong>
              <ul>{weak.map((w) => <li key={w.field} className="mono">{w.field}: {w.from} {w.from && w.to ? "→" : ""} {w.to}</li>)}</ul>
            </div>
          </div>
        )}
        {weak.length > 0 && <Checkbox checked={ack} onChange={setAck}>{t("我知道，继续保存", "I understand; save anyway")}</Checkbox>}
        {!info.writable && <p className="dim">{t("这个控制面是只读的，不能在这里保存。", "This control plane is read-only; nothing can be saved here.")}</p>}
        {error && <ErrorBox error={error} />}
        {error?.status === 409 && <p className="dim">{t("关掉这个对话框会重新读取策略。", "Closing this dialog reloads the policy.")}</p>}
      </div>
    </Modal>
  );
}

function ModeBadge({ m }: { m?: SemanticMode }) {
  const text = useModeText();
  if (!m) return <Badge tone="muted" icon={null}>{text("inherit")}</Badge>;
  return <Badge tone={m === "Block" ? "bad" : m === "Combine" ? "good" : m === "Record" ? "warn" : "muted"} icon={m === "Off" ? "minus" : m === "Record" ? "eye" : "shield"}>{text(m)}</Badge>;
}

function AppCard({ p, hits, onChange }: { p: AnyPolicy; hits?: { all: number; high: number; capped: boolean }; onChange: (to: Choice) => void }) {
  const { info } = useApp();
  const { t } = useLang();
  const text = useModeText();
  const m = (p.spec as WAFPolicySpec).semantic;
  const options: Choice[] = ["inherit", "Off", "Record", "Combine", "Block"];
  const isRoute = p.spec.targetRef.kind === "HTTPRoute";
  return (
    <div className={`sm-app m-${(m ?? "inherit").toLowerCase()}`}>
      <div className="sm-app-h">
        <span className="sm-app-ic"><I name={isRoute ? "app" : p.spec.targetRef.kind === "Gateway" ? "server" : "layers"} /></span>
        <Target p={p} />
        <span className="grow" />
        <ModeBadge m={m} />
      </div>
      <div className="sm-app-m">
        <span>
          <small>{t("近 24 小时语义命中", "Semantic hits, 24 h")}</small>
          {!isRoute ? (
            <Tooltip content={t("按应用统计；这条策略作用于整个命名空间或网关", "Counted per application; this policy covers a namespace or Gateway")}><b className="faint">—</b></Tooltip>
          ) : hits === undefined ? (
            <Tooltip content={t("没有事件存储，无法统计", "No event store, so nothing to count")}><b className="faint">—</b></Tooltip>
          ) : (
            <b className="num">{hits.capped && <small>≥</small>}<CountUp value={hits.all} /></b>
          )}
        </span>
        <span>
          <small>{t("其中高置信", "of which high")}</small>
          {isRoute && hits ? <b className="num">{hits.capped && <small>≥</small>}<CountUp value={hits.high} /></b> : <b className="faint">—</b>}
        </span>
        <a className="sm-app-pol mono" href={href.policy("waf", p.metadata.namespace, p.metadata.name)}><I name="sliders" />{p.metadata.name}</a>
      </div>
      <Tooltip content={info.writable ? undefined : t("只读控制面", "Read-only control plane")}>
        <span className="sm-app-seg">
          <Radio.Group
            type="button"
            size="small"
            disabled={!info.writable}
            value={m ?? "inherit"}
            onChange={(v: Choice) => onChange(v)}
          >
            {options.map((o) => (
              <Radio key={o} value={o}>
                <Tooltip content={modeHint(o, t)}><span>{text(o)}</span></Tooltip>
              </Radio>
            ))}
          </Radio.Group>
        </span>
      </Tooltip>
    </div>
  );
}

function Apps({ decisions }: { decisions?: Decisions }) {
  const { backend, namespace } = useApp();
  const { t } = useLang();
  const state = useLoad(() => backend.listPolicies("waf", namespace), [backend, namespace]);
  const [change, setChange] = useState<{ policy: AnyPolicy; to: Choice } | null>(null);
  const perRoute = useMemo(() => {
    const out = new Map<string, { all: number; high: number; capped: boolean }>();
    for (const e of decisions?.items ?? []) {
      if (!e.route || !hasSemantic(e)) continue;
      const k = `${e.namespace ?? ""}/${e.route}`;
      const r = out.get(k) ?? { all: 0, high: 0, capped: Boolean(decisions?.capped) };
      r.all++;
      if (e.signals.some((s) => s.layer === "semantic" && s.confidence === "high")) r.high++;
      out.set(k, r);
    }
    return out;
  }, [decisions]);
  return (
    <Panel title={t("按应用的语义检测模式", "Semantic mode per application")} sub={t("来自各条 WAF 策略的 semantic 字段；切换后确认，直接写策略并下发", "From each WAF policy's semantic field; a switch asks to confirm, then writes the policy")}>
      <Async state={state} rows={4}>
        {(page) => (
          <>
            {page.items.length === 0 ? (
              <Empty>{t("这个命名空间没有 WAF 策略，语义检测按网关默认值。给应用加一条 WAF 策略后，就能在这里切换它的语义模式。", "No WAF policy in this namespace, so the semantic layer follows the Gateway default. Add a WAF policy to an application to switch its mode here.")}</Empty>
            ) : (
              <div className="sm-apps">
                {page.items.map((p) => (
                  <AppCard
                    key={`${p.metadata.namespace}/${p.metadata.name}`}
                    p={p}
                    hits={decisions ? perRoute.get(`${p.metadata.namespace}/${p.spec.targetRef.kind === "HTTPRoute" ? p.spec.targetRef.name : ""}`) ?? { all: 0, high: 0, capped: decisions.capped } : undefined}
                    onChange={(to) => setChange({ policy: p, to })}
                  />
                ))}
              </div>
            )}
            {page.continue && <div className="atk-note"><I name="info" />{t("策略太多，只列了第一页。", "Too many policies; only the first page is listed.")}</div>}
            {change && <ChangeModal key={`${change.policy.metadata.name}-${change.to}`} policy={change.policy} to={change.to} onClose={() => { setChange(null); state.reload(); }} onSaved={() => { setChange(null); state.reload(); }} />}
          </>
        )}
      </Async>
    </Panel>
  );
}

function HitsChart({ decisions }: { decisions: Decisions }) {
  const { t, lang } = useLang();
  const p = usePalette();
  const buckets = useMemo(() => makeBuckets(decisions.since, HOURS), [decisions.since]);
  const series = useMemo(() => {
    const keys = [...SEMANTIC_CLASSES.map((c) => c.key), OTHER];
    const rows = new Map(keys.map((k) => [k, buckets.starts.map(() => 0)]));
    for (const e of decisions.items) {
      const i = bucketOf(buckets, e.time);
      if (i < 0) continue;
      const seen = new Set(e.signals.map(classOf).filter((c): c is string => c !== null));
      for (const c of seen) {
        const row = rows.get(c);
        if (row) row[i] = (row[i] ?? 0) + 1;
      }
    }
    return keys.map((k) => ({ key: k, values: rows.get(k) ?? [] })).filter((s) => s.key !== OTHER || s.values.some((v) => v > 0));
  }, [decisions, buckets]);
  const name = (k: string) => {
    const c = SEMANTIC_CLASSES.find((x) => x.key === k);
    return c ? c[lang] : t("其他", "Other");
  };
  const option: ChartOption = useMemo(() => {
    const o = areaLines(p, buckets.labels, series.map((s, i) => ({ name: name(s.key), values: s.values, color: i })), { bars: true, stack: true });
    const list = (o.series ?? []) as Record<string, unknown>[];
    // "Other" in grey: the five classes keep the series colours in a fixed order.
    return { ...o, color: series.map((s, i) => (s.key === OTHER ? p.text3 : p.series[i] ?? p.brand)), series: list.map((s, i) => (series[i]?.key === OTHER ? { ...s, itemStyle: { ...(s.itemStyle as object), color: p.text3 } } : s)) };
    // name depends on the language only.
    // eslint-disable-next-line
  }, [p, buckets.labels, series, lang]);
  const total = decisions.items.filter(hasSemantic).length;
  return (
    <Panel title={t("语义层命中趋势", "Semantic hits over time")} sub={t("近 24 小时每小时，按攻击类别堆叠；一个请求在一类里只算一次", "Per hour over 24 h, stacked by class; a request counts once per class")}>
      {total === 0 ? (
        <Empty kind="quiet">{t("近 24 小时语义层没有命中。应用的语义模式不是「关闭」时，SQL 注入、XSS 等载荷会在这里按类别出现。", "No semantic hits in the last 24 hours. With an application's mode other than Off, payloads such as SQL injection and XSS appear here by class.")}</Empty>
      ) : (
        <>
          <EChart option={option} height={220} label={t(`近 24 小时每小时按类别的语义命中，共 ${total} 个请求`, `Semantic hits per hour by class over 24 h, ${total} requests`)} />
          {decisions.capped && <p className="atk-partial"><I name="info" />{t(`只统计已读取的 ${decisions.items.length} 条事件；还有更多，图是下限。`, `Counts only the ${decisions.items.length} events read; more exist, so the chart is a floor.`)}</p>}
        </>
      )}
    </Panel>
  );
}

function Classes({ decisions }: { decisions?: Decisions }) {
  const { t, lang } = useLang();
  // Levels are sample values; a real control plane has no per-class field, so none is selected.
  const draft = useDraft();
  const levels: { value: ClassLevel; label: string }[] = [
    { value: "off", label: t("禁用", "Off") },
    { value: "observe", label: t("仅观察", "Observe") },
    { value: "balanced", label: t("平衡防护", "Balanced") },
    { value: "strict", label: t("高强度", "Strict") },
  ];
  const hits = useMemo(() => (decisions ? hitsBy(decisions.items, classOf) : null), [decisions]);
  const max = Math.max(1, ...SEMANTIC_CLASSES.map((c) => hits?.get(c.key) ?? 0));
  const notWired = t("策略里还没有按类别的强度字段；档位是示例，不能修改", "Policies have no per-class field yet; the levels are samples and cannot be changed");
  return (
    <Panel
      flush
      title={t("按攻击类别", "Per attack class")}
      sub={t("每类单独设防护强度；现在只能按应用整体设置语义模式", "A strength for each class; today the semantic mode is set per application as a whole")}
      actions={
        <>
          <NotWired hint={notWired} />
          <Tooltip content={t("未接入", "Not wired")}><span><Button size="small" disabled>{t("批量配置", "Set in bulk")}</Button></span></Tooltip>
        </>
      }
    >
      <div className="sm-cls-h">
        <span>{t("检测类别", "Class")}</span>
        <span>{t("近 24 小时命中", "Hits, 24 h")}</span>
        <span className="lv">{t("防护强度", "Strength")}<NotWired hint={notWired} /></span>
      </div>
      {SEMANTIC_CLASSES.map((c, i) => {
        const n = hits ? hits.get(c.key) ?? 0 : undefined;
        return (
          <div className="sm-cls" key={c.key}>
            <span className={`sm-cls-ic c${i}`}><I name={CLASS_ICON[c.key] ?? "shield"} /></span>
            <span className="sm-cls-t">
              <b>{c[lang]}</b>
              <small>{t(c.hintZh, c.hintEn)}</small>
            </span>
            <span className="sm-cls-n">
              {n === undefined ? (
                <Tooltip content={t("没有事件存储，无法统计", "No event store, so nothing to count")}><span className="faint">—</span></Tooltip>
              ) : (
                <>
                  <b className="num">{decisions?.capped && <small>≥</small>}{n.toLocaleString()}</b>
                  <span className="tr"><span className={`fl c${i}`} style={{ width: `${(n / max) * 100}%` }} /></span>
                </>
              )}
            </span>
            <Tooltip content={t("未接入", "Not wired")}>
              <span className="sm-cls-lv"><Radio.Group type="button" size="small" disabled value={draft ? c.sample : undefined} options={levels} /></span>
            </Tooltip>
          </div>
        );
      })}
    </Panel>
  );
}

export function Semantic() {
  const { backend, namespace, info } = useApp();
  const { t } = useLang();
  // Fixed per visit, so a re-render does not move the window and refetch.
  const since = useMemo(() => sinceHours(HOURS), []);
  const decisions = useLoad(async () => (info.eventStore ? loadDecisions(backend, namespace, since) : null), [backend, namespace, since, info.eventStore]);
  const policies = useLoad(() => backend.listPolicies("waf", namespace), [backend, namespace]);
  const d = decisions.data ?? undefined;
  const sem = d ? d.items.filter(hasSemantic) : [];
  const high = sem.filter((e) => e.signals.some((s) => s.layer === "semantic" && s.confidence === "high")).length;
  const blocked = sem.filter((e) => e.outcome === "blocked").length;
  const pol = policies.data?.items ?? [];
  const on = pol.filter((p) => { const m = (p.spec as WAFPolicySpec).semantic; return m && m !== "Off"; }).length;
  const noStore = t("这个控制面没有事件存储，无法统计", "This control plane has no event store, so nothing to count");
  const ge = d?.capped ? <small>≥</small> : null;
  return (
    <>
      <PageHead title={t("语义分析", "Semantic analysis")} sub={t("在规则之外按语法理解攻击载荷", "Understands payloads by their syntax, beside the rules")} />
      <Guide
        id="semantic"
        title={t("「语义分析」", "Semantic analysis")}
        points={[
          t("规则层按特征匹配，改写一下就可能绕过；语义层把参数当作 SQL、HTML、命令、路径或模板来解析，看它在语法上是不是一次攻击，所以变形的载荷也能认出来，正常文本里出现关键字也不容易误报。", "Rules match patterns, which a rewrite can dodge. The semantic layer parses a parameter as SQL, HTML, a command, a path or a template and asks whether it is an attack by its syntax, so rewritten payloads are still caught and keywords in ordinary text are less likely to be flagged."),
          t("覆盖五类：SQL 注入、XSS、命令注入、路径穿越与文件包含、模板与表达式注入。", "Five classes: SQL injection, XSS, command injection, path traversal and file inclusion, template and expression injection."),
          t("四种模式：关闭；只记录（不影响裁决，上线初期看误报）；与规则组合判断（推荐）；直接拦截（语义层判为高危即拦）。", "Four modes: Off; Record (no effect on the verdict, for watching false positives); Combine with rules (recommended); Block (a high verdict alone blocks)."),
        ]}
        action={<Button type="primary" size="small" onClick={() => { location.hash = href.attack("log"); }}>{t("看攻击日志", "Attack log")}</Button>}
        art={<SemanticArt />}
      />
      {d && <Incomplete reasons={d.incomplete} />}
      {decisions.error && <ErrorBox error={decisions.error} />}
      {info.eventStore && !decisions.error && decisions.data === undefined ? <Skeleton rows={6} /> : (
        <>
          <Cells items={[
            { icon: "layers", label: t("语义命中（24 小时）", "Semantic hits (24 h)"), value: d ? <>{ge}<CountUp value={sem.length} /></> : "—", hint: d ? t("带语义层信号的请求数", "Requests carrying a semantic signal") : noStore },
            { icon: "alert", iconTone: "warn", label: t("其中高置信", "Of which high"), value: d ? <>{ge}<CountUp value={high} /></> : "—", hint: d ? undefined : noStore },
            { icon: "shield", iconTone: "bad", label: t("带语义信号的拦截", "Blocks with a semantic signal"), value: d ? <>{ge}<CountUp value={blocked} /></> : "—", tone: blocked ? "bad" : undefined, hint: d ? t("被拦截、且带有语义层信号的请求。语义层设为只记录时也会出信号，所以这不代表由语义层拦下：可能是规则拦的，语义层只是同时有发现", "Blocked requests that carry a semantic signal. The layer signals in Record too, so this is not what it blocked: a rule may have blocked, the layer finding something as well") : noStore },
            { icon: "sliders", iconTone: "ok", label: t("开启语义的策略", "Policies with it on"), value: policies.data ? <><CountUp value={on} /><small> / {pol.length}</small></> : "—", hint: t("semantic 设为只记录、组合或拦截的 WAF 策略；继承的不算", "WAF policies with semantic set to Record, Combine or Block; inherited ones not counted") },
          ]} />
          {d ? <HitsChart decisions={d} /> : !info.eventStore && <NotEnabled what={t("语义命中统计", "Semantic hit counts")} />}
        </>
      )}
      <Apps decisions={d} />
      <Classes decisions={d} />
    </>
  );
}
