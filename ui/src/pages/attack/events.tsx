import { Button, Checkbox, Input, Message, Modal, Radio, Table, Tooltip } from "@arco-design/web-react";
import { useMemo, useState, type ReactNode } from "react";
import { axisBase, EChart, plainRich, tooltipBase, usePalette, type ChartOption } from "../../components/EChart.tsx";
import { I } from "../../components/icons.tsx";
import { Badge, Drawer, ErrorBox, NotWired, Stamp, Tip } from "../../components/ui.tsx";
import type { ApiError } from "../../api/backend.ts";
import type { DecisionEvent, EventQuery, Page, RateReport, Signal, WAFPolicySpec, WafEvent } from "../../api/types.ts";
import { asApiError, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { applyExclusion, bestSignal, NAME_RE, narrowExclusion, proposeExclusion, wafWeakenings, type Exclusion } from "../../lib/policy.ts";
import { CATEGORIES, LAYERS, RATE_STATES, REASONS, passReason, signalLabel, wasPassed } from "../../lib/reasons.ts";
import { href } from "../../lib/route.ts";
import { CopyButton, ReqLine } from "./overview.tsx";
import "./attack.css";
import { currentVersion } from "../../lib/write.ts";
import { dateTime } from "../../lib/time.ts";

const GW = "gateway.networking.k8s.io" as const;
type T = (zh: string, en: string) => string;

export function useReasonText() {
  const { lang, t } = useLang();
  return (reason: string) => {
    const r = REASONS[reason];
    return r ? r[lang] : t("界面未收录的原因", "A reason this UI does not know");
  };
}

// The anomaly evaluation rule says "the score went over", not what the attack was.
export function eventCategory(e: WafEvent): string | undefined {
  return e.type === "decision" ? e.signals.find((s) => s.category && s.category !== "anomaly")?.category : undefined;
}

export function useCategoryText() {
  const { lang, t } = useLang();
  return (c: string | undefined) => (c ? CATEGORIES[c]?.[lang] ?? c : t("未分类", "Unclassified"));
}

export function time(s: string): string {
  return dateTime(s);
}

export function ResultBadge({ e }: { e: WafEvent }) {
  const { t } = useLang();
  if (e.type === "decision" && e.outcome === "flagged") return <Badge tone="warn" icon="eye">{t("本来会拦", "Would block")}</Badge>;
  if (e.type === "decision" && e.outcome === "blocked") return <Badge tone="bad" icon="shield">{t("已拦截", "Blocked")}</Badge>;
  if (wasPassed(e)) return <Badge tone="muted" icon="check">{t("放行", "Passed")}</Badge>;
  return <Badge tone="bad" icon="ban">{t("拒绝", "Refused")} {e.type === "uninspected" ? e.status : ""}</Badge>;
}

export function AppLink({ e }: { e: Pick<WafEvent, "namespace" | "route"> }) {
  if (!e.namespace || !e.route) return <span className="faint">—</span>;
  return (
    <a href={href.app(e.namespace, e.route)} onClick={(ev) => ev.stopPropagation()} className="atk-two">
      <span>{e.route}</span>
      <small>{e.namespace}</small>
    </a>
  );
}

export function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

// In the API's words where there is no sentence for it: a new reason must still show.
export function Incomplete({ reasons }: { reasons?: string[] }) {
  const { t } = useLang();
  if (!reasons?.length) return null;
  const text: Record<string, string> = {
    "events-without-route-identity": t("服务这里的网关写过没有路由身份的事件，这些事件不在结果里。", "Gateways serving here wrote events naming no route; those are not in this answer."),
    "gateway-not-ready": t("有网关的配置还没就绪，不知道它是否服务这个命名空间，它的事件可能不在结果里。", "A Gateway's configuration is not ready, so whether it serves this namespace is not known; its events may be missing."),
    "not-served-now": t("现在没有网关服务这个命名空间，所以什么也查不到。这不等于以前没有事件。", "No Gateway serves this namespace now, so nothing can be queried. That does not mean there were no events."),
  };
  return (
    <div className="atk-callout warn" role="status" style={{ margin: "var(--sp-3) var(--sp-5) 0" }}>
      <I name="alert" />
      <div>
        <strong>{t("结果可能不完整", "This answer may be incomplete")}</strong>
        {reasons.map((r) => <div key={r} className="dim">{text[r] ?? r}</div>)}
      </div>
    </div>
  );
}

// Pages past the first, for this answer only: another query starts over.
// list: where the pages come from; a namespace's events unless given.
export function useMoreEvents(first: Page<WafEvent> | undefined, query: EventQuery, list?: (q: EventQuery) => Promise<Page<WafEvent>>) {
  const { backend, namespace } = useApp();
  const [more, setMore] = useState<{ of: Page<WafEvent>; items: WafEvent[]; next?: string; incomplete: string[] } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const current = more && more.of === first ? more : null;
  const next = current ? current.next : first?.continue;
  const load = async () => {
    if (!first || !next) return;
    setBusy(true);
    try {
      const q = { ...query, continue: next };
      const page = await (list ? list(q) : backend.listEvents(namespace, q));
      setMore({ of: first, items: [...(current?.items ?? []), ...page.items], next: page.continue, incomplete: [...(current?.incomplete ?? []), ...(page.incomplete ?? [])] });
      setError(null);
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };
  // Each page answers for itself: the gateways serving here may change between two.
  const incomplete = [...new Set([...(first?.incomplete ?? []), ...(current?.incomplete ?? [])])];
  return { items: [...(first?.items ?? []), ...(current?.items ?? [])], next, busy, error, load, incomplete };
}

export type More = ReturnType<typeof useMoreEvents>;

export function MoreBar({ more, children }: { more: More; children?: ReactNode }) {
  const { t } = useLang();
  return (
    <div className="atk-note">
      {children}
      <span className="grow" />
      {more.error && <ErrorBox error={more.error} />}
      {more.next ? (
        <>
          <span>{t(`已加载最近 ${more.items.length} 条，还有更多。`, `The latest ${more.items.length} are loaded, and more exist.`)}</span>
          <Button size="small" loading={more.busy} onClick={() => void more.load()}>{t("加载更多", "Load more")}</Button>
        </>
      ) : (
        <span>{t(`共 ${more.items.length} 条，已全部加载`, `${more.items.length} in all, everything loaded`)}</span>
      )}
    </div>
  );
}

function exclusionSentence(ex: Exclusion, route: string, t: T): string {
  if (ex.kind === "target") return t(`以后应用 ${route} 上（这条路由的所有路径和方法，查询串和请求体里的同名参数都算），参数 ${ex.target} 不再由规则 ${ex.rule} 检查。其他规则仍然检查它；语义层仍然检测它，但路由的语义模式是 Combine 时，靠这条规则佐证的语义发现也不再拦截。事件只显示这条规则命中的最后一个参数，它可能还命中了别的参数，先在请求里核对。`, `From now on, on application ${route} (every path and method of the route, the parameter in the query and in the body alike), parameter ${ex.target} is no longer checked by rule ${ex.rule}. Other rules still check it; the semantic layer still inspects it, but where the route's semantic mode is Combine, findings that needed this rule to agree no longer block. The event shows only the last parameter the rule matched; it may have matched others, so check the request first.`);
  if (ex.kind === "semantic") return t(`以后应用 ${route} 上（这条路由的所有路径和方法，查询串和请求体里的同名参数都算），参数 ${ex.target} 不再做 ${ex.semantic} 语义检测。规则层仍然检查这个参数。`, `From now on, on application ${route} (every path and method of the route, the parameter in the query and in the body alike), parameter ${ex.target} gets no ${ex.semantic} semantic check. The rules still check it.`);
  return t(`整条规则 ${ex.rule} 在应用 ${route} 上停用，所有参数都不再由它检查。`, `Rule ${ex.rule} is switched off on application ${route}, for every parameter.`);
}

// From an event to the narrowest exclusion, on the route the event came from. It writes through
// the ordinary policy API as the caller, so RBAC, validation and the audit marks all still apply.
export function FalsePositiveModal({ event, signal, onClose, onDone }: { event: WafEvent; signal: Signal; onClose: () => void; onDone: (msg: string) => void }) {
  const { backend, info } = useApp();
  const { t } = useLang();
  const cat = useCategoryText();
  const [ack, setAck] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const ex = proposeExclusion(signal);
  const ns = event.namespace;
  const route = event.route;
  const policies = useLoad(async () => (ns ? backend.listPolicies("waf", ns) : null), [backend, ns]);

  let body: ReactNode;
  let canSave = false;
  let save = async () => {};
  if (!ex) {
    body = <p className="dim">{t("这个信号不能精确排除。聚合评分类规则排除后影响太大，请排除造成它的具体规则。", "This signal cannot be excluded narrowly. Excluding evaluation rules disables too much; exclude the rule behind it.")}</p>;
  } else if (!ns || !route) {
    body = <p className="dim">{t("事件没有路由信息，不能自动生成排除。", "The event names no route, so no exclusion can be generated.")}</p>;
  } else if (ex.kind === "rule") {
    body = <WholeRule namespace={ns} route={route} rule={ex.rule} />;
  } else if (!narrowExclusion(signal)) {
    body = <div className="atk-callout warn"><I name="alert" /><div>{t(`位置 ${ex.target} 不在一键放行范围内（只接受查询与表单参数、参数名、Cookie）。请在应用里编辑例外。`, `Location ${ex.target} is outside one-click exceptions (parameters, parameter names and cookies only). Edit the exception in the application.`)} <a href={href.app(ns, route)}>{t("去应用", "Open the application")}</a></div></div>;
  } else if (policies.data?.continue) {
    // A list cut short may hide another policy on this route; writing one could do nothing.
    body = <div className="atk-callout warn"><I name="alert" /><div>{t("这个命名空间的 WAF 策略太多，没有一次读全，不能确定该写哪一条。请在应用里修改。", "This namespace has more WAF policies than one read returns, so there is no telling which to write. Change it in the application.")} <a href={href.app(ns, route)}>{t("去应用", "Open the application")}</a></div></div>;
  } else if ((policies.data?.items.filter((p) => p.spec.targetRef.kind === "HTTPRoute" && p.spec.targetRef.name === route).length ?? 0) > 1) {
    // Which of several policies wins is the control plane's call; writing to one could do nothing.
    body = <div className="atk-callout warn"><I name="alert" /><div>{t(`有多条 WAF 策略指向路由 ${route}，不知道该写哪一条。请先在应用里合并成一条，再来放行。`, `Several WAF policies target route ${route}, so there is no telling which to write. Merge them in the application first.`)} <a href={href.app(ns, route)}>{t("去应用", "Open the application")}</a></div></div>;
  } else {
    const own = policies.data?.items.find((p) => p.spec.targetRef.kind === "HTTPRoute" && p.spec.targetRef.name === route);
    const before = own ? (own.spec as WAFPolicySpec) : null;
    const base: WAFPolicySpec = before ?? { targetRef: { group: GW, kind: "HTTPRoute", name: route } };
    const next = applyExclusion(base, ex);
    const changes = wafWeakenings(before, next);
    const newName = `${route}-waf`;
    const nameOk = NAME_RE.test(newName) && newName.length <= 253;
    const already = next === base;
    const unlisted = !own && Boolean(policies.data?.continue);
    canSave = info.writable && ack && !busy && !already && policies.data !== undefined && policies.data !== null && (Boolean(own) || (nameOk && !unlisted));
    save = async () => {
      setBusy(true);
      setError(null);
      try {
        const audit = { reason: reason.trim(), event: event.request_id };
        if (own) await backend.replacePolicy("waf", ns, own.metadata.name, await currentVersion(backend, "waf", ns, own.metadata.name, own.spec), next, audit);
        else await backend.createPolicy("waf", ns, newName, next, audit);
        onDone(t("已添加例外并下发。应用的生效设置里能看到这条放宽记录。", "Exception added and pushed. The application's effective settings list it as a relaxation."));
      } catch (e) {
        setError(asApiError(e));
      } finally {
        setBusy(false);
      }
    };
    body = (
      <>
        <div className="atk-callout info"><I name="info" /><div>{exclusionSentence(ex, route, t)}</div></div>
        <div className="atk-field">
          <span className="lbl">{t("例外范围", "Scope")}</span>
          <div className="atk-scope">
            {ex.kind === "semantic"
              ? <div><I name="check" />{t("语义检测", "Semantic check")} <span className="mono">{ex.semantic}</span>{signal.category && <span className="faint">（{cat(signal.category)}）</span>}</div>
              : <div><I name="check" />{t("规则", "Rule")} <span className="mono">{ex.rule}</span>{signal.category && <span className="faint">（{cat(signal.category)}）</span>}</div>}
            <div><I name="check" />{t("参数", "Parameter")} <span className="mono">{ex.target}</span></div>
            <div><I name="check" />{t("仅应用", "Only application")} <span className="mono">{ns}/{route}</span></div>
          </div>
          <span className="help">{t(`写入策略 ${own?.metadata.name ?? newName}${own ? "" : "（新建）"}`, `Written to policy ${own?.metadata.name ?? newName}${own ? "" : " (new)"}`)}<Tip>{t("范围是这一条路由的所有路径，暂不能只限某个路径；不提供“所有应用”。", "The scope is this route, every path of it; it cannot yet be narrowed to one path, and there is no \"every application\".")}</Tip></span>
        </div>
        {already ? <div className="atk-callout"><I name="check" /><div>{t("这条例外已经存在。", "This exception already exists.")}</div></div> : (
          <>
            {changes.length > 0 && (
              <div className="atk-callout warn">
                <I name="alert" />
                <div>
                  <strong>{t("这会放宽防护", "This weakens protection")}</strong>
                  <ul>{changes.map((w) => <li className="mono" key={w.field}>{w.field}: {w.from} {w.from && w.to ? "→" : ""} {w.to}</li>)}</ul>
                </div>
              </div>
            )}
            <div className="atk-field">
              <span className="lbl">{t("原因", "Reason")}<Tip>{t("和这条事件的请求 ID 一起写进审计记录，不写进策略。审计同时记下谁、何时、放宽了什么。", "Goes into the audit record with this event's request id, not into the policy. The audit also records who relaxed what, and when.")}</Tip></span>
              <Input value={reason} onChange={setReason} maxLength={500} placeholder={t("例如：搜索框允许输入 SQL 关键字", "e.g. the search box accepts SQL keywords")} />
            </div>
            {unlisted && <p className="dim">{t("策略太多，没有列全，无法判断这条路由有没有策略，不能在这里保存。", "Too many policies to list: whether this route has one is not known, so this cannot be saved here.")}</p>}
            {!info.writable && <p className="dim">{t("这个控制面是只读的，不能在这里保存。", "This control plane is read-only; nothing can be saved here.")}</p>}
            <Checkbox checked={ack} onChange={setAck}>{t("我确认这是误报", "I confirm this is a false positive")}</Checkbox>
          </>
        )}
        {policies.error && <ErrorBox error={policies.error} />}
        {error && <ErrorBox error={error} />}
      </>
    );
  }

  return (
    <Modal
      visible
      unmountOnExit
      style={{ width: 600 }}
      title={<span className="atk-dh"><I name="undo" />{t("按误报放行", "Allow as a false positive")}</span>}
      onCancel={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("取消", "Cancel")}</Button>
          <Button type="primary" disabled={!canSave} loading={busy} onClick={() => void save()}>{t("添加例外并下发", "Add the exception")}</Button>
        </>
      }
    >
      <div className="atk-modal-b"><p className="dim">{t("只加最窄的例外，其他检测照常。", "Only the narrowest exception; everything else still checks.")}</p>{body}</div>
    </Modal>
  );
}

type LayerKey = "parser" | "rules" | "semantic" | "context" | "behavior";
const FIVE: LayerKey[] = ["parser", "rules", "semantic", "context", "behavior"];
// Signals an allowed request carries when part of it went unread; they say "not fully read", not "attack".
const PARTIAL = new Set(["body-truncated", "body-not-parsed", "body-malformed", "body-encoded", "context-unavailable", "budget-exhausted", "budget-memory"]);
// Parser and rules run on every request the engine judges; the other layers may be switched off,
// so their silence is not shown as "checked and clean".
const ALWAYS_ON = new Set<string>(["parser", "rules"]);

type LayerState = "hit" | "mid" | "ok" | "none";

function layerState(layer: string, sigs: Signal[], e: DecisionEvent): LayerState {
  if (sigs.length === 0) return ALWAYS_ON.has(layer) ? "ok" : "none";
  if (layer === "parser" || e.outcome === "allowed" || sigs.every((s) => PARTIAL.has(s.id))) return "mid";
  if (layer === "semantic" && !sigs.some((s) => s.confidence === "high")) return "mid";
  return "hit";
}

function SignalLine({ s }: { s: Signal }) {
  const { t, lang } = useLang();
  const cat = useCategoryText();
  const parts = [s.id, signalLabel(s.id, lang) ?? null, s.category ? cat(s.category) : null, s.location ?? null, s.confidence ? `${t("置信度", "confidence")} ${s.confidence}` : null].filter(Boolean);
  return <span className="atk-layer-sig">{parts.join(" · ")}</span>;
}

function Layers({ e }: { e: DecisionEvent }) {
  const { t, lang } = useLang();
  const extra = [...new Set(e.signals.map((s) => s.layer).filter((l) => !(FIVE as string[]).includes(l)))];
  const icon = { hit: "x", mid: "eye", ok: "check", none: "minus" } as const;
  return (
    <div>
      {[...FIVE, ...extra].map((layer) => {
        const sigs = e.signals.filter((s) => s.layer === layer);
        const st = layerState(layer, sigs, e);
        return (
          <div key={layer} className={`layer${st === "none" ? "" : ` ${st}`}`}>
            <span className="st"><I name={icon[st]} /></span>
            <span className="name">{LAYERS[layer]?.[lang] ?? layer}</span>
            <span className="dim">
              {sigs.length > 0
                ? sigs.map((s, i) => <SignalLine key={`${s.id}-${i}`} s={s} />)
                : st === "ok"
                  ? <span className="faint">{t("没有信号", "No signal")}</span>
                  : <span className="faint">{t("没有信号（这一层可能没开启）", "No signal (this layer may be off)")}</span>}
            </span>
            {st === "hit" ? <Badge tone="bad" icon={null}>{t("命中", "Hit")}</Badge> : st === "mid" ? <Badge tone="warn" icon={null}>{t("有信号", "Signal")}</Badge> : <span />}
          </div>
        );
      })}
      {e.signals_left_out > 0 && <p className="faint" style={{ fontSize: 12, marginTop: 6 }}>{t(`另有 ${e.signals_left_out} 个信号没有写进事件`, `${e.signals_left_out} more signals were left out of the event`)}</p>}
    </div>
  );
}

function Verdict({ e }: { e: WafEvent }) {
  const { t } = useLang();
  const text = useReasonText();
  if (e.type === "uninspected") {
    return e.status === null
      ? <div className="verdict warn"><I name="eye" />{t("没有交给引擎判断，放行", "Passed without going to the engine")}<span className="dim">· {text(e.reason)}（{e.reason}）</span></div>
      : <div className="verdict"><I name="ban" />{t(`没有交给引擎判断，返回 ${e.status}`, `Answered ${e.status} without going to the engine`)}<span className="dim">· {text(e.reason)}（{e.reason}）</span></div>;
  }
  const layers = new Set(e.signals.map((s) => s.layer)).size;
  if (e.outcome === "blocked") return <div className="verdict"><I name="shield" />{t(`拦截，返回 ${e.verdict_status ?? "—"}`, `Blocked with ${e.verdict_status ?? "—"}`)}<span className="dim">· {t("原因", "cause")} <span className="mono">{e.cause}</span> · {t(`${layers} 层有信号`, `signals from ${layers} layers`)}</span></div>;
  if (e.outcome === "flagged") return <div className="verdict warn"><I name="eye" />{t("观察模式下只记录，本来会拦", "Recorded while observing; would block")}<span className="dim">· {t(`拦截模式下返回 ${e.verdict_status ?? "—"}`, `in block mode: ${e.verdict_status ?? "—"}`)} · {t("原因", "cause")} <span className="mono">{e.cause}</span></span></div>;
  const pass = passReason(e);
  if (pass) return <div className="verdict warn"><I name="eye" />{t("放行，但没有检查完整", "Passed, not fully inspected")}<span className="dim">· {text(pass)}</span></div>;
  return <div className="verdict ok"><I name="check" />{t("放行，没有发现问题", "Allowed; nothing found")}</div>;
}

function rateState(state: string, lang: "zh" | "en"): { text: string; tone: "bad" | "warn" | "good" | "muted" } {
  const s = RATE_STATES[state] ?? RATE_STATES.unknown!;
  return { text: RATE_STATES[state] ? s[lang] : `${s[lang]} (${state})`, tone: s.tone };
}

// One line per rule report in lists: the rule, how far over, and the state.
export function RateChips({ e }: { e: WafEvent }) {
  const { t, lang } = useLang();
  if (!e.rate?.length) return null;
  return (
    <span className="atk-rate-chips">
      {e.rate.slice(0, 2).map((r, i) => {
        const st = rateState(r.state, lang);
        return (
          <Tooltip key={`${r.rule}-${i}`} content={t(`${r.window} 秒内 ${r.count.toLocaleString()} 次，阈值 ${r.threshold.toLocaleString()}；上次报告以来超阈值 ${r.limited.toLocaleString()} 次`, `${r.count.toLocaleString()} in ${r.window} s against ${r.threshold.toLocaleString()}; ${r.limited.toLocaleString()} over since the last report`)}>
            <span className={`atk-rate-chip ${st.tone}`}><I name="pulse" /><span className="mono">{r.rule}</span><span className="num">{r.count.toLocaleString()}/{r.threshold.toLocaleString()}</span></span>
          </Tooltip>
        );
      })}
      {e.rate.length > 2 && <span className="faint">+{e.rate.length - 2}</span>}
    </span>
  );
}

function RateReports({ reports }: { reports: RateReport[] }) {
  const { t, lang } = useLang();
  return (
    <div>
      <div className="sec-t">{t("频率规则", "Rate rules")}<span className="faint">{t("这个来源在规则窗口内的请求数（近似滑动窗口，含本请求）", "This source's requests within each rule's window (approximate sliding window, this one included)")}</span></div>
      <div className="atk-rate">
        {reports.map((r, i) => {
          const st = rateState(r.state, lang);
          const ratio = r.threshold > 0 ? r.count / r.threshold : 0;
          return (
            <div key={`${r.rule}-${i}`} className="atk-rate-row">
              <span className="mono atk-rate-name">{r.rule}</span>
              <Tooltip content={t(`阈值是窗口内允许的次数；超过才处置`, `The threshold is how many the window allows; only more is acted on`)}>
                <span className="atk-rate-meter" aria-label={t(`${r.count} / ${r.threshold}`, `${r.count} of ${r.threshold}`)}>
                  <span className={`fill ${ratio > 1 ? "over" : "under"}`} style={{ width: `${Math.min(100, ratio * 100)}%` }} />
                </span>
              </Tooltip>
              <span className="num atk-rate-count">{t(`${r.count.toLocaleString()} / ${r.threshold.toLocaleString()} 次 · ${r.window} 秒`, `${r.count.toLocaleString()} / ${r.threshold.toLocaleString()} in ${r.window} s`)}</span>
              <Badge tone={st.tone} icon={null}>{st.text}</Badge>
              <Tooltip content={t("上次报告以来超过阈值的请求数，含这个请求；被每分钟上限压下的报告把数带到下一条", "Requests over the threshold since the last report, this one included; a report held back by the once-a-minute cap carries its count into the next")}>
                <span className="dim atk-rate-lim">{t(`期间超阈值 ${r.limited.toLocaleString()} 次`, `${r.limited.toLocaleString()} over since last report`)}</span>
              </Tooltip>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// Rule 3 of the brief: no raw content until an API exists that switches it on per application,
// lets administrators only see it, and audits each view.
function RawLocked() {
  const { t } = useLang();
  const [side, setSide] = useState<"req" | "res">("req");
  const notWired = t("未接入：控制面还没有原文接口", "Not wired: the control plane has no raw-content API yet");
  return (
    <div className="atk-raw">
      <div className="atk-raw-h">
        <Radio.Group type="button" size="small" value={side} onChange={(v: "req" | "res") => setSide(v)}>
          <Radio value="req">{t("请求报文", "Request")}</Radio>
          <Radio value="res">{t("响应报文", "Response")}</Radio>
        </Radio.Group>
        <span className="faint">{t("敏感头始终脱敏", "Sensitive headers are always masked")}</span>
        <span className="grow" />
        <Tooltip content={notWired}>
          <span><Button size="small" disabled icon={<I name="copy" />}>{t("复制 cURL", "Copy cURL")}</Button></span>
        </Tooltip>
      </div>
      <div className="locked">
        <I name="lock" />
        <b>{t("原文未开启", "Raw content is off")}</b>
        <span>
          {side === "req"
            ? t("查询串、请求头、请求体和命中内容默认不保存也不显示，它们常带令牌和搜索词。", "Query strings, headers, bodies and matched content are neither kept nor shown by default; they often carry tokens and search terms.")
            : t("响应报文默认不保存也不显示，它常带用户数据。", "Responses are neither kept nor shown by default; they often carry user data.")}
        </span>
        <span className="faint">{t("在应用的「高级配置」里按应用开启；只有管理员能看；每次查看都记入审计；Cookie、Authorization 等敏感头始终脱敏。", "Switched on per application in its advanced settings; administrators only; every view is audited; Cookie, Authorization and other sensitive headers stay masked.")}</span>
        <span className="atk-raw-act">
          <Tooltip content={notWired}>
            <span><Button size="small" disabled icon={<I name="eye" />}>{t("查看原文（记入审计）", "View raw (audited)")}</Button></span>
          </Tooltip>
          <NotWired hint={t("原文开关、管理员校验、查看审计和 cURL 导出都还没有接口", "No API yet for the switch, the admin check, the view audit or the cURL export")} />
        </span>
      </div>
    </div>
  );
}

function WholeRule({ namespace, route, rule }: { namespace: string; route: string; rule: number }) {
  const { t } = useLang();
  return (
    <div className="atk-callout warn">
      <I name="alert" />
      <div>
        {t(`这个信号没有参数位置，只能停用整条规则 ${rule}，会影响整条路由 ${namespace}/${route} 的所有请求，不能一键放行。`, `This signal names no parameter; only the whole rule ${rule} could go, for every request on ${namespace}/${route}, so there is no one-click exception.`)}{" "}
        <a href={href.app(namespace, route)}>{t("去应用的攻击防护配置里高级编辑", "Edit the application's protection in full")}</a>
      </div>
    </div>
  );
}

function SignalsTable({ e, onExclude }: { e: DecisionEvent; onExclude: (s: Signal) => void }) {
  const { t, lang } = useLang();
  const cat = useCategoryText();
  return (
    <Table<Signal & { k: string }>
      size="small"
      rowKey="k"
      pagination={false}
      data={e.signals.map((s, i) => ({ ...s, k: `${s.id}-${i}` }))}
      columns={[
        { title: t("层", "Layer"), render: (_: unknown, s: Signal) => <span className="nowrap">{LAYERS[s.layer]?.[lang] ?? s.layer}</span> },
        { title: t("信号", "Signal"), render: (_: unknown, s: Signal) => { const l = signalLabel(s.id, lang); return l ? <span className="atk-two"><span className="mono nowrap">{s.id}</span><small>{l}</small></span> : <span className="mono nowrap">{s.id}</span>; } },
        { title: t("类别", "Category"), render: (_: unknown, s: Signal) => <span className="nowrap">{s.category ? cat(s.category) : "—"}</span> },
        { title: t("位置", "Location"), render: (_: unknown, s: Signal) => (s.location ? <span className="mono">{s.location}</span> : <span className="faint">—</span>) },
        { title: t("置信度", "Confidence"), render: (_: unknown, s: Signal) => s.confidence ?? "—" },
        {
          title: "",
          align: "right",
          render: (_: unknown, s: Signal) =>
            e.outcome === "allowed" ? null : narrowExclusion(s) ? (
              <Button size="mini" type="text" onClick={() => onExclude(s)}>{t("这是误报", "False positive")}</Button>
            ) : proposeExclusion(s) && e.namespace && e.route ? (
              <Tooltip content={proposeExclusion(s)?.kind === "rule"
                ? t("没有参数位置，停用整条规则会影响整条路由", "No parameter; disabling the whole rule affects the whole route")
                : t("这个位置（如请求头）不在一键放行范围内，请在编辑器里确认范围", "This location (a header, say) is outside one-click exceptions; set the scope in the editor")}>
                <a className="nowrap" href={href.app(e.namespace, e.route)}>{t("高级编辑", "Edit in full")}</a>
              </Tooltip>
            ) : null,
        },
      ]}
    />
  );
}

function sameEvent(a: WafEvent, b: WafEvent): boolean {
  return a === b || (a.request_id === b.request_id && a.type === b.type && a.time === b.time);
}

function stampOf(e: WafEvent, t: T): { tone: "bad" | "warn" | "ok"; text: string } {
  if (e.type === "decision" && e.outcome === "blocked") return { tone: "bad", text: t("已拦截", "BLOCKED") };
  if (e.type === "decision" && e.outcome === "flagged") return { tone: "warn", text: t("本来会拦", "WOULD BLOCK") };
  if (wasPassed(e)) return { tone: "ok", text: t("放行", "PASSED") };
  return { tone: "bad", text: t("拒绝", "REFUSED") };
}

// This client's other events among those the page has loaded: where this one sits in its run.
function ClientTimeline({ event, related, onPick }: { event: WafEvent; related: WafEvent[]; onPick?: (e: WafEvent) => void }) {
  const { t } = useLang();
  const p = usePalette();
  const cat = useCategoryText();
  const client = event.client;
  const list = useMemo(
    () => (client ? related.filter((e) => e.client === client).sort((a, b) => a.time.localeCompare(b.time)).slice(-80) : []),
    [related, client],
  );
  const option: ChartOption = useMemo(() => {
    const pad = (v: number) => String(v).padStart(2, "0");
    const color = (e: WafEvent) =>
      sameEvent(e, event) ? p.brand : e.type === "decision" && e.outcome === "blocked" ? p.bad : e.type === "decision" && e.outcome === "flagged" ? p.warn : p.text3;
    return {
      grid: { left: 4, right: 4, top: 6, bottom: 2, containLabel: true },
      tooltip: {
        ...tooltipBase(p),
        trigger: "item",
        formatter: (x: { dataIndex: number }) => {
          const e = list[x.dataIndex];
          if (!e) return "";
          const what = e.type === "decision" ? cat(eventCategory(e)) : e.reason;
          return plainRich(`${time(e.time)}\n${what} · ${e.method} ${e.path}`);
        },
      },
      xAxis: { type: "category", data: list.map((e) => { const d = new Date(e.time); return `${pad(d.getHours())}:${pad(d.getMinutes())}`; }), ...axisBase(p), splitLine: { show: false } },
      yAxis: { type: "value", show: false, minInterval: 1 },
      series: [{
        type: "bar",
        barMaxWidth: 12,
        cursor: "pointer",
        data: list.map((e) => ({ value: e.type === "decision" ? Math.max(1, e.signals.length) : 1, itemStyle: { color: color(e), borderRadius: [2, 2, 0, 0], opacity: sameEvent(e, event) ? 1 : 0.75 } })),
      }],
    };
  }, [p, list, event, cat]);
  if (!client) return null;
  const at = list.findIndex((e) => sameEvent(e, event));
  return (
    <div>
      <div className="sec-t">
        {t("这个来源的其他事件", "This source's other events")}
        <span className="faint">
          {list.length < 2
            ? t("已加载的事件里只有这一条", "Only this one among the loaded events")
            : t(`已加载的 ${list.length} 条，这是第 ${at + 1} 条；柱高是信号数，点柱子切换`, `${list.length} loaded, this is #${at + 1}; bar height is the signal count, click to switch`)}
        </span>
      </div>
      {list.length >= 2 && (
        <>
          <EChart option={option} height={84} label={t(`这个来源已加载的 ${list.length} 条事件`, `${list.length} loaded events from this source`)} onClick={(x) => { const e = x.dataIndex === undefined ? undefined : list[x.dataIndex]; if (e && onPick) onPick(e); }} />
          <div className="legend atk-tl-legend">
            <span><i className="atk-sw cur" />{t("当前", "This one")}</span>
            <span><i className="atk-sw bad" />{t("已拦截", "Blocked")}</span>
            <span><i className="atk-sw warn" />{t("本来会拦", "Would block")}</span>
            <span><i className="atk-sw mute" />{t("其他", "Other")}</span>
          </div>
        </>
      )}
    </div>
  );
}

export function EventDrawer({ event, onClose, onClient, related = [], onPick }: {
  event: WafEvent;
  onClose: () => void;
  onClient?: (ip: string) => void;
  // Events the page has loaded, for the client's timeline; picking one shows it here.
  related?: WafEvent[];
  onPick?: (e: WafEvent) => void;
}) {
  const { t, lang } = useLang();
  const cat = useCategoryText();
  const text = useReasonText();
  const [excluding, setExcluding] = useState<Signal | null>(null);
  const [done, setDone] = useState<string | null>(null);
  // Another event picked from the timeline starts clean: a message about the last one would mislead.
  const [shownFor, setShownFor] = useState(event);
  if (shownFor !== event) {
    setShownFor(event);
    setExcluding(null);
    setDone(null);
  }
  const best = bestSignal(event);
  const bestEx = best ? narrowExclusion(best) : null;
  const title = event.type === "decision" && event.outcome !== "allowed" ? cat(eventCategory(event)) : event.type === "uninspected" ? text(event.reason) : t("事件", "Event");
  const stamp = stampOf(event, t);
  const hitLayers = event.type === "decision" ? [...new Set(event.signals.map((s) => s.layer))] : [];
  const ruleIds = event.type === "decision" ? [...new Set(event.signals.filter((s) => s.layer === "rules").map((s) => s.id))] : [];
  const places = event.type === "decision" ? [...new Set(event.signals.map((s) => s.location).filter((l): l is string => Boolean(l)))] : [];
  return (
    <Drawer
      width={920}
      onClose={onClose}
      title={<span className="atk-dh"><I name="shield" /><h2>{t("事件详情", "Event details")}</h2><span className="mono">{event.request_id}</span></span>}
      footer={
        <div className="atk-df">
          <span className="faint">
            {bestEx?.kind === "semantic"
              ? t("误报？生成只放过这类语义检测在这个参数上的例外", "False positive? Add an exception for just this semantic check on this parameter")
              : t("误报？生成只放过这条规则在这个参数上的例外", "False positive? Add an exception for just this rule on this parameter")}
          </span>
          <Tooltip content={best ? undefined : t("这个事件没有能确定为拦截原因、又能按参数排除的信号。请在上面的信号表里逐条选；停用整条规则请在应用里高级编辑", "No signal here is both the clear cause and excludable per parameter. Pick one in the signal table above; disable a whole rule in the application's full editor")}>
            <span><Button icon={<I name="undo" />} disabled={!best} onClick={() => { if (best) { setExcluding(best); setDone(null); } }}>
              {bestEx?.kind === "semantic" ? t("这是误报，按语义类别放行", "False positive: allow this check here") : t("这是误报，按参数放行", "False positive: allow this rule here")}
            </Button></span>
          </Tooltip>
          <Button type="primary" onClick={onClose}>{t("关闭", "Close")}</Button>
        </div>
      }
    >
      {done && <div className="atk-callout ok" role="status"><I name="check" /><div>{done}</div></div>}
      <div className="atk-hero">
        <Stamp tone={stamp.tone} text={stamp.text} />
        <div className="atk-hero-top">
          <span className={`atk-cat-tag ${stamp.tone}`}>{title}</span>
          <ResultBadge e={event} />
        </div>
        <div className="atk-hero-line">
          <ReqLine e={event} big />
          <Tooltip content={t("事件不保存查询串，避免把令牌和搜索词存下来", "Events do not keep the query string, so tokens and search terms are not stored")}>
            <span className="atk-q">{t("?查询串未保存", "?query not kept")}</span>
          </Tooltip>
        </div>
        <dl className="kv atk-kv">
          <dt>{t("攻击者", "Client")}</dt>
          <dd className="atk-kv-row">
            {event.client ? (
              <>
                <span className="mono">{event.client}</span>
                <CopyButton text={event.client} label={t("复制地址", "Copy address")} />
                <Tooltip content={t("到名单页把这个地址加进访问策略的拒绝名单", "Add this address to an access policy's deny list on the lists page")}>
                  <a href={href.acl("lists")}><I name="ban" />{t("加入黑名单", "Deny list")}</a>
                </Tooltip>
                {onClient && <button type="button" className="atk-link" onClick={() => onClient(event.client ?? "")}><I name="filter" />{t("该 IP 的全部事件", "All events from this IP")}</button>}
              </>
            ) : <span className="faint">{t("未知", "unknown")}</span>}
          </dd>
          {event.type === "decision" && (
            <>
              <dt>{t("命中模块", "Hit by")}</dt>
              <dd>
                {hitLayers.length ? hitLayers.map((l) => LAYERS[l]?.[lang] ?? l).join(" · ") : <span className="faint">—</span>}
                {ruleIds.length > 0 && <span className="faint mono"> · {t("规则", "rules")} {ruleIds.slice(0, 6).join(", ")}{ruleIds.length > 6 ? " …" : ""}</span>}
              </dd>
              <dt>{t("攻击位置", "Where")}</dt>
              <dd>{places.length ? <span className="atk-tags">{places.map((l) => <code key={l} className="atk-loc">{l}</code>)}</span> : <span className="faint">{t("信号没有给出位置", "The signals name no location")}</span>}</dd>
            </>
          )}
          <dt>{t("应用", "Application")}</dt><dd><AppLink e={event} /></dd>
          <dt>{t("时间", "Time")}</dt><dd className="num">{time(event.time)}</dd>
          <dt>{t("配置版本", "Config version")}</dt><dd className="mono">{event.config_version || "—"}</dd>
          <dt>{t("请求 ID", "Request ID")}</dt><dd className="atk-kv-row"><span className="mono">{event.request_id}</span><CopyButton text={event.request_id} label={t("复制请求 ID", "Copy the request ID")} /></dd>
        </dl>
      </div>
      <ClientTimeline event={event} related={related} onPick={onPick} />
      <div>
        <div className="sec-t">{event.type === "decision" && event.outcome === "blocked" ? t("为什么拦截", "Why it was blocked") : t("怎么裁决的", "How it was decided")}<span className="faint">{t("五层各自的信号，由决策层裁决", "Each layer's signals, decided by the decision layer")}</span></div>
        {event.type === "decision" ? <Layers e={event} /> : <p className="dim">{t("这个请求没有交给引擎，没有各层信号。", "This request did not go to the engine, so no layer has signals.")}</p>}
        <div style={{ marginTop: 10 }}><Verdict e={event} /></div>
      </div>
      {event.rate && event.rate.length > 0 && <RateReports reports={event.rate} />}
      {event.type === "decision" && event.signals.length > 0 && (
        <div>
          <div className="sec-t">{t("信号", "Signals")}</div>
          <SignalsTable e={event} onExclude={(s) => { setExcluding(s); setDone(null); }} />
        </div>
      )}
      <RawLocked />
      {excluding && (
        <FalsePositiveModal
          key={excluding.id}
          event={event}
          signal={excluding}
          onClose={() => setExcluding(null)}
          onDone={(msg) => { setExcluding(null); setDone(msg); Message.success(msg); }}
        />
      )}
    </Drawer>
  );
}
