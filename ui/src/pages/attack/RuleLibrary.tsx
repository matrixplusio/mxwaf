import { Button, Input, Select, Table, Tooltip } from "@arco-design/web-react";
import { useMemo, useState } from "react";
import { RulesArt } from "../../components/art/RulesArt.tsx";
import { CountUp } from "../../components/CountUp.tsx";
import { I } from "../../components/icons.tsx";
import { Async, Badge, Empty, Guide, NotWired, PageHead, Panel, Tip } from "../../components/ui.tsx";
import type { AnyPolicy, InventoryRule, Signal, WAFPolicySpec } from "../../api/types.ts";
import { useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { ruleImpact } from "../../lib/policy.ts";
import { href } from "../../lib/route.ts";
import { Cells } from "../stats/common.tsx";
import { RankList, RingLegend } from "../stats/widgets.tsx";
import { Incomplete } from "./events.tsx";
import { Dot } from "./overview.tsx";
import { hitsBy, loadDecisions, sinceHours } from "./rulesEvents.ts";
import "./attack.css";
import "./rules.css";

// CRS files by rule-id range. The inventory carries ids and tags, not messages, so the
// family is the most specific name the UI can state as fact.
const FAMILIES: [number, number, string, string, string][] = [
  [901000, 901999, "init", "初始化", "Initialisation"],
  [905000, 905999, "exceptions", "通用例外", "Common exceptions"],
  [911000, 911999, "method", "请求方法限制", "Method enforcement"],
  [913000, 913999, "scanner", "扫描器识别", "Scanner detection"],
  [920000, 920999, "protocol", "协议规范", "Protocol enforcement"],
  [921000, 921999, "protocol-attack", "协议攻击", "Protocol attack"],
  [922000, 922999, "multipart", "multipart 攻击", "Multipart attack"],
  [930000, 930999, "lfi", "本地文件包含", "Local file inclusion"],
  [931000, 931999, "rfi", "远程文件包含", "Remote file inclusion"],
  [932000, 932999, "rce", "远程命令执行", "Remote code execution"],
  [933000, 933999, "php", "PHP 注入", "PHP injection"],
  [934000, 934999, "generic", "通用攻击", "Generic attack"],
  [941000, 941999, "xss", "跨站脚本", "XSS"],
  [942000, 942999, "sqli", "SQL 注入", "SQL injection"],
  [943000, 943999, "fixation", "会话固定", "Session fixation"],
  [944000, 944999, "java", "Java 攻击", "Java attack"],
  [949000, 949999, "evaluation", "请求异常评分", "Request anomaly evaluation"],
  [950000, 958999, "leakage", "响应数据泄露", "Response data leakage"],
  [959000, 959999, "evaluation-out", "响应异常评分", "Response anomaly evaluation"],
  [980000, 980999, "correlation", "关联统计", "Correlation"],
];

const OTHER = "__other";
const HOURS = 24;

function family(id: number): { key: string; zh: string; en: string } {
  const f = FAMILIES.find(([lo, hi]) => id >= lo && id <= hi);
  return f ? { key: f[2], zh: f[3], en: f[4] } : { key: "other", zh: "其他", en: "Other" };
}

function paranoia(r: InventoryRule): number | null {
  for (const tag of r.tags ?? []) {
    const m = /^paranoia-level\/(\d)$/.exec(tag);
    if (m) return Number(m[1]);
  }
  return null;
}

function ruleOf(s: Signal): string | null {
  if (s.layer !== "rules") return null;
  // The engine writes the bare id; older samples spelled it "rule-<id>".
  const m = /^(?:rule-)?(\d+)$/.exec(s.id);
  return m ? (m[1] ?? null) : null;
}

type Role = "blocks" | "control" | "scores";

function role(r: InventoryRule): Role {
  return r.blocks ? "blocks" : r.control ? "control" : "scores";
}

interface Row extends InventoryRule {
  fam: { key: string; zh: string; en: string };
  pl: number | null;
  excludedBy: { name: string; how: string }[];
  hits: number | undefined;
}

// Which policies switch a rule off, wholly or for some parameters.
function exclusions(policies: AnyPolicy[]): Map<number, { name: string; how: string }[]> {
  const out = new Map<number, { name: string; how: string }[]>();
  const add = (id: number, name: string, how: string) => out.set(id, [...(out.get(id) ?? []), { name, how }]);
  for (const p of policies) {
    const s = p.spec as WAFPolicySpec;
    for (const id of s.excludedRules ?? []) add(id, p.metadata.name, "");
    for (const x of s.excludedTargets ?? []) add(x.rule, p.metadata.name, x.target);
  }
  return out;
}

function RoleBadge({ r }: { r: InventoryRule }) {
  const { t } = useLang();
  const x = role(r);
  if (x === "blocks") return <Tooltip content={t("这条规则自己就会做出拦截（如异常评分汇总）", "This rule blocks by itself (an anomaly evaluation, say)")}><span><Badge tone="bad" icon="shield">{t("做出拦截", "Blocks")}</Badge></span></Tooltip>;
  if (x === "control") return <Tooltip content={t("控制规则：改变后续检查的方式，不直接计分", "A control rule: changes how later checks run, scores nothing itself")}><span><Badge tone="info" icon="sliders">{t("控制", "Control")}</Badge></span></Tooltip>;
  return <Tooltip content={t("命中后加异常分，分数过线才拦", "Adds to the anomaly score; blocks only once the score is over")}><span><Badge tone="muted" icon="pulse">{t("计分", "Scores")}</Badge></span></Tooltip>;
}

function PlBadge({ pl }: { pl: number | null }) {
  const { t } = useLang();
  if (pl === null) return <Tooltip content={t("清单没有标等级", "The inventory gives no level")}><span className="faint">—</span></Tooltip>;
  return <Tooltip content={t(`防护等级 ${pl}：等级越高越严，误报也越多`, `Paranoia level ${pl}: higher is stricter, with more false positives`)}><span className={`rb-pl p${pl}`}>PL{pl}</span></Tooltip>;
}

function Expanded({ r }: { r: Row }) {
  const { t, lang } = useLang();
  return (
    <div className="rb-exp">
      <dl className="kv rb-kv">
        <dt>{t("类别", "Category")}</dt><dd>{r.fam[lang]}</dd>
        <dt>{t("阶段", "Phase")}</dt><dd>{r.phase ?? "—"}</dd>
        <dt>{t("严重度", "Severity")}</dt><dd>{r.severity ?? "—"}</dd>
        <dt>{t("标签", "Tags")}</dt>
        <dd>{(r.tags ?? []).length ? <span className="atk-tags">{(r.tags ?? []).map((x) => <code key={x} className="atk-loc">{x}</code>)}</span> : <span className="faint">{t("清单里没有标签", "No tags in the inventory")}</span>}</dd>
        {(r.releases ?? []).length > 0 && <><dt>{t("放行", "Releases")}</dt><dd className="mono">{r.releases?.join(", ")}</dd></>}
        {(r.agrees ?? []).length > 0 && <><dt>{t("一致", "Agrees")}</dt><dd className="mono">{r.agrees?.join(", ")}</dd></>}
        <dt>{t("排除它", "Excluding it")}</dt>
        <dd>{ruleImpact(r) === "none" ? t("不削弱防护：它不拦截、不控制、不放行别的检查。", "Does not weaken: it neither blocks, controls nor releases other checks.") : t("会放宽防护：它会拦截、控制或放行别的检查，排除前确认范围。", "Relaxes protection: it blocks, controls or releases other checks; check the scope before excluding.")}</dd>
      </dl>
    </div>
  );
}

export function RuleLibrary() {
  const { backend, namespace, info } = useApp();
  const { t, lang } = useLang();
  // Only the Gateways serving this namespace's routes; others may run a different rule set.
  const gateways = useLoad(async () => {
    const routes = await backend.listRoutes(namespace);
    const keys = new Set<string>();
    for (const r of routes.items) for (const g of r.gateways ?? []) if (g.gateway.name) keys.add(`${g.gateway.namespace ?? r.metadata.namespace}/${g.gateway.name}`);
    if (keys.size > 0) return { list: [...keys].sort(), serving: true };
    const all = await backend.listGateways();
    return { list: all.items.map((g) => `${g.metadata.namespace}/${g.metadata.name}`), serving: false };
  }, [backend, namespace]);
  const [chosen, setChosen] = useState("");
  const list = gateways.data?.list ?? [];
  const gw = list.includes(chosen) ? chosen : list[0];
  const [gwNs, gwName] = gw ? gw.split("/") : [];
  const inv = useLoad(async () => (gwNs && gwName ? backend.getRules(gwNs, gwName) : null), [backend, gwNs, gwName]);
  const policies = useLoad(() => backend.listPolicies("waf", namespace), [backend, namespace]);
  const since = useMemo(() => sinceHours(HOURS), []);
  const decisions = useLoad(async () => (info.eventStore ? loadDecisions(backend, namespace, since) : null), [backend, namespace, since, info.eventStore]);
  const [q, setQ] = useState("");
  const [fam, setFam] = useState("");
  const [pl, setPl] = useState<string>("");
  const [eff, setEff] = useState<string>("");

  const hits = useMemo(() => (decisions.data ? hitsBy(decisions.data.items, ruleOf) : null), [decisions.data]);
  const capped = Boolean(decisions.data?.capped);
  const excl = useMemo(() => exclusions(policies.data?.items ?? []), [policies.data]);
  const all: Row[] = useMemo(
    () => (inv.data?.rules ?? []).map((r) => ({ ...r, fam: family(r.id), pl: paranoia(r), excludedBy: excl.get(r.id) ?? [], hits: hits ? hits.get(String(r.id)) ?? 0 : undefined })),
    [inv.data, excl, hits],
  );
  // Five largest families get colours in rank order, the rest share grey: ring, legend and dots agree.
  const fams = useMemo(() => {
    const m = new Map<string, { key: string; zh: string; en: string; n: number }>();
    for (const r of all) m.set(r.fam.key, { ...r.fam, n: (m.get(r.fam.key)?.n ?? 0) + 1 });
    return [...m.values()].sort((a, b) => b.n - a.n || a.key.localeCompare(b.key));
  }, [all]);
  const top = fams.slice(0, 5);
  const colour = (key: string) => { const i = top.findIndex((f) => f.key === key); return i < 0 ? 5 : i; };
  const inFam = (r: Row) => !fam || (fam === OTHER ? colour(r.fam.key) === 5 : r.fam.key === fam);
  const rows = useMemo(() => {
    const n = q.trim().toLowerCase();
    return all.filter((r) =>
      inFam(r) &&
      (!pl || (pl === "none" ? r.pl === null : r.pl === Number(pl))) &&
      (!eff || (eff === "excluded" ? r.excludedBy.length > 0 : eff === "hit" ? (r.hits ?? 0) > 0 : role(r) === eff)) &&
      (!n || String(r.id).includes(n) || r.fam[lang].toLowerCase().includes(n) || (r.tags ?? []).some((x) => x.toLowerCase().includes(n))));
    // inFam reads fam and the colour ranks, both covered by the deps.
    // eslint-disable-next-line
  }, [all, q, fam, pl, eff, lang, fams]);
  const maxHits = Math.max(1, ...all.map((r) => r.hits ?? 0));

  const conflict = inv.error?.status === 409;
  const ge = capped ? <small>≥</small> : null;
  return (
    <>
      <PageHead
        title={t("规则库", "Rule library")}
        sub={t("网关正在跑的 CRS 核心规则集", "The CRS core rule set a Gateway runs")}
        actions={
          <Select style={{ width: 240 }} value={gw} onChange={(v: string) => setChosen(v)} placeholder={t("网关", "Gateway")} prefix={<I name="server" />}
            options={list.map((k) => ({ label: k, value: k }))} />
        }
      />
      <Guide
        id="rules"
        title={t("「规则库」", "Rule library")}
        points={[
          t("规则层按 OWASP 核心规则集（CRS）检查请求：大多数规则命中后只加异常分，分数过线后由评分规则做出拦截。", "The rules check requests against the OWASP Core Rule Set: most rules add to an anomaly score on a match, and an evaluation rule blocks once the score is over the line."),
          t("防护等级（PL1–PL4）越高，检查越严，误报也越多；应用的「防护强度」决定跑到哪一级。", "Higher paranoia levels (PL1–PL4) check more strictly and give more false positives; an application's strength decides how far up it runs."),
          t("规则本身不在这里改。某条规则误报时，在应用的 WAF 策略里加排除项，最好只排除到具体参数。", "Rules are not edited here. When a rule misfires, add an exclusion in the application's WAF policy, ideally for one parameter only."),
        ]}
        action={<Button type="primary" size="small" onClick={() => { location.hash = href.semantic; }}>{t("语义分析", "Semantic analysis")}</Button>}
        art={<RulesArt />}
      />
      {gateways.data && !gateways.data.serving && list.length > 0 && <p className="faint" style={{ fontSize: 12 }}>{t("这个命名空间的路由还没有挂到网关上，列出的是所有能看到的网关。", "No route here is attached to a Gateway yet, so every visible Gateway is listed.")}</p>}
      {conflict && <div className="atk-callout warn"><I name="alert" /><div>{t("规则清单和这个网关实际跑的规则对不上，所以不显示。", "The inventory does not match the rules this Gateway runs, so it is not shown.")}</div></div>}
      <Async state={gateways}>
        {() => list.length === 0 ? <Panel><Empty>{t("看不到任何网关，没有规则清单可读。网关部署并被控制面接管后，它跑的规则会列在这里。", "No Gateway is visible, so there is no inventory to read. Once a Gateway is deployed and managed, the rules it runs are listed here.")}</Empty></Panel> : (
          <Async state={conflict ? { ...inv, error: undefined, data: null } : inv} rows={8}>
            {(d) => d && (
              <>
                {decisions.data && <Incomplete reasons={decisions.data.incomplete} />}
                <Cells items={[
                  { icon: "list", label: t("运行中的规则", "Rules running"), value: <CountUp value={d.rules.length} />, unit: (d.not_running ?? []).length ? t(` · ${(d.not_running ?? []).length} 条没运行`, ` · ${(d.not_running ?? []).length} not running`) : undefined, hint: t(`来自 ${d.sources.length} 个规则文件；没运行的列在页面底部`, `From ${d.sources.length} rule files; those not running are listed at the bottom`) },
                  { icon: "shield", iconTone: "bad", label: t("做出拦截", "Blocking"), value: <CountUp value={all.filter((r) => r.blocks).length} />, hint: t("自己做出拦截的规则；其余只计分或控制", "Rules that block by themselves; the rest score or control") },
                  {
                    icon: "gauge",
                    label: t("按防护等级", "By paranoia level"),
                    value: (
                      <span className="rb-pls">
                        {[1, 2, 3, 4].map((n) => <button type="button" key={n} className={pl === String(n) ? "on" : ""} onClick={() => setPl(pl === String(n) ? "" : String(n))}><small>PL{n}</small>{all.filter((r) => r.pl === n).length}</button>)}
                        <Tooltip content={t("清单没有标等级的规则", "Rules the inventory gives no level")}><button type="button" className={pl === "none" ? "on" : ""} onClick={() => setPl(pl === "none" ? "" : "none")}><small>{t("未标", "n/a")}</small>{all.filter((r) => r.pl === null).length}</button></Tooltip>
                      </span>
                    ),
                  },
                  { icon: "minus", iconTone: "warn", label: t("在本命名空间被排除", "Excluded here"), value: policies.data ? <CountUp value={all.filter((r) => r.excludedBy.length > 0).length} /> : "—", hint: policies.error ? t("读不到 WAF 策略", "WAF policies could not be read") : undefined },
                  { icon: "pulse", label: t("24 小时内命中的规则", "Rules hit in 24 h"), value: hits ? <>{ge}<CountUp value={all.filter((r) => (r.hits ?? 0) > 0).length} /></> : "—", hint: hits ? undefined : t("没有事件存储，无法统计", "No event store, so nothing to count") },
                ]} />
                <div className="row c2">
                  <Panel title={t("规则类别分布", "Rules by category")} sub={t("按规则文件归类；点类别筛选下表", "By rule file; click to filter the table")}>
                    {all.length === 0 ? <Empty>{t("清单里没有规则。", "The inventory has no rules.")}</Empty> : (
                      <RingLegend
                        label={t(`按类别的规则数，共 ${all.length} 条`, `Rules by category, ${all.length} in all`)}
                        outer={[
                          ...top.map((f) => ({ key: f.key, label: f[lang], count: f.n })),
                          ...(fams.length > 5 ? [{ key: OTHER, label: t("其他", "Other"), count: fams.slice(5).reduce((n, f) => n + f.n, 0) }] : []),
                        ]}
                        center={{ value: all.length.toLocaleString(), label: t("条规则", "rules") }}
                        onPick={(k) => setFam(fam === k ? "" : k)}
                      />
                    )}
                  </Panel>
                  <Panel title={t("命中最多的规则", "Most hit rules")} sub={t("近 24 小时，按命中的请求数；点规则在下表里找到它", "Last 24 h, by requests matched; click to find it below")}>
                    {!hits ? (
                      decisions.error ? <p className="faint">{t("读不到事件，命中数不显示。", "Events could not be read, so hits are not shown.")}</p>
                        : info.eventStore ? <p className="faint">{t("正在读取……", "Loading…")}</p>
                          : <Empty>{t("这个控制面没有事件存储，无法按规则统计命中。配置事件存储后这里会列出命中最多的规则。", "This control plane has no event store, so hits per rule cannot be counted. With one configured, the most hit rules are listed here.")}</Empty>
                    ) : (
                      <>
                        <RankList
                          tone="s2"
                          rows={all.filter((r) => (r.hits ?? 0) > 0).sort((a, b) => (b.hits ?? 0) - (a.hits ?? 0)).map((r) => ({ key: String(r.id), label: <span className="rb-rk"><span className="mono">{r.id}</span><span className="faint">{r.fam[lang]}</span></span>, title: `${r.id} ${r.fam[lang]}`, count: r.hits ?? 0 }))}
                          onPick={(k) => { setQ(k); setFam(""); setPl(""); setEff(""); }}
                          empty={t("近 24 小时没有规则命中。", "No rule matched in the last 24 hours.")}
                          initial={6}
                        />
                        {capped && <p className="atk-partial"><I name="info" />{t("事件太多，只统计了已读取的部分，数字是下限。", "Too many events; only those read are counted, so these are floors.")}</p>}
                      </>
                    )}
                  </Panel>
                </div>
                <div className="panel">
                  <div className="atk-filters">
                    <Input size="small" allowClear style={{ width: 220 }} prefix={<I name="search" />} placeholder={t("规则号、名称或标签", "Id, name or tag")} value={q} onChange={setQ} />
                    <Select size="small" style={{ width: 190 }} value={fam} onChange={(v: string) => setFam(v ?? "")}
                      options={[{ label: t("全部类别", "All categories"), value: "" }, ...fams.map((f) => ({ label: `${f[lang]} · ${f.n}`, value: f.key })), ...(fams.length > 5 ? [{ label: t("其他（灰色）", "Other (grey)"), value: OTHER }] : [])]} />
                    <Select size="small" style={{ width: 130 }} value={pl} onChange={(v: string) => setPl(v ?? "")}
                      options={[{ label: t("全部等级", "All levels"), value: "" }, ...[1, 2, 3, 4].map((n) => ({ label: `PL${n}`, value: String(n) })), { label: t("未标等级", "No level"), value: "none" }]} />
                    <Select size="small" style={{ width: 150 }} value={eff} onChange={(v: string) => setEff(v ?? "")}
                      options={[
                        { label: t("全部作用", "Any role"), value: "" },
                        { label: t("做出拦截", "Blocks"), value: "blocks" },
                        { label: t("控制", "Control"), value: "control" },
                        { label: t("计分", "Scores"), value: "scores" },
                        { label: t("本命名空间已排除", "Excluded here"), value: "excluded" },
                        { label: t("24 小时内命中", "Hit in 24 h"), value: "hit" },
                      ]} />
                    <span className="grow" />
                    <span className="faint" style={{ fontSize: 12 }}>{t(`${rows.length} / ${all.length} 条`, `${rows.length} / ${all.length} rules`)}</span>
                    <Tooltip content={t("未接入：没有批量开关规则的接口。停用规则请在应用的 WAF 策略里加排除项。", "Not wired: no API switches rules in bulk. Exclude a rule in the application's WAF policy instead.")}>
                      <span><Button size="small" disabled>{t("批量启用 / 停用", "Enable / disable in bulk")}</Button></span>
                    </Tooltip>
                    <NotWired hint={t("批量开关没有接口", "No API for bulk switching")} />
                  </div>
                  <Table<Row>
                    className="atk-table static rb-table"
                    rowKey="id"
                    data={rows}
                    expandedRowRender={(r) => <Expanded r={r} />}
                    expandProps={{ expandRowByClick: true }}
                    noDataElement={<Empty kind="filter">{t("没有符合筛选的规则。清除搜索或筛选再看。", "No rule matches the filters. Clear the search or filters.")}</Empty>}
                    pagination={{ pageSize: 50, hideOnSinglePage: true, size: "small", showTotal: true }}
                    columns={[
                      { title: t("规则号", "Id"), sorter: (a: Row, b: Row) => a.id - b.id, render: (_: unknown, r: Row) => <span className="rb-id"><Dot i={colour(r.fam.key)} /><span className="mono">{r.id}</span></span> },
                      {
                        title: t("名称", "Name"),
                        render: (_: unknown, r: Row) => (
                          <span className="atk-two"><span>{r.fam[lang]}</span><small className="mono rb-tags">{(r.tags ?? []).filter((x) => !x.startsWith("paranoia-level/")).slice(0, 3).join(" ") || "—"}</small></span>
                        ),
                      },
                      { title: t("防护等级", "Level"), render: (_: unknown, r: Row) => <PlBadge pl={r.pl} /> },
                      { title: t("作用", "Role"), render: (_: unknown, r: Row) => <RoleBadge r={r} /> },
                      {
                        title: t("排除它", "Excluding it"),
                        render: (_: unknown, r: Row) => (ruleImpact(r) === "none" ? <Badge tone="good">{t("不削弱", "Does not weaken")}</Badge> : <Badge tone="warn" icon="alert">{t("会放宽", "Relaxes")}</Badge>),
                      },
                      {
                        title: t("在本命名空间", "In this namespace"),
                        render: (_: unknown, r: Row) =>
                          r.excludedBy.length === 0 ? <span className="rb-on"><i />{t("生效", "Active")}</span> : (
                            <span className="atk-tags">
                              {r.excludedBy.map((x, i) => (
                                <Tooltip key={`${x.name}-${x.how}-${i}`} content={x.how ? t(`只对 ${x.how} 停用，点击打开策略`, `Off for ${x.how} only; click to open the policy`) : t("整条停用，点击打开策略", "Off entirely; click to open the policy")}>
                                  <a href={href.policy("waf", namespace, x.name)} onClick={(ev) => ev.stopPropagation()}><Badge tone="warn" icon="minus">{x.name}{x.how ? ` · ${x.how}` : ""}</Badge></a>
                                </Tooltip>
                              ))}
                            </span>
                          ),
                      },
                      {
                        title: t("24 小时命中", "Hits, 24 h"),
                        align: "right",
                        sorter: (a: Row, b: Row) => (a.hits ?? 0) - (b.hits ?? 0),
                        render: (_: unknown, r: Row) => r.hits === undefined ? <span className="faint">—</span> : (
                          <Tooltip content={t(`近 24 小时有 ${capped ? "至少 " : ""}${r.hits} 个请求命中这条规则`, `${capped ? "At least " : ""}${r.hits} requests matched this rule in 24 h`)}>
                            <span className="rb-hits"><span className="num">{r.hits ? r.hits.toLocaleString() : <span className="faint">0</span>}</span><span className="tr"><span className="fl" style={{ width: `${(r.hits / maxHits) * 100}%` }} /></span></span>
                          </Tooltip>
                        ),
                      },
                    ]}
                  />
                  <div className="atk-note">
                    <span>{t("点行展开看全部标签", "Click a row for all its tags")}</span>
                    <Tip>{t("名称按 CRS 规则文件归类：清单只有规则号和标签，没有规则说明。", "Names come from the CRS file each id belongs to: the inventory holds ids and tags, not descriptions.")}</Tip>
                    {policies.data?.continue && <span>{t("策略太多没有列全，排除情况可能不完整。", "Too many policies to list; exclusions shown may be incomplete.")}</span>}
                    {policies.error && <span>{t("读不到 WAF 策略，排除情况不显示。", "WAF policies could not be read, so exclusions are not shown.")}</span>}
                  </div>
                </div>
                {(d.not_running ?? []).length > 0 && (
                  <Panel title={t("没有运行的规则", "Rules not running")} sub={t("这些规则不会命中，评估覆盖面时要算上", "These never match; count them when judging coverage")}>
                    <div className="rb-nr">
                      {d.not_running?.map((r, i) => <div key={`${r.id}-${i}`}><I name="minus" /><span className="mono">{r.id ?? "—"}</span><span className="dim">{r.reason}</span></div>)}
                    </div>
                  </Panel>
                )}
              </>
            )}
          </Async>
        )}
      </Async>
    </>
  );
}
