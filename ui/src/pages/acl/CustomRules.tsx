import { Button, Input, Modal, Radio, Select, Switch, Table, Tooltip } from "@arco-design/web-react";
import type { ColumnProps } from "@arco-design/web-react/es/Table/interface";
import { useMemo, useState } from "react";
import { I } from "../../components/icons.tsx";
import { Badge, Empty, NoApi, NotWired, Panel, WiredEmpty, useDraft } from "../../components/ui.tsx";
import { CopyButton } from "../attack/overview.tsx";
import { RingLegend, Trend } from "../stats/widgets.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { SAMPLE_RULES, ruleHourly, type Cond, type Field, type ListRule, type Op } from "./sample.ts";

type T = (zh: string, en: string) => string;

const FIELDS: Field[] = ["ip", "group", "region", "path", "host", "ua", "method", "header"];
const OPS: Record<Field, Op[]> = {
  ip: ["in", "notIn"],
  group: ["in", "notIn"],
  region: ["in", "notIn"],
  path: ["prefix", "equals", "contains", "regex"],
  host: ["equals", "prefix", "contains"],
  ua: ["contains", "equals", "regex"],
  method: ["equals"],
  header: ["contains", "equals"],
};

function fieldName(f: Field, t: T): string {
  return {
    ip: t("源 IP", "Source IP"),
    group: t("IP 组", "IP group"),
    region: t("地区", "Region"),
    path: t("路径", "Path"),
    host: t("域名", "Host"),
    ua: "User-Agent",
    method: t("方法", "Method"),
    header: t("请求头", "Header"),
  }[f];
}

function opName(o: Op, t: T): string {
  return {
    in: t("属于", "in"),
    notIn: t("不属于", "not in"),
    equals: t("等于", "equals"),
    prefix: t("前缀匹配", "starts with"),
    contains: t("包含", "contains"),
    regex: t("正则匹配", "matches"),
  }[o];
}

function condText(groups: Cond[][], t: T): string {
  return groups.map((g) => g.map((c) => `${fieldName(c.field, t)} ${opName(c.op, t)} ${c.value}`).join(t(" 且 ", " and "))).join(t(" 或 ", " or "));
}

function shortTime(iso: string): string {
  const d = new Date(iso);
  return `${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")} ${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

const blank = (): Cond => ({ field: "ip", op: "in", value: "" });

// Conditions in a group all match (AND); any group matches (OR).
function RuleModal({ rule, rules, onClose }: { rule: ListRule | null; rules: ListRule[]; onClose: () => void }) {
  const { t } = useLang();
  const [kind, setKind] = useState<ListRule["kind"]>(rule?.kind ?? "deny");
  const [name, setName] = useState(rule?.name ?? "");
  const [groups, setGroups] = useState<Cond[][]>(rule ? structuredClone(rule.groups) : [[blank()]]);
  const [enabled, setEnabled] = useState(rule?.enabled ?? true);
  const setCond = (gi: number, ci: number, c: Cond) => setGroups(groups.map((g, i) => (i === gi ? g.map((x, j) => (j === ci ? c : x)) : g)));
  const removeCond = (gi: number, ci: number) => {
    const next = groups.map((g, i) => (i === gi ? g.filter((_, j) => j !== ci) : g)).filter((g) => g.length > 0);
    setGroups(next.length ? next : [[blank()]]);
  };
  return (
    <Modal
      visible
      style={{ width: 720 }}
      title={<span className="acl-modal-t"><I name="list" />{rule ? t("编辑规则", "Edit rule") : t("添加规则", "Add rule")}<NotWired hint={t("名单规则还没有接口，提交不会生效", "No API for list rules yet; submitting would do nothing")} /></span>}
      onCancel={onClose}
      unmountOnExit
      footer={
        <>
          <Button onClick={onClose}>{t("取消", "Cancel")}</Button>
          <Tooltip content={t("未接入：控制面还没有名单规则接口", "Not wired: the control plane has no API for list rules")}>
            <span><Button type="primary" disabled>{t("提交并下发", "Submit and apply")}</Button></span>
          </Tooltip>
        </>
      }
    >
      <div className="acl-form">
        <div className="row c2">
          <label className="acl-field"><span>{t("类型", "Type")}</span>
            <Radio.Group type="button" value={kind} onChange={(v: ListRule["kind"]) => setKind(v)} options={[{ label: t("白名单", "Allow"), value: "allow" }, { label: t("黑名单", "Deny"), value: "deny" }]} />
          </label>
          <label className="acl-field"><span>{t("插入位置", "Position")}</span>
            <Select defaultValue="first" options={[{ label: t("首位", "First"), value: "first" }, { label: t("末位", "Last"), value: "last" }]} />
          </label>
        </div>
        <label className="acl-field"><span>{t("名称", "Name")}</span><Input value={name} maxLength={64} onChange={setName} /></label>
        <div className="acl-field">
          <span>{t("条件", "Conditions")} <span className="faint">{t("同组内全部满足，任一组满足即命中", "All in a group must match; any group matching is a hit")}</span></span>
          {groups.map((g, gi) => (
            <div key={gi} className="acl-group-wrap">
              {gi > 0 && <div className="acl-or">{t("或者", "or")}</div>}
              <div className="acl-cond">
                {g.map((c, ci) => (
                  <div key={ci} className="acl-cond-item">
                    {ci > 0 && <span className="acl-and">{t("并且", "and")}</span>}
                    <div className="acl-row3">
                      <Select size="small" value={c.field} onChange={(f: Field) => setCond(gi, ci, { field: f, op: OPS[f][0] ?? "equals", value: c.value })} options={FIELDS.map((f) => ({ label: fieldName(f, t), value: f }))} />
                      <Select size="small" value={c.op} onChange={(o: Op) => setCond(gi, ci, { ...c, op: o })} options={OPS[c.field].map((o) => ({ label: opName(o, t), value: o }))} />
                      <Input size="small" value={c.value} maxLength={256} onChange={(v) => setCond(gi, ci, { ...c, value: v })} />
                      <Button size="small" type="text" aria-label={t("删除条件", "Remove condition")} icon={<I name="x" />} onClick={() => removeCond(gi, ci)} />
                    </div>
                  </div>
                ))}
                <div><Button size="small" type="text" icon={<I name="plus" />} onClick={() => setGroups(groups.map((x, i) => (i === gi ? [...x, blank()] : x)))}>{t("添加「并且」条件", "Add an AND condition")}</Button></div>
              </div>
            </div>
          ))}
          <div><Button size="small" icon={<I name="plus" />} onClick={() => setGroups([...groups, [blank()]])}>{t("添加条件组", "Add a condition group")}</Button></div>
        </div>
        <div className="row c2">
          <label className="acl-field"><span>{t("作用范围", "Scope")}</span>
            <Select defaultValue={rule?.scope ?? "*"} options={[{ label: t("全部应用", "All applications"), value: "*" }, ...[...new Set(rules.map((r) => r.scope).filter((s) => s !== "*"))].map((s) => ({ label: s, value: s }))]} />
          </label>
          <label className="acl-field"><span>{t("有效期", "Lifetime")}</span>
            <Select defaultValue="forever" options={[{ label: t("永久", "Forever"), value: "forever" }, { label: t("2 小时", "2 hours"), value: "2h" }, { label: t("1 天", "1 day"), value: "1d" }, { label: t("7 天", "7 days"), value: "7d" }]} />
          </label>
        </div>
        <label className="acl-check"><Switch size="small" checked={enabled} onChange={setEnabled} />{t("立即启用", "Enable now")}</label>
      </div>
    </Modal>
  );
}

export function CustomRules() {
  const { t } = useLang();
  // Sample rules only with the sample backend; a real control plane has no list rule API.
  const draft = useDraft();
  const rules = useMemo(() => (draft ? SAMPLE_RULES : []), [draft]);
  const [kind, setKind] = useState<"all" | ListRule["kind"]>("all");
  const [q, setQ] = useState("");
  const [editing, setEditing] = useState<ListRule | "new" | null>(null);
  const rows = useMemo(() => {
    const n = q.trim().toLowerCase();
    return rules.filter((r) => (kind === "all" || r.kind === kind) && (!n || r.name.toLowerCase().includes(n) || r.id.toLowerCase().includes(n) || condText(r.groups, t).toLowerCase().includes(n)));
  }, [rules, kind, q, t]);
  const soon = rules.filter((r) => r.expires && Date.parse(r.expires) - Date.now() < 2 * 3600_000).length;
  const notWired = t("未接入：名单规则还没有接口", "Not wired: no API for list rules");
  const columns: ColumnProps<ListRule>[] = [
    { title: t("顺序", "Order"), width: 64, render: (_, r) => <span className="faint num">⋮⋮ {rules.indexOf(r) + 1}</span> },
    { title: t("状态", "State"), width: 72, render: (_, r) => <Tooltip content={notWired}><span><Switch size="small" checked={r.enabled} disabled /></span></Tooltip> },
    { title: t("类型", "Type"), width: 88, render: (_, r) => r.kind === "deny" ? <Badge tone="bad" icon="ban">{t("黑名单", "Deny")}</Badge> : <Badge tone="good">{t("白名单", "Allow")}</Badge> },
    { title: t("名称", "Name"), width: 190, render: (_, r) => <div className="acl-two"><b>{r.name}</b><small className="mono">{r.id}</small></div> },
    { title: t("条件", "Conditions"), render: (_, r) => <span className="dim acl-cond-text">{condText(r.groups, t)}{r.expires && <span className="faint"> · {t("2 小时后过期", "expires in 2 hours")}</span>}</span> },
    { title: t("范围", "Scope"), width: 150, render: (_, r) => (r.scope === "*" ? t("全部应用", "All applications") : r.scope) },
    { title: t("今日命中", "Hits today"), width: 150, align: "right", sorter: (a, b) => a.hits - b.hits, render: (_, r) => <span className="acl-hitcell"><Spark values={ruleHourly(r)} kind={r.kind} /><span className="num">{r.hits.toLocaleString()}</span></span> },
    { title: t("更新", "Updated"), width: 120, render: (_, r) => <div className="acl-two"><span>{r.by}</span><Tooltip content={new Date(r.updated).toLocaleString()}><small className="num">{shortTime(r.updated)}</small></Tooltip></div> },
    {
      title: "",
      width: 110,
      align: "right",
      render: (_, r) => (
        <span className="acl-row-act">
          <CopyButton text={r.id} label={t("复制规则 ID", "Copy the rule ID")} />
          <Button size="mini" type="text" onClick={() => setEditing(r)}>{t("编辑", "Edit")}</Button>
          <Tooltip content={notWired}><span><Button size="mini" type="text" status="danger" disabled>{t("删除", "Delete")}</Button></span></Tooltip>
        </span>
      ),
    },
  ];
  return (
    <>
      <NoApi what={t("自定义名单规则", "Custom list rules")} />
      <RuleCharts rules={rules} wired={Boolean(draft)} soon={soon} />
      <section className="panel">
        <div className="toolbar">
          <Radio.Group type="button" size="small" value={kind} onChange={(v: typeof kind) => setKind(v)} options={[{ label: t("全部", "All"), value: "all" }, { label: t("白名单", "Allow"), value: "allow" }, { label: t("黑名单", "Deny"), value: "deny" }]} />
          <Input allowClear size="small" style={{ width: 220 }} prefix={<I name="search" />} placeholder={t("名称、IP、条件", "Name, IP, condition")} value={q} onChange={setQ} />
          <NotWired />
          <span className="grow" />
          <span className="faint acl-hint">{t("按顺序匹配，先命中先生效", "Matched in order; the first hit decides")}</span>
          <Tooltip content={notWired}><span><Button size="small" disabled icon={<I name="download" />}>{t("导入", "Import")}</Button></span></Tooltip>
          <Button size="small" type="primary" icon={<I name="plus" />} onClick={() => setEditing("new")}>{t("添加规则", "Add rule")}</Button>
        </div>
        <Table rowKey="id" columns={columns} data={rows} pagination={false} border={false} rowClassName={(r) => (r.enabled ? "" : "acl-off")} noDataElement={draft
          ? <Empty kind="filter">{t("没有匹配的规则。换个名称、IP 或条件片段，或切回「全部」。", "No rule matches. Try another name, address or condition, or switch back to All.")}</Empty>
          : <WiredEmpty what={t("按顺序匹配的白名单与黑名单规则，以及每条的今日命中", "Allow and deny rules in match order, with hits today for each")} missing={t("控制面还没有名单规则接口", "The control plane has no list rule API yet")} />} />
      </section>
      {editing !== null && <RuleModal rule={editing === "new" ? null : editing} rules={rules} onClose={() => setEditing(null)} />}
    </>
  );
}

// Hours over the last day as small bars; the numbers beside it are the totals.
function Spark({ values, kind }: { values: number[]; kind: ListRule["kind"] }) {
  const max = Math.max(1, ...values);
  return (
    <span className={`acl-spark ${kind}`} aria-hidden="true">
      {values.map((v, i) => <i key={i} style={{ height: `${Math.max(6, (v / max) * 100)}%` }} />)}
    </span>
  );
}

function RuleCharts({ rules, wired, soon }: { rules: ListRule[]; wired: boolean; soon: number }) {
  const { t } = useLang();
  const [now] = useState(() => Date.now());
  const step = 3_600_000;
  const times = Array.from({ length: 24 }, (_, i) => new Date(Math.floor(now / step) * step - (23 - i) * step).toISOString());
  const sum = (kind: ListRule["kind"]) => rules.filter((r) => r.kind === kind).map(ruleHourly).reduce((a, b) => a.map((x, i) => x + (b[i] ?? 0)), new Array<number>(24).fill(0));
  const ranked = [...rules].filter((r) => r.hits > 0).sort((a, b) => b.hits - a.hits);
  const total = ranked.reduce((n, r) => n + r.hits, 0);
  const on = rules.filter((r) => r.enabled).length;
  return (
    <div className="row acl-charts">
      <Panel title={t("规则命中趋势", "Rule hits over time")} sub={wired ? t(`近 24 小时 · ${rules.length} 条规则，${on} 条启用${soon ? `，${soon} 条即将过期` : ""}`, `Last 24 hours · ${rules.length} rules, ${on} on${soon ? `, ${soon} expiring soon` : ""}`) : t("近 24 小时", "Last 24 hours")} actions={<NotWired />}>
        {wired
          ? <Trend times={times} step={step} series={[{ name: t("黑名单", "Deny"), values: sum("deny"), color: 0 }, { name: t("白名单", "Allow"), values: sum("allow"), color: 1 }]} height={190} label={t("示例：每小时规则命中", "Sample: rule hits per hour")} />
          : <WiredEmpty what={t("白名单与黑名单规则每小时的命中", "Allow and deny rule hits per hour")} missing={t("控制面还没有名单规则接口", "The control plane has no list rule API yet")} />}
      </Panel>
      <Panel title={t("命中分布", "Hits by rule")} sub={t("今日，按规则", "Today, by rule")} actions={<NotWired />}>
        {wired
          ? <RingLegend outer={ranked.map((r) => ({ key: r.id, label: r.name, count: r.hits }))} center={{ value: total.toLocaleString(), label: t("次命中", "hits") }} label={t("示例：各规则今日命中", "Sample: hits per rule today")} />
          : <WiredEmpty what={t("各规则今日命中的占比", "Each rule's share of hits today")} missing={t("控制面还没有名单规则接口", "The control plane has no list rule API yet")} />}
      </Panel>
    </div>
  );
}
