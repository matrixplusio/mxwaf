import { Button, Input, Select } from "@arco-design/web-react";
import { I } from "../../components/icons.tsx";
import { Tip } from "../../components/ui.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { MAX_BACKENDS, MAX_MATCHES, MAX_RULES, emptyRule, type PathType, type RuleForm } from "../../lib/wizard.ts";

// Rules of the wizard's subset: path matches (prefix or exact) and up to four weighted
// Services. fixedBackends, for an edit: the API refuses a change of backend Services, so only
// weights change, and rules and backends are neither added nor removed.
export function RulesEditor({ rules, onChange, bad, fixedBackends, namespace }: {
  rules: RuleForm[];
  onChange: (rules: RuleForm[]) => void;
  bad: (field: string) => boolean;
  fixedBackends: boolean;
  namespace: string;
}) {
  const { t } = useLang();
  const set = (i: number, r: RuleForm) => onChange(rules.map((x, k) => (k === i ? r : x)));
  return (
    <div className="wz-rules">
      {rules.map((r, i) => {
        const total = r.backends.reduce((n, b) => n + (b.weight === "" ? 1 : Number(b.weight) || 0), 0);
        return (
          <div key={i} className={`wz-rule${bad(`paths:${i}`) || bad(`backends:${i}`) ? " bad" : ""}`}>
            <div className="wz-rule-h">
              <b>{t(`规则 ${i + 1}`, `Rule ${i + 1}`)}</b>
              {!fixedBackends && rules.length > 1 && (
                <Button size="mini" type="text" status="danger" icon={<I name="x" />} onClick={() => onChange(rules.filter((_, k) => k !== i))}>{t("删除规则", "Remove rule")}</Button>
              )}
            </div>
            <span className="lbl">{t("路径", "Paths")}</span>
            {r.paths.map((p, j) => (
              <div key={j} className="wz-line">
                <Select size="small" className="wz-ptype" value={p.type} onChange={(v: PathType) => set(i, { ...r, paths: r.paths.map((x, k) => (k === j ? { ...x, type: v } : x)) })}
                  options={[{ value: "PathPrefix", label: t("前缀", "Prefix") }, { value: "Exact", label: t("精确", "Exact") }]} />
                <Input size="small" value={p.value} status={bad(`path:${i}:${j}`) ? "error" : undefined}
                  onChange={(v) => set(i, { ...r, paths: r.paths.map((x, k) => (k === j ? { ...x, value: v.trim() } : x)) })} />
                {r.paths.length > 1 && <Button size="mini" type="text" aria-label={t("删除这个路径", "Remove this path")} icon={<I name="x" />} onClick={() => set(i, { ...r, paths: r.paths.filter((_, k) => k !== j) })} />}
              </div>
            ))}
            {r.paths.length < MAX_MATCHES && (
              <Button size="mini" type="text" icon={<I name="plus" />} onClick={() => set(i, { ...r, paths: [...r.paths, { type: "PathPrefix", value: "/" }] })}>{t("加一个路径", "Add a path")}</Button>
            )}
            <span className="lbl">{t("后端 Service", "Backend Services")}{fixedBackends && <span className="faint"> · {t("编辑时只能改权重，换 Service 请用 kubectl", "only weights change here; kubectl moves Services")}</span>}</span>
            {r.backends.map((b, j) => {
              const w = b.weight === "" ? 1 : Number(b.weight) || 0;
              return (
                <div key={j} className="wz-line">
                  <Input size="small" value={b.service} disabled={fixedBackends} placeholder="web" status={bad(`service:${i}:${j}`) ? "error" : undefined}
                    onChange={(v) => set(i, { ...r, backends: r.backends.map((x, k) => (k === j ? { ...x, service: v.trim() } : x)) })} />
                  <Input size="small" className="wz-port" value={b.port} disabled={fixedBackends} placeholder="8080" status={bad(`port:${i}:${j}`) ? "error" : undefined}
                    onChange={(v) => set(i, { ...r, backends: r.backends.map((x, k) => (k === j ? { ...x, port: v.trim() } : x)) })} />
                  <Input size="small" className="wz-weight" value={b.weight} placeholder="1" prefix={t("权重", "weight")} status={bad(`weight:${i}:${j}`) ? "error" : undefined}
                    onChange={(v) => set(i, { ...r, backends: r.backends.map((x, k) => (k === j ? { ...x, weight: v.trim() } : x)) })} />
                  <span className="dim num wz-share">{r.backends.length > 1 && total > 0 ? `${Math.round((w / total) * 100)}%` : ""}</span>
                  {!fixedBackends && r.backends.length > 1 && <Button size="mini" type="text" aria-label={t("删除这个后端", "Remove this backend")} icon={<I name="x" />} onClick={() => set(i, { ...r, backends: r.backends.filter((_, k) => k !== j) })} />}
                </div>
              );
            })}
            {!fixedBackends && r.backends.length < MAX_BACKENDS && (
              <Button size="mini" type="text" icon={<I name="plus" />} onClick={() => set(i, { ...r, backends: [...r.backends, { service: "", port: "", weight: "" }] })}>{t("加一个后端（按权重分流）", "Add a backend (split by weight)")}</Button>
            )}
            {r.backends.length > 1 && total === 0 && <span className="help warn">{t("权重全是 0，这条规则不会转发任何请求。", "Every weight is 0: this rule forwards nothing.")}</span>}
          </div>
        );
      })}
      {!fixedBackends && rules.length < MAX_RULES && (
        <Button size="small" type="outline" icon={<I name="plus" />} onClick={() => onChange([...rules, emptyRule()])}>{t("加一条规则", "Add a rule")}</Button>
      )}
      <span className="help"><Tip>{t(`后端只能是命名空间 ${namespace} 里的 Service。跨命名空间、集群外后端、过滤器与超时请用 kubectl。`, `Backends are Services of ${namespace}. Other namespaces, external backends, filters and timeouts take kubectl.`)}</Tip></span>
    </div>
  );
}
