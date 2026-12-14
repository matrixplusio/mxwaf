import { Tooltip } from "@arco-design/web-react";
import type { Condition, ReadOnlyPolicy, ReadOnlyPolicyKind } from "../../api/types.ts";
import { Badge, ConditionBadge } from "../../components/ui.tsx";
import { useLang } from "../../lib/i18n.tsx";
import "./apps.css";

type T = (zh: string, en: string) => string;

export interface TargetRef {
  group?: string;
  kind?: string;
  name?: string;
  namespace?: string;
  sectionName?: string;
}

// BackendPolicy and BackendTLSPolicy name targetRefs, GatewayPolicy a single targetRef.
export function targetRefsOf(spec: Record<string, unknown>): TargetRef[] {
  const many = spec.targetRefs;
  const one = spec.targetRef;
  const list = Array.isArray(many) ? many : one && typeof one === "object" ? [one] : [];
  return list.filter((x): x is TargetRef => Boolean(x) && typeof x === "object");
}

const KIND_LABEL: Record<ReadOnlyPolicyKind, [string, string, string]> = {
  backendpolicies: ["后端策略", "Backend policy", "BackendPolicy"],
  gatewaypolicies: ["网关参数", "Gateway parameters", "GatewayPolicy"],
  backendtlspolicies: ["后端 TLS", "Backend TLS", "BackendTLSPolicy"],
};

// Labels for the fields people look for; anything else shows by its own name.
const LABELS: Record<string, [string, string]> = {
  "loadBalancer.type": ["负载均衡", "Load balancing"],
  "loadBalancer.slowStart.window": ["慢启动", "Slow start"],
  "loadBalancer.consistentHash.header.name": ["一致性哈希 · 头", "Consistent hash · header"],
  "loadBalancer.consistentHash.cookie.name": ["一致性哈希 · Cookie", "Consistent hash · cookie"],
  "loadBalancer.consistentHash.cookie.ttl": ["一致性哈希 · Cookie 有效期", "Consistent hash · cookie TTL"],
  "loadBalancer.consistentHash.sourceIP": ["一致性哈希 · 来源地址", "Consistent hash · source address"],
  "circuitBreaker.maxConnections": ["熔断 · 最大连接", "Circuit breaker · connections"],
  "circuitBreaker.maxPendingRequests": ["熔断 · 等待队列", "Circuit breaker · pending"],
  "circuitBreaker.maxRequests": ["熔断 · 最大请求", "Circuit breaker · requests"],
  "circuitBreaker.maxRetries": ["熔断 · 最大重试", "Circuit breaker · retries"],
  "outlierDetection.consecutive5xx": ["异常剔除 · 连续 5xx", "Outlier · consecutive 5xx"],
  "outlierDetection.consecutiveGatewayErrors": ["异常剔除 · 连续网关错误", "Outlier · gateway errors"],
  "outlierDetection.interval": ["异常剔除 · 检查间隔", "Outlier · interval"],
  "outlierDetection.baseEjectionTime": ["异常剔除 · 剔除时长", "Outlier · ejection time"],
  "outlierDetection.maxEjectionPercent": ["异常剔除 · 最多剔除比例", "Outlier · max ejected %"],
  "healthCheck.http.path": ["健康检查 · 路径", "Health check · path"],
  "healthCheck.http.expectedStatuses": ["健康检查 · 正常状态码", "Health check · statuses"],
  "healthCheck.interval": ["健康检查 · 间隔", "Health check · interval"],
  "healthCheck.timeout": ["健康检查 · 超时", "Health check · timeout"],
  "healthCheck.healthyThreshold": ["健康检查 · 恢复次数", "Health check · healthy after"],
  "healthCheck.unhealthyThreshold": ["健康检查 · 失败次数", "Health check · unhealthy after"],
  connectTimeout: ["上游连接超时", "Upstream connect timeout"],
  idleConnectionTimeout: ["空闲连接超时", "Idle connection timeout"],
  requestHeadersTimeout: ["请求头超时", "Request headers timeout"],
  streamIdleTimeout: ["流空闲超时", "Stream idle timeout"],
  "http2.connectionWindowBytes": ["HTTP/2 连接窗口", "HTTP/2 connection window"],
  "http2.maxConcurrentStreams": ["HTTP/2 并发流", "HTTP/2 concurrent streams"],
  maxRequestHeaders: ["请求头个数上限", "Max request headers"],
  maxConnections: ["连接数上限", "Max connections"],
  "validation.caCertificateRefs": ["校验用 CA（ConfigMap）", "CA (ConfigMaps)"],
  "validation.wellKnownCACertificates": ["系统内置 CA", "Well-known CAs"],
  "validation.hostname": ["校验的主机名", "Hostname checked"],
  "validation.subjectAltNames": ["校验的 SAN", "Subject alternative names"],
};

function refText(x: Record<string, unknown>): string | null {
  if (typeof x.name !== "string") return null;
  const kind = typeof x.kind === "string" && x.kind ? `${x.kind}/` : "";
  const ns = typeof x.namespace === "string" && x.namespace ? `${x.namespace}/` : "";
  return `${kind}${ns}${x.name}`;
}

function valueText(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (typeof v !== "object") return String(v);
  if (Array.isArray(v)) {
    return v.map((x) => {
      if (x && typeof x === "object" && !Array.isArray(x)) {
        const o = x as Record<string, unknown>;
        if (typeof o.start === "number" && typeof o.end === "number") return o.start === o.end ? String(o.start) : `${o.start}-${o.end}`;
        const r = refText(o);
        if (r) return r;
        if (typeof o.type === "string" && typeof o.value === "string") return `${o.type} ${o.value}`;
        return JSON.stringify(o);
      }
      return String(x);
    }).join(", ");
  }
  return JSON.stringify(v);
}

// Every field but the target, as dotted keys. An empty object (sourceIP: {}) says "on".
export function specRows(spec: Record<string, unknown>, prefix = ""): [string, string][] {
  const out: [string, string][] = [];
  for (const [k, v] of Object.entries(spec)) {
    if (!prefix && (k === "targetRef" || k === "targetRefs")) continue;
    const key = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object" && !Array.isArray(v)) {
      const inner = specRows(v as Record<string, unknown>, key);
      out.push(...(inner.length ? inner : [[key, "on"] as [string, string]]));
    } else {
      out.push([key, valueText(v)]);
    }
  }
  return out;
}

function label(key: string, t: T): string {
  const l = LABELS[key];
  return l ? t(l[0], l[1]) : key;
}

// One read-only policy: whose, where it points, what it sets, and whether it took. `targets`
// narrows the per-target status to the ones the page is about.
export function ReadOnlyPolicyCard({ kind, policy, targets }: { kind: ReadOnlyPolicyKind; policy: ReadOnlyPolicy; targets?: (target: string) => boolean }) {
  const { t } = useLang();
  const k = KIND_LABEL[kind];
  const rows = specRows(policy.spec);
  const per = (policy.status?.targets ?? []).filter((x) => !targets || (x.target !== undefined && targets(x.target)));
  const first: Condition | undefined = policy.status?.conditions?.[0];
  return (
    <div className="ap-rule">
      <div className="hd">
        <Badge tone="info" icon={kind === "gatewaypolicies" ? "server" : kind === "backendtlspolicies" ? "lock" : "sliders"}>{t(k[0], k[1])}</Badge>
        <code>{k[2]} {policy.metadata.namespace}/{policy.metadata.name}</code>
        <Tooltip content={t("这个控制台不写这类策略", "The console does not write these policies")}><span><Badge tone="muted" icon="lock">{t("只读，用 kubectl 修改", "Read-only; change with kubectl")}</Badge></span></Tooltip>
      </div>
      <div className="ap-cfg">
        <div className="kvr"><span className="k">{t("作用对象", "Targets")}</span><span className="v mono">{targetRefsOf(policy.spec).map((r) => `${r.kind ?? "?"}/${r.name ?? "?"}${r.sectionName ? `:${r.sectionName}` : ""}`).join(", ") || "—"}</span><span /></div>
        {rows.map(([key, v]) => (
          <div className="kvr" key={key}><span className="k">{label(key, t)}</span><span className="v mono">{v === "on" ? t("开启", "on") : v}</span><span /></div>
        ))}
        {rows.length === 0 && <div className="kvr"><span className="k">{t("设置", "Settings")}</span><span className="v faint">{t("没有设置任何字段", "No field set")}</span><span /></div>}
        <div className="kvr"><span className="k">{t("状态", "Status")}</span><span className="v">
          {per.length > 0 ? per.map((x) => {
            const c = x.conditions?.[0];
            return <span key={x.target} className="ap-polstat"><span className="mono dim">{x.target}</span> <ConditionBadge c={c} />{c?.message && <span className="dim"> {c.message}</span>}</span>;
          }) : first ? <><ConditionBadge c={first} />{first.message && <span className="dim"> {first.message}</span>}</> : <span className="faint">{t("还没有状态", "No status yet")}</span>}
        </span><span /></div>
      </div>
    </div>
  );
}
