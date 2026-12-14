import { Button, Switch, Table, Tooltip } from "@arco-design/web-react";
import { useMemo, useState, type ReactNode } from "react";
import type { NamespaceQuota, QuotaUse, QuotaView } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { Badge, Empty, LoadError, Panel, Skeleton } from "../../components/ui.tsx";
import { useApp, useLoad, type Loaded } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { columnsOf, comparePressure, find, nearOrOver, orderKinds, overText, percentText, quotaFailure, quotaLabel, usage, usedText, worstFirst } from "./quotas.ts";

// How namespaces stand against the control plane's processing quotas. Administrators of all
// namespaces see the platform (totals, then every namespace); a tenant sees the namespace
// picked in the top bar. Kubernetes mode only.

export function Quotas() {
  const { info, account, demo } = useApp();
  if (info.mode === "file") return <Unavailable />;
  // The server judges again: the platform's view is a cluster-wide list of WAF policies.
  if (demo || account?.allNamespaces) return <Platform />;
  return <Tenant />;
}

function Unavailable() {
  const { t } = useLang();
  return <Empty kind="wired"><b>{t("不可用", "Not available")}</b><div>{t("这个控制面没有配额用量（文件模式，或控制面版本较旧）。", "This control plane reports no quota usage (file mode, or an older control plane).")}</div></Empty>;
}

// The quota answers' failures, before the usual error box: not available, not allowed
// (calmly), too many at once.
function QuotaState({ state, children }: { state: Loaded<QuotaView>; children: (v: QuotaView) => ReactNode }) {
  const { t } = useLang();
  if (state.error) {
    const f = quotaFailure(state.error.status);
    if (f === "unavailable") return <Unavailable />;
    if (f === "busy") {
      return (
        <Empty kind="quiet">
          <b>{t("请求太多，稍后再试", "Too many requests; try again shortly")}</b>
          <div><Button size="small" icon={<I name="refresh" />} onClick={state.reload}>{t("重试", "Retry")}</Button></div>
        </Empty>
      );
    }
    return <LoadError error={state.error} />;
  }
  if (state.data === undefined) return <Skeleton rows={4} />;
  return <>{children(state.data)}</>;
}

function Explain() {
  const { t } = useLang();
  return (
    <p className="faint qt-explain">
      <I name="info" />
      {t("超过配额时，最新创建的对象不生效（状态写着 OverQuota），不会因此无防护放行；需要更多请找平台管理员调高配额。", "Past a quota, the newest objects are not applied (their status says OverQuota), and nothing is let through unprotected for it; ask the platform administrator to raise the quota if you need more.")}
    </p>
  );
}

// One quota: used / limit, a thin bar, and what is left out.
function Cell({ q, title }: { q: QuotaUse; title?: boolean }) {
  const { t } = useLang();
  const u = usage(q);
  const over = overText(q, t);
  const pct = percentText(u);
  return (
    <div className={`qt-cell ${u.level}`}>
      {title && <span className="qt-l">{quotaLabel(q.kind, t)}</span>}
      <span className="qt-n">
        <span className="num">{usedText(q, t)}</span>
        {q.limit > 0 ? <span className="num qt-pct">{pct}</span> : <span className="faint">{t("不限", "No limit")}</span>}
      </span>
      <span className="qt-bar" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(u.bar)} aria-label={quotaLabel(q.kind, t)}><i style={{ width: `${u.bar}%` }} /></span>
      {over && <Tooltip content={over.tip}><span className="qt-over"><Badge tone="bad" icon="alert">{over.badge}</Badge></span></Tooltip>}
    </div>
  );
}

function Platform() {
  const { backend } = useApp();
  const state = useLoad(() => backend.quota(null), [backend]);
  // Not allowed the platform's view (a viewer, say): the picked namespace's, as for a tenant.
  if (state.error && quotaFailure(state.error.status) === "forbidden") return <Tenant />;
  return <QuotaState state={state}>{(v) => <PlatformView v={v} reload={state.reload} loading={state.loading} />}</QuotaState>;
}

function PlatformView({ v, reload, loading }: { v: QuotaView; reload: () => void; loading: boolean }) {
  const { t } = useLang();
  const [onlyNear, setOnlyNear] = useState(false);
  const kinds = useMemo(() => columnsOf(v.namespaces), [v.namespaces]);
  const all = useMemo(() => worstFirst(v.namespaces), [v.namespaces]);
  const rows = onlyNear ? all.filter(nearOrOver) : all;
  const near = all.filter(nearOrOver).length;
  const total = v.total ?? [];
  const byKind = new Map(total.map((q) => [q.kind, q]));
  return (
    <>
      {total.length > 0 && (
        <Panel title={t("全平台", "Platform")} sub={t("控制面整体的上限", "Limits of the whole control plane")} actions={<Button size="small" type="text" icon={<I name="refresh" />} loading={loading} onClick={reload}>{t("刷新", "Refresh")}</Button>}>
          <div className="qt-grid">
            {orderKinds(byKind.keys()).map((k) => <Cell key={k} q={byKind.get(k)!} title />)}
          </div>
        </Panel>
      )}
      <Panel
        title={<>{t("按命名空间", "By namespace")} <span className="faint set-count">{t(`（${all.length} 个，${near} 个接近或超过）`, `(${all.length}, ${near} near or over)`)}</span></>}
        sub={t("列出持有任何受配额限制对象的命名空间", "Namespaces holding anything a quota counts")}
        actions={<label className="set-check"><Switch size="small" checked={onlyNear} onChange={setOnlyNear} />{t("只看接近或超过上限", "Near or over limit only")}</label>}
        flush
      >
        <div className="set-pad"><Explain /></div>
        {rows.length === 0 ? (
          <Empty kind={onlyNear ? "quiet" : "records"}>{onlyNear ? t("没有命名空间接近或超过配额。", "No namespace is near or over a quota.") : t("还没有命名空间持有受配额限制的对象。", "No namespace holds anything a quota counts yet.")}</Empty>
        ) : (
          <Table
            rowKey="namespace"
            data={rows}
            border={false}
            pagination={rows.length > 20 ? { pageSize: 20, size: "small" } : false}
            scroll={{ x: 180 + kinds.length * 150 }}
            columns={[
              { title: t("命名空间", "Namespace"), fixed: "left", width: 180, sorter: (a: NamespaceQuota, b: NamespaceQuota) => a.namespace.localeCompare(b.namespace), render: (_: unknown, r: NamespaceQuota) => <b className="mono">{r.namespace}</b> },
              ...kinds.map((k) => ({
                title: quotaLabel(k, t),
                width: 150,
                sorter: (a: NamespaceQuota, b: NamespaceQuota) => comparePressure(find(a, k), find(b, k)),
                render: (_: unknown, r: NamespaceQuota) => {
                  const q = find(r, k);
                  return q ? <Cell q={q} /> : <span className="faint">—</span>;
                },
              })),
            ]}
          />
        )}
      </Panel>
    </>
  );
}

function Tenant() {
  const { t } = useLang();
  const { backend, namespace } = useApp();
  const state = useLoad(() => backend.quota(namespace), [backend, namespace]);
  return (
    <Panel title={<>{t("配额用量", "Quota usage")} <span className="faint set-count mono">{namespace}</span></>} sub={t("当前命名空间（在顶栏切换）", "The namespace picked in the top bar")} actions={<Button size="small" type="text" icon={<I name="refresh" />} loading={state.loading} onClick={state.reload}>{t("刷新", "Refresh")}</Button>}>
      <Explain />
      <QuotaState state={state}>
        {(v) => {
          const row = v.namespaces.find((n) => n.namespace === namespace) ?? v.namespaces[0];
          if (!row || row.quotas.length === 0) return <Empty kind="quiet">{t("这个命名空间没有配额信息。", "No quota information for this namespace.")}</Empty>;
          const byKind = new Map(row.quotas.map((q) => [q.kind, q]));
          return <div className="qt-grid">{orderKinds(byKind.keys()).map((k) => <Cell key={k} q={byKind.get(k)!} title />)}</div>;
        }}
      </QuotaState>
    </Panel>
  );
}
