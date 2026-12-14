import { Table, Tooltip } from "@arco-design/web-react";
import type { RouteKind, RouteSummary } from "../../api/types.ts";
import { Async, Badge, Empty, Panel } from "../../components/ui.tsx";
import { useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { href } from "../../lib/route.ts";
import { ModeBadge } from "./parts.tsx";

type OtherKind = Exclude<RouteKind, "HTTPRoute">;

const OTHER: OtherKind[] = ["GRPCRoute", "TLSRoute", "TCPRoute"];

// The namespace's routes of the kinds other than HTTPRoute, read-only: TLS and TCP routes
// forward without the WAF, gRPC routes are inspected but have no application page yet.
export function OtherRoutes() {
  const { backend, namespace, info } = useApp();
  const { t } = useLang();
  const kinds = OTHER.filter((k) => info.routeKinds?.includes(k));
  const key = kinds.join(",");
  const state = useLoad(async () => {
    const got = await Promise.all(kinds.map((k) => backend.listKindRoutes(k, namespace).then((p) => ({ kind: k, page: p, error: undefined }), (e: unknown) => ({ kind: k, page: undefined, error: e instanceof Error ? e.message : String(e) }))));
    return got;
    // eslint-disable-next-line
  }, [backend, namespace, key]);
  if (kinds.length === 0) return null;
  return (
    <Panel title={t("其他路由", "Other routes")} sub={t(`命名空间 ${namespace} 的 ${kinds.join("、")}，只读；TLS、TCP 路由直接转发，不过 WAF`, `${kinds.join(", ")} in ${namespace}, read-only; TLS and TCP routes forward without the WAF`)} flush>
      <Async state={state}>
        {(lists) => {
          const rows = lists.flatMap((l) => (l.page?.items ?? []).map((r) => ({ ...r, kind: r.kind ?? l.kind })));
          const failed = lists.filter((l) => l.error);
          const partial = lists.some((l) => l.page?.continue);
          return (
            <>
              {failed.map((l) => <p key={l.kind} className="faint ls-pad">{t(`读取 ${l.kind} 失败：${l.error}`, `Reading ${l.kind} failed: ${l.error}`)}</p>)}
              {partial && <p className="faint ls-pad">{t("路由较多，只看了前几页。", "Only the first pages of routes were read.")}</p>}
              <Table rowKey={(r: RouteSummary) => `${r.kind}/${r.metadata.name}`} data={rows} pagination={rows.length > 20 ? { pageSize: 20, size: "small" } : false} hover border={false}
                noDataElement={<Empty>{t(`命名空间 ${namespace} 里没有这些种类的路由。`, `No routes of these kinds in ${namespace}.`)}</Empty>}
                columns={[
                  { title: t("种类", "Kind"), dataIndex: "kind", width: 120, render: (v: string) => <span className="ap-tag">{v}</span> },
                  { title: t("名称", "Name"), dataIndex: "metadata.name", render: (_: unknown, r: RouteSummary) => <span className="mono">{r.metadata.name}</span> },
                  { title: t("域名", "Hosts"), dataIndex: "hostnames", render: (v?: string[]) => <span className="mono">{(v ?? []).join(", ") || "—"}</span> },
                  { title: t("网关与监听", "Gateway and listeners"), dataIndex: "gateways", render: (_: unknown, r: RouteSummary) => (r.gateways ?? []).length === 0 ? <span className="faint">{t("未挂接", "Not attached")}</span> : (
                    <span className="ls-gws">
                      {(r.gateways ?? []).map((g) => {
                        const gns = g.gateway.namespace ?? r.metadata.namespace;
                        return (
                          <span key={`${gns}/${g.gateway.name}`} className="ls-gw">
                            {g.gateway.name ? <a className="mono" href={href.gateway(gns, g.gateway.name)}>{gns}/{g.gateway.name}</a> : <span className="mono">?</span>}
                            <span className="dim mono">{g.sectionNames ? g.sectionNames.join(", ") : t("全部监听", "all listeners")}</span>
                            {g.accepted === false && <Badge tone="bad">{t("未被接受", "Not accepted")}</Badge>}
                          </span>
                        );
                      })}
                    </span>
                  ) },
                  { title: t("WAF", "WAF"), dataIndex: "waf", render: (_: unknown, r: RouteSummary) => {
                    if (r.kind !== "GRPCRoute") return <Tooltip content={t("直接转发，不过 WAF；IP 名单与行为层封禁对它不生效", "Forwarded without the WAF; access lists and behaviour bans do not apply")}><span className="faint">{t("不检查", "Not inspected")}</span></Tooltip>;
                    const modes = r.gateways?.flatMap((g) => g.wafModes ?? []) ?? [];
                    const set = [...new Set(modes)];
                    return set.length === 0 ? <span className="faint">—</span> : <ModeBadge mode={set.length === 1 ? set[0] : "mixed"} />;
                  } },
                ]} />
            </>
          );
        }}
      </Async>
    </Panel>
  );
}
