import { Tooltip } from "@arco-design/web-react";
import type { Listener, ListenerCertificate } from "../../api/types.ts";
import { Badge } from "../../components/ui.tsx";
import { certStateLabel, dateOf, daysText } from "../../lib/certs.ts";
import { useLang } from "../../lib/i18n.tsx";
import { dateTime } from "../../lib/time.ts";

// Listener cells shared by the Gateway page and an application's Gateway facts.

// served comes from the listener status once it is current, by protocol before; programmed
// is absent until the status catches up, which is not the same as refused.
export function ListenerState({ l }: { l: Listener }) {
  const { t } = useLang();
  if (!l.served) return <Tooltip content={t("网关状态说这个监听没有被接受，原因看上面的状态", "The Gateway's status says this listener is not accepted; see the conditions above")}><span><Badge tone="bad">{t("未提供", "Not served")}</Badge></span></Tooltip>;
  if (l.programmed === false) return <Tooltip content={t("已接受，还没有下发到代理（或下发失败），看网关状态", "Accepted, not yet programmed on the proxies (or refused); see the Gateway's conditions")}><span><Badge tone="warn" icon="alert">{t("未下发", "Not programmed")}</Badge></span></Tooltip>;
  if (l.programmed === true) return <Badge tone="good">{t("已下发", "Programmed")}</Badge>;
  return <Tooltip content={t("网关状态还没跟上，按协议判断会提供", "The Gateway's status has not caught up; served by protocol")}><span><Badge tone="muted">{t("提供（待确认）", "Served (unconfirmed)")}</Badge></span></Tooltip>;
}

export function RoutesFrom({ v }: { v: Listener["routesFrom"] }) {
  const { t } = useLang();
  if (!v) return <span className="faint">—</span>;
  const text = { Same: t("同命名空间", "Same namespace"), All: t("所有命名空间", "All namespaces"), Selector: t("按标签选中的命名空间", "Namespaces by label") }[v];
  return <Tooltip content={`allowedRoutes.namespaces.from: ${v}`}><span>{text}</span></Tooltip>;
}

// Beside a certificate's name on a single Gateway's page: when it expires and how that stands,
// from the API's certificateExpiry. Nothing when the API did not say.
export function CertExpiry({ e }: { e?: ListenerCertificate }) {
  const { t } = useLang();
  if (!e) return null;
  const l = certStateLabel(e.state, t);
  const when = e.notAfter ? dateOf(e.notAfter) : "";
  const left = daysText(e.daysLeft, e.state, t);
  const tip = [e.notAfter && t(`到期 ${dateTime(e.notAfter)}`, `Expires ${dateTime(e.notAfter)}`), left !== "—" && t(`剩余 ${left}`, `Left: ${left}`)].filter(Boolean).join(" · ");
  return (
    <Tooltip content={tip || l.text}>
      <span className="gw-cert-exp">
        {when && <span className="num dim">{when}</span>}
        <Badge tone={l.tone} icon={l.tone === "good" ? "check" : l.tone === "muted" ? null : "alert"}>{l.text}</Badge>
      </span>
    </Tooltip>
  );
}
