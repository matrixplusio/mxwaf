import { Button, Tooltip } from "@arco-design/web-react";
import { AclArt } from "../../components/art/AclArt.tsx";
import { useMemo, useState } from "react";
import type { AccessPolicy } from "../../api/types.ts";
import { CountUp } from "../../components/CountUp.tsx";
import { Guide, PageTabs, WiredEmpty, useDraft } from "../../components/ui.tsx";
import { useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { href } from "../../lib/route.ts";
import { Cells } from "../stats/common.tsx";
import "./acl.css";
import { CustomRules } from "./CustomRules.tsx";
import { loadPolicyHits, startOfToday } from "./hitData.ts";
import { IpLists } from "./IpLists.tsx";
import { SAMPLE_RULES } from "./sample.ts";
import { IpGroups } from "./Groups.tsx";
import { HostGroups } from "./HostGroups.tsx";

function GroupsTab() {
  const { t } = useLang();
  const { info } = useApp();
  if (!info.ipGroups) {
    return (
      <section className="panel">
        <WiredEmpty what={t("IP 组：名称、成员与被哪些访问策略引用", "IP groups: names, members and the access policies naming them")}
          missing={info.mode === "file" ? t("文件模式不支持 IP 组", "File mode has no IP groups") : t("集群没有安装 IPGroup CRD，或控制面版本较旧", "The cluster has no IPGroup CRD, or the control plane is older")} />
      </section>
    );
  }
  return <IpGroups />;
}

// On a host the lists are part of the configuration file (gateway.access and route.access),
// edited with the site they guard; the IP groups they name are edited here.
function HostAcl() {
  const { t } = useLang();
  return (
    <>
      <section className="panel">
        <div className="state">
          <div className="state-t">
            <div>{t("主机版的黑白名单在「站点与路由」里改", "On a host, allow and deny lists are under Sites and routes")}</div>
            <div className="faint">{t("名单写在配置文件里：编辑网关设全站的放行与拒绝名单，编辑路由可再收窄；名单可按名字引用下面的 IP 组。自定义规则主机版暂不支持。", "They are part of the configuration file: edit the gateway for lists that cover every site, and a route to narrow them further; lists may name the IP groups below. Custom rules are not available on a host yet.")}</div>
          </div>
          <Button type="primary" size="small" href={href.host("sites")}>{t("去站点与路由", "Go to Sites and routes")}</Button>
        </div>
      </section>
      <HostGroups />
    </>
  );
}

export function Acl({ tab }: { tab: "rules" | "lists" | "groups" }) {
  const { info } = useApp();
  return info.hostConfig ? <HostAcl /> : <AclPage tab={tab} />;
}

function AclPage({ tab }: { tab: "rules" | "lists" | "groups" }) {
  const { t } = useLang();
  const { backend, namespace, info } = useApp();
  const draft = useDraft();
  const policies = useLoad(() => backend.listPolicies("access", namespace), [backend, namespace]);
  const [now] = useState(() => Date.now());
  const hits = useLoad(async () => (info.eventStore ? loadPolicyHits(backend, namespace, now) : null), [backend, namespace, info.eventStore, now]);
  const items = useMemo(() => (policies.data?.items ?? []) as AccessPolicy[], [policies.data]);
  const today = startOfToday(now);
  const hitsToday = hits.data ? hits.data.events.filter((e) => Date.parse(e.time) >= today).length : undefined;
  const ruleHits = SAMPLE_RULES.reduce((n, r) => n + r.hits, 0);
  const num = (v: number | undefined, why: string) => (v === undefined ? <Tooltip content={why}><span className="faint">—</span></Tooltip> : <CountUp value={v} />);
  const loading = t("读取中", "Loading");
  return (
    <>
      <PageTabs active={tab} items={[
        { key: "rules", label: t("自定义规则", "Custom rules"), href: href.acl("rules") },
        { key: "lists", label: t("IP 名单", "IP lists"), href: href.acl("lists") },
        { key: "groups", label: t("IP 组", "IP groups"), href: href.acl("groups") },
      ]} />
      <Guide
        id="acl"
        title={t("「黑白名单」", "Allow and deny lists")}
        points={[
          t("在检测之前生效：拒绝名单里的来源直接拒绝，设了放行名单就只放行名单里的地址。", "Applied before detection: sources on a deny list are refused, and an allow list, when set, lets only its addresses through."),
          t("IP 名单写在访问策略里，保存后由控制面下发到网关，可按命名空间、网关或路由生效。", "IP lists live in access policies; once saved, the control plane sends them to the Gateways, per namespace, Gateway or route."),
          t("被拒绝的请求记成事件，可在「IP 名单」页的命中记录里按来源或逐条查看。", "Refused requests are recorded as events; see them by source or one by one under Hits on the IP lists tab."),
        ]}
        action={tab !== "lists" ? <Button type="primary" size="small" href={href.acl("lists")}>{t("去配置 IP 名单", "Configure IP lists")}</Button> : undefined}
        art={<AclArt />}
      />
      <Cells items={[
        { icon: "list", label: t("访问策略", "Access policies"), value: policies.data ? <CountUp value={items.length} /> : num(undefined, loading) },
        { icon: "check", iconTone: "ok", label: t("放行条目", "Allow entries"), value: policies.data ? <CountUp value={items.reduce((n, p) => n + (p.spec.allow?.length ?? 0), 0)} /> : num(undefined, loading) },
        { icon: "ban", iconTone: "bad", label: t("拒绝条目", "Deny entries"), value: policies.data ? <CountUp value={items.reduce((n, p) => n + (p.spec.deny?.length ?? 0), 0)} /> : num(undefined, loading) },
        {
          icon: "shield",
          iconTone: "warn",
          label: <a className="acl-kpi-lnk" href={href.acl("lists")}>{t("今日命中", "Hits today")}</a>,
          value: num(hitsToday, info.eventStore ? loading : t("没有配事件存储，查不到命中", "No event store, so hits cannot be read")),
          unit: hits.data?.capped ? t("（已读取部分）", " (of what was read)") : undefined,
          hint: t("今天被访问策略拒绝的请求，来自事件存储", "Requests refused by an access policy today, from the event store"),
        },
        {
          icon: "pulse",
          label: t("自定义规则命中", "Custom rule hits"),
          value: draft ? <CountUp value={ruleHits} /> : num(undefined, t("自定义规则还没有接口，没有命中计数", "Custom rules have no API, so there is no hit count")),
          notWired: true,
        },
      ]} />
      {tab === "rules" ? <CustomRules /> : tab === "lists" ? <IpLists state={policies} hits={hits} onSaved={policies.reload} /> : <GroupsTab />}
    </>
  );
}
