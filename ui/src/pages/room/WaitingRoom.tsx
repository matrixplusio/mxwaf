import { Alert, Button, InputNumber, Message, Modal, Radio, Table, Tooltip } from "@arco-design/web-react";
import type { ColumnProps } from "@arco-design/web-react/es/Table/interface";
import { useMemo, useState } from "react";
import type { ApiError } from "../../api/backend.ts";
import type { Page, Route, RouteSummary, WAFPolicy, WAFPolicySpec } from "../../api/types.ts";
import { RoomArt } from "../../components/art/ExtrasArt.tsx";
import { I } from "../../components/icons.tsx";
import { Async, Badge, Empty, ErrorBox, PageHead, Panel, WiredEmpty } from "../../components/ui.tsx";
import { asApiError, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { withField } from "../../lib/policy.ts";
import { href } from "../../lib/route.ts";
import { sameSpec } from "../../lib/write.ts";
import { GW, ownPolicies } from "../apps/model.ts";
import { newPolicyName, savePolicy, writeBlock } from "../apps/parts.tsx";
import { DEFAULT_IDLE_MINUTES, MAX_IDLE_MINUTES, MAX_USERS, MIN_IDLE_MINUTES, choiceOf, durationSeconds, idleText, nextRoom, roomOf, roomProblems, type Choice, type RoomView } from "./room.ts";
import "./room.css";

// Route details carry the effective view; bounded so a namespace with many routes does not
// fan out without end. Routes past it show as not read rather than as off.
const DETAIL_ROUTES = 50;

interface Row {
  summary: RouteSummary;
  route: Route | undefined;
  room: RoomView;
}

function Help() {
  const { t } = useLang();
  return (
    <section className="wr-hero">
      <div className="wr-text">
        <h2>{t("「等候室」", "Waiting room")}</h2>
        <p className="dim">{t("给一个应用设同时在线人数。大促、抢购、放票时，超出的访客先排队，后端不被冲垮，已经在里面的人不受影响。", "Give an application a number of people at once. At a sale, launch or ticket drop the rest wait their turn, so the backend holds and those inside are not affected.")}</p>
        <ul>
          <li>{t("超过人数的访客看到排队页，按到达顺序进入；空闲超过超时的人让出位置。", "Those beyond the number see a queue page and get in in arrival order; someone idle past the timeout frees a place.")}</li>
          <li>{t("每个网关代理各自计它那一份（人数 ÷ 副本数，向上取整），所以总数是近似值。", "Each proxy counts its share (the number ÷ replicas, rounded up), so the total is approximate.")}</li>
          <li>{t("接口（API）路由最好不开。原生 App 按「503 + Retry-After + Mxwaf-Queue-Ticket」协议排队重试。", "API routes are better left off. Native apps follow the 503 + Retry-After + Mxwaf-Queue-Ticket protocol to queue and retry.")}</li>
          <li>{t("它管的是负载，不是攻击：放进来的请求照常检查。挡自动程序请配合频率限制（动作选「人机验证」）。", "It manages load, not attacks: those let in are inspected as usual. Pair it with rate limits (the Challenge action) against bots.")}</li>
          <li>{t("人机验证密钥没有就绪时，等候室让所有人通过，并记事件与计数。", "When the challenge keys are not ready, the room lets everyone through and records it.")}</li>
        </ul>
        <a className="wr-link" href={href.rate}><I name="gauge" />{t("去配置频率限制", "Configure rate limits")}<I name="chev" /></a>
      </div>
      <figure className="wr-art"><RoomArt side="with" /></figure>
    </section>
  );
}

function RoomCell({ room }: { room: RoomView }) {
  const { t } = useLang();
  if (room.state === "unknown") {
    return (
      <Tooltip content={t("没有读到这条路由的生效配置（未挂到网关、本副本还没有配置，或超出一次读取的数量）", "The route's effective settings were not read (not attached, not yet configured on this replica, or past the number read at once)")}>
        <span><Badge tone="muted" icon="info">{t("未知", "Unknown")}</Badge></span>
      </Tooltip>
    );
  }
  if (room.state === "off") return <Badge tone="muted">{t("关闭", "Off")}</Badge>;
  return (
    <span className="wr-on">
      <Badge tone="good" icon="users">{t(`${room.activeUsers?.toLocaleString()} 人同时在线`, `${room.activeUsers?.toLocaleString()} at once`)}</Badge>
      {room.mixed && (
        <Tooltip content={t("这条路由的各条规则设置不同，详见应用的生效配置", "The route's rules differ; see the application's effective settings")}>
          <span><Badge tone="warn" icon="alert">{t("各规则不同", "Rules differ")}</Badge></span>
        </Tooltip>
      )}
    </span>
  );
}

function Editor({ row, policies, onClose, onSaved }: { row: Row; policies: Page<WAFPolicy>; onClose: () => void; onSaved: () => void }) {
  const { backend, info } = useApp();
  const { t } = useLang();
  const ns = row.summary.metadata.namespace;
  const name = row.summary.metadata.name;
  const own = ownPolicies(policies.items, name)[0];
  const start: WAFPolicySpec = own?.spec ?? { targetRef: { group: GW, kind: "HTTPRoute", name } };
  const current = start.waitingRoom;
  const currentIdle = current?.idleTimeout === undefined ? undefined : durationSeconds(current.idleTimeout);
  const [choice, setChoice] = useState<Choice>(choiceOf(current));
  const [users, setUsers] = useState<number | undefined>(current && current.activeUsers > 0 ? current.activeUsers : undefined);
  // A value written elsewhere in seconds is shown rounded and replaced only when saved.
  const [idle, setIdle] = useState<number | undefined>(currentIdle === undefined || currentIdle === null ? undefined : Math.round(currentIdle / 60));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  const problems = roomProblems(choice, users, idle, t);
  const spec = withField(start, "waitingRoom", nextRoom(choice, users, idle));
  const changed = !sameSpec(spec, start);
  const canSave = info.writable && changed && problems.length === 0 && !busy;
  const oddIdle = currentIdle !== undefined && (currentIdle === null || currentIdle % 60 !== 0);

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await savePolicy(backend, { policy: own, namespace: ns, route: name, spec });
      Message.success(t("已保存。生效情况以下发状态为准。", "Saved. What takes effect follows the delivery state."));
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
      style={{ width: 600 }}
      title={<span className="wr-mt"><I name="clock" />{t("等候室", "Waiting room")} · {name}</span>}
      onCancel={onClose}
      unmountOnExit
      footer={
        <div className="wr-foot">
          <a href={own ? href.policy("waf", ns, own.metadata.name) : href.policyNew("waf", ns)}>{t("高级编辑", "Full editor")} <I name="chev" /></a>
          <Button onClick={onClose}>{t("取消", "Cancel")}</Button>
          <Button type="primary" disabled={!canSave} loading={busy} onClick={() => void save()}>{t("保存", "Save")}</Button>
        </div>
      }
    >
      <div className="wr-form">
        <p className="dim">
          {own
            ? t(`修改 WAFPolicy ${ns}/${own.metadata.name}，只对这个应用生效。`, `Edits WAFPolicy ${ns}/${own.metadata.name}, for this application only.`)
            : t(`这个应用还没有自己的策略，保存时新建 WAFPolicy ${ns}/${newPolicyName(name) ?? ""}，只设置等候室。`, `This application has no policy of its own; saving creates WAFPolicy ${ns}/${newPolicyName(name) ?? ""}, setting the waiting room only.`)}
        </p>
        <label className="wr-f"><span>{t("等候室", "Waiting room")}</span>
          <Radio.Group type="button" size="small" value={choice} onChange={(v: Choice) => setChoice(v)}
            options={[{ label: t("继承", "Inherit"), value: "inherit" }, { label: t("关闭", "Off"), value: "off" }, { label: t("开启", "On"), value: "on" }]} />
          <span className="faint wr-help">
            {choice === "inherit"
              ? t("由命名空间或网关的策略决定；那里没设就是关闭。", "Left to the namespace or Gateway policy; off if none sets it.")
              : choice === "off"
                ? t("明确关闭，上层策略的等候室对这个应用也不生效。", "Off explicitly: a room set on a broader layer does not hold for this application either.")
                : t("接口（API）路由最好不开：调用方多半不会排队。", "Better left off for API routes: most callers do not queue.")}
          </span>
        </label>
        {choice === "on" && (
          <>
            <label className="wr-f"><span>{t("同时在线人数", "Active users")}</span>
              <InputNumber style={{ width: 220 }} min={1} max={MAX_USERS} precision={0} value={users} error={users !== undefined && (users < 1 || users > MAX_USERS)}
                placeholder="1 – 1,000,000" onChange={(n) => setUsers(typeof n === "number" && Number.isFinite(n) ? n : undefined)} />
              <span className="faint wr-help">{t("整个应用的人数，各代理平分（向上取整）各自计数。", "For the whole application; the proxies split it (rounded up) and each counts its share.")}</span>
            </label>
            <label className="wr-f"><span>{t("空闲超时（分钟）", "Idle timeout (minutes)")}</span>
              <InputNumber style={{ width: 220 }} min={MIN_IDLE_MINUTES} max={MAX_IDLE_MINUTES} precision={0} value={idle} placeholder={t(`${DEFAULT_IDLE_MINUTES}（默认）`, `${DEFAULT_IDLE_MINUTES} (default)`)}
                onChange={(n) => setIdle(typeof n === "number" && Number.isFinite(n) ? n : undefined)} />
              <span className="faint wr-help">{t(`多久没有请求就算离开、让出位置：${MIN_IDLE_MINUTES} 到 ${MAX_IDLE_MINUTES} 分钟，留空为 ${DEFAULT_IDLE_MINUTES} 分钟。`, `How long without a request before someone counts as gone: ${MIN_IDLE_MINUTES} to ${MAX_IDLE_MINUTES} minutes, ${DEFAULT_IDLE_MINUTES} if left empty.`)}</span>
              {oddIdle && <span className="faint wr-help">{t(`策略里现在写的是 ${current?.idleTimeout}，保存时按整分钟写入。`, `The policy now says ${current?.idleTimeout}; saving writes whole minutes.`)}</span>}
            </label>
          </>
        )}
        {problems.length > 0 && <Alert type="error" content={<ul className="wr-list">{problems.map((p) => <li key={p}>{p}</li>)}</ul>} />}
        {error && <ErrorBox error={error} />}
        {error?.status === 409 && <Button size="small" icon={<I name="refresh" />} onClick={onSaved}>{t("重新读取（放弃这里的修改）", "Reload (drops these edits)")}</Button>}
      </div>
    </Modal>
  );
}

function Rooms() {
  const { backend, namespace, info } = useApp();
  const { t } = useLang();
  const routes = useLoad(() => backend.listRoutes(namespace), [backend, namespace]);
  const names = useMemo(() => (routes.data?.items ?? []).slice(0, DETAIL_ROUTES).map((r) => r.metadata.name), [routes.data]);
  const key = names.join("\n");
  const details = useLoad(async () => {
    const got = await Promise.all(names.map((n) => backend.getRoute(namespace, n).catch(() => undefined)));
    return new Map(names.map((n, i) => [n, got[i]]));
    // eslint-disable-next-line
  }, [backend, namespace, key]);
  const policies = useLoad(() => backend.listPolicies("waf", namespace) as Promise<Page<WAFPolicy>>, [backend, namespace]);
  const [editing, setEditing] = useState<Row | null>(null);

  const reload = () => {
    routes.reload();
    details.reload();
    policies.reload();
  };

  const columns: ColumnProps<Row>[] = [
    {
      title: t("应用", "Application"),
      render: (_, r) => (
        <div className="wr-two">
          <a href={href.app(r.summary.metadata.namespace, r.summary.metadata.name)}>{r.summary.metadata.name}</a>
          <small className="mono">{(r.summary.hostnames ?? []).join(", ") || t("任意主机名", "any hostname")}</small>
        </div>
      ),
    },
    { title: t("等候室", "Waiting room"), render: (_, r) => <RoomCell room={r.room} /> },
    { title: t("空闲超时", "Idle timeout"), render: (_, r) => (r.room.state === "on" ? idleText(r.room.idleSeconds ?? null, r.room.idleRaw ?? "", t) : <span className="faint">—</span>) },
    {
      title: (
        <Tooltip content={t("每个代理各自放行的人数：人数 ÷ 副本数，向上取整。挂在多个网关上时每个网关一个值。", "How many each proxy lets in: the number ÷ replicas, rounded up. One value per Gateway when served by several.")}>
          <span className="wr-th">{t("每代理份额", "Per proxy")}<I name="info" /></span>
        </Tooltip>
      ),
      render: (_, r) => {
        if (r.room.state !== "on") return <span className="faint">—</span>;
        if (r.room.perProxy.length === 0) {
          return <Tooltip content={t("没读到份额：这条路由当前没有下发到网关的配置", "No share read: the route has no configuration delivered to a Gateway right now")}><span className="faint">?</span></Tooltip>;
        }
        return <span className="num">{r.room.perProxy.map((n) => n.toLocaleString()).join(" / ")}</span>;
      },
    },
    {
      title: t("来自", "Set by"),
      render: (_, r) => (r.room.origin ? <span className="mono wr-origin">{r.room.origin}</span> : <span className="faint">{r.room.state === "unknown" ? "—" : t("未设置", "Not set")}</span>),
    },
    {
      title: "",
      align: "right",
      render: (_, r) => {
        const blocked = info.mode === "file"
          ? t("文件模式不支持等候室。", "File mode does not support the waiting room.")
          : writeBlock(policies.data, r.summary.metadata.name, info, t) ?? (!ownPolicies(policies.data?.items ?? [], r.summary.metadata.name).length && !newPolicyName(r.summary.metadata.name) ? t("路由名太长，无法自动命名策略。", "The route name is too long to name a policy after it.") : null);
        const button = <Button size="small" icon={<I name="sliders" />} disabled={blocked !== null} onClick={() => setEditing(r)}>{t("设置", "Set up")}</Button>;
        return blocked ? <Tooltip content={blocked}><span>{button}</span></Tooltip> : button;
      },
    },
  ];

  return (
    <Async state={routes}>
      {(list) => {
        const rows: Row[] = list.items.map((s) => {
          const route = details.data?.get(s.metadata.name);
          return { summary: s, route, room: roomOf(route) };
        });
        const on = rows.filter((r) => r.room.state === "on").length;
        const more = list.items.length > DETAIL_ROUTES || Boolean(list.continue);
        return (
          <Panel
            title={t("应用", "Applications")}
            sub={details.data ? t(`${on} 个开启 · 共 ${list.items.length}${list.continue ? "+" : ""} 个`, `${on} on · ${list.items.length}${list.continue ? "+" : ""} in all`) : t("正在读取生效配置…", "Reading effective settings…")}
            flush
          >
            {more && <p className="faint wr-note">{t(`只读取了前 ${DETAIL_ROUTES} 个应用的生效配置，其余显示为「未知」，可在应用详情里查看。`, `Effective settings were read for the first ${DETAIL_ROUTES} applications only; the rest show Unknown and can be seen in each application.`)}</p>}
            {policies.error && <div className="wr-note"><ErrorBox error={policies.error} /></div>}
            <Table rowKey={(r) => `${r.summary.metadata.namespace}/${r.summary.metadata.name}`} columns={columns} data={rows} border={false} loading={details.data === undefined}
              pagination={rows.length > 20 ? { pageSize: 20 } : false}
              noDataElement={<Empty>{t("这个命名空间还没有应用。添加应用后可以在这里给它开等候室。", "No applications in this namespace yet. Once one is added, its waiting room is set here.")}</Empty>} />
            {editing && policies.data && (
              <Editor row={editing} policies={policies.data} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); reload(); }} />
            )}
          </Panel>
        );
      }}
    </Async>
  );
}

function QueueStats() {
  const { t } = useLang();
  return (
    <Panel title={<span className="wr-mt">{t("排队统计", "Queue statistics")}<span className="badge">{t("未实现", "Not implemented")}</span></span>} sub={t("排队人数、放行人数", "Queue length, admissions")}>
      <WiredEmpty
        what={t("每个应用的排队人数与放行人数", "each application's queue length and admissions")}
        missing={t("控制面还没有等候室统计接口，这里不显示任何数字；放行原因（如密钥未就绪）在事件里能查到。", "The control plane has no waiting-room statistics API yet, so no numbers are shown here; why someone was let through (keys not ready, for one) is in the events.")}
      />
    </Panel>
  );
}

export function WaitingRoom() {
  const { t } = useLang();
  return (
    <>
      <PageHead
        title={t("等候室", "Waiting room")}
        sub={t("流量高峰时让超出同时在线人数的访客排队，按顺序放行", "At peaks, queue visitors beyond a number at once and let them in in order")}
        actions={
          <Tooltip content={t("每个网关代理各自计数，人数按副本数平分。共享计数放到 1.0 之后。", "Each gateway proxy counts on its own, with the number split by replicas. Shared counting comes after 1.0.")}>
            <span className="wr-scope"><I name="server" />{t("计数方式：每副本本地", "Counting: per replica")}</span>
          </Tooltip>
        }
      />
      <Help />
      <Rooms />
      <QueueStats />
    </>
  );
}
