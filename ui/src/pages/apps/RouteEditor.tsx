import { Button, Checkbox, Input, Modal, Radio } from "@arco-design/web-react";
import { useMemo, useState } from "react";
import type { ApiError } from "../../api/backend.ts";
import type { Route } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { ErrorBox, Tip } from "../../components/ui.tsx";
import { asApiError, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { editChanges, formFromSpec, hostnameCovered, listenerChoices, routeSpec, servicesOf, splitHostnames, wizardProblems, type EditChange, type WizardForm } from "../../lib/wizard.ts";
import { RulesEditor } from "./RulesEditor.tsx";
import "../attack/attack.css";
import "./list.css";

type Gw = NonNullable<WizardForm["gateway"]>;

const gwKey = (g: Gw) => `${g.namespace}/${g.name}/${g.listener}`;

// Edits a route the API says the editor can express (route.edit.editable), starting from the
// stored spec in the form a replace takes. The write carries the version read, so a route
// changed meanwhile answers 409 rather than being overwritten. Where it attaches, which hosts
// it takes and which requests it matches are recorded as relaxations, so they ask for a tick
// first; weights alone do not.
export function RouteEditor({ route, onClose, onSaved }: { route: Route; onClose: () => void; onSaved: () => void }) {
  const { backend, info } = useApp();
  const { t } = useLang();
  const ns = route.metadata.namespace;
  const name = route.metadata.name;
  const version = route.metadata.resourceVersion;
  const spec = route.edit?.wizardSpec;
  const start = useMemo(() => (spec ? formFromSpec(spec, ns, name) : null), [spec, ns, name]);
  const [form, setForm] = useState<WizardForm | null>(start);
  const [confirmed, setConfirmed] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const gateways = useLoad(async () => (await backend.listGateways().catch(() => null))?.items ?? null, [backend]);

  if (!start || !form || !version) {
    return (
      <Modal visible unmountOnExit title={t("编辑路由", "Edit the route")} onCancel={onClose} footer={<Button onClick={onClose}>{t("关闭", "Close")}</Button>}>
        <p className="dim">{t("没有拿到可编辑的路由内容或版本，请重新读取页面。", "No editable spec or version came with the route; reload the page.")}</p>
      </Modal>
    );
  }

  // A redirect goes on HTTP listeners only: on one with TLS it would send HTTPS on to itself.
  const choices = (gateways.data ? listenerChoices(gateways.data, ns) : []).filter((c) => !start.redirect || c.protocol === "HTTP");
  const current = form.gateway;
  const startGw = start.gateway;
  // The route's own parent stays offered even where the list cannot show it (no right to
  // list Gateways, a selector, a listener-less parent).
  const options: { key: string; gw: Gw; label: string; hostname?: string }[] = [
    ...(startGw && !choices.some((c) => gwKey({ ...c.gateway, listener: c.listener }) === gwKey(startGw))
      ? [{ key: gwKey(startGw), gw: startGw, label: `${startGw.namespace}/${startGw.name} · ${startGw.listener || t("不指定监听（挂到能挂的每个监听）", "no listener named (every one it fits)")}` }]
      : []),
    ...choices.map((c) => ({ key: gwKey({ ...c.gateway, listener: c.listener }), gw: { ...c.gateway, listener: c.listener }, label: `${c.gateway.namespace}/${c.gateway.name} · ${c.listener} · ${c.protocol} ${c.port ?? ""}`, hostname: c.hostname })),
  ];
  const picked = options.find((o) => current && o.key === gwKey(current));
  const problems = wizardProblems(form);
  const changes = editChanges(start, form);
  // The editor never changes Services; a mismatch would mean a bug here, and the API refuses it.
  const servicesKept = JSON.stringify(servicesOf(start)) === JSON.stringify(servicesOf(form));
  const hosts = splitHostnames(form.hostnames);
  const uncovered = picked?.hostname ? hosts.filter((h) => !hostnameCovered(h, picked.hostname)) : [];
  const unchanged = JSON.stringify(routeSpec(start, ns)) === JSON.stringify(routeSpec(form, ns));
  const canSave = info.writable && problems.length === 0 && servicesKept && !unchanged && (changes.length === 0 || confirmed) && !busy;
  const changeText: Record<EditChange, string> = {
    gateway: t("换网关或监听器：路由会挂到别处，那里的策略与证书接管它", "Gateway or listener: the route moves, and that listener's policies and certificate take over"),
    hostnames: t("改域名：它接收的主机名变了", "Hostnames: the hosts it takes change"),
    matches: t("改匹配：它接管的请求变了，可能接走别的应用的流量", "Matches: the requests it takes change, perhaps another application's"),
  };

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await backend.replaceRoute(ns, name, version, routeSpec(form, ns), reason.trim() ? { reason: reason.trim() } : undefined);
      onSaved();
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal visible unmountOnExit style={{ width: "min(760px, calc(100vw - 32px))" }}
      title={<span className="atk-dh"><I name="route" />{t(`编辑路由 ${ns}/${name}`, `Edit route ${ns}/${name}`)}</span>}
      onCancel={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("取消", "Cancel")}</Button>
          <Button type="primary" loading={busy} disabled={!canSave} onClick={() => void save()}>{t("保存", "Save")}</Button>
        </>
      }>
      <div className="wz">
        <div className="atk-field">
          <span className="lbl">{t("网关与监听器", "Gateway and listener")}</span>
          <Radio.Group direction="vertical" value={current ? gwKey(current) : undefined}
            onChange={(k: string) => {
              const o = options.find((x) => x.key === k);
              // The parent's port belongs to the parent it was written for.
              if (o) setForm({ ...form, gateway: startGw && o.key === gwKey(startGw) ? startGw : { namespace: o.gw.namespace, name: o.gw.name, listener: o.gw.listener } });
            }}>
            {options.map((o) => <Radio key={o.key} value={o.key}><span className="mono">{o.label}</span>{o.hostname && <span className="dim"> · {o.hostname}</span>}</Radio>)}
          </Radio.Group>
          {gateways.data === null && <span className="help">{t("这个账号不能列出网关，只能保留现在的网关与监听器。", "This account cannot list Gateways, so the current one stays.")}</span>}
        </div>

        <label className="atk-field">
          <span className="lbl">{t("域名", "Hostnames")}<Tip>{t("逗号或空格分隔，最多 16 个；不填则接收监听器上的所有域名。", "Comma or space separated, at most 16; empty takes every hostname of the listener.")}</Tip></span>
          <Input value={form.hostnames} onChange={(v) => setForm({ ...form, hostnames: v })} status={problems.includes("hostnames") ? "error" : undefined} />
        </label>
        {uncovered.length > 0 && <div className="atk-callout warn"><I name="alert" /><div>{t(`监听器只接收 ${picked?.hostname}，这些域名不会生效：${uncovered.join(", ")}`, `The listener takes only ${picked?.hostname}; these will not apply: ${uncovered.join(", ")}`)}</div></div>}

        {form.redirect ? (
          <div className="atk-callout"><I name="info" /><div>{t("这条路由只做 HTTP 跳 HTTPS（301，主机和路径不变），不转发到后端。", "This route only sends HTTP on to HTTPS (301, host and path kept); it forwards to no backend.")}</div></div>
        ) : (
          <div className="atk-field">
            <span className="lbl">{t("规则", "Rules")}</span>
            <RulesEditor rules={form.rules} onChange={(rules) => setForm({ ...form, rules })} bad={(f) => problems.includes(f)} fixedBackends namespace={ns} />
          </div>
        )}

        {changes.length > 0 && (
          <div className="atk-callout warn">
            <I name="alert" />
            <div>
              <b>{t("这次修改会被审计记为放宽：", "The audit records this change as a relaxation:")}</b>
              <ul className="ap-list">{changes.map((c) => <li key={c}>{changeText[c]}</li>)}</ul>
              <Checkbox checked={confirmed} onChange={setConfirmed}>{t("我确认要这样改", "I mean to make this change")}</Checkbox>
            </div>
          </div>
        )}

        <label className="atk-field">
          <span className="lbl">{t("修改原因（写进审计，可不填）", "Reason (goes into the audit, optional)")}</span>
          <Input value={reason} maxLength={200} onChange={setReason} placeholder={t("例如：灰度 10% 到新版本", "e.g. 10% to the new version")} />
        </label>

        <details className="wz-preview">
          <summary>{t("预览将写入的路由", "Preview the route written")}</summary>
          <pre className="mono">{JSON.stringify({ metadata: { namespace: ns, name, resourceVersion: version }, spec: routeSpec(form, ns) }, null, 2)}</pre>
        </details>

        {!servicesKept && <div className="atk-callout warn"><I name="alert" /><div>{t("后端 Service 变了，接口会拒绝。换 Service 请用 kubectl。", "The backend Services changed, which the API refuses. Move Services with kubectl.")}</div></div>}
        {!info.writable && <p className="dim">{t("这个控制面是只读的，不能在这里修改。", "This control plane is read-only; nothing can be changed here.")}</p>}
        {error && <ErrorBox error={error} />}
      </div>
    </Modal>
  );
}
