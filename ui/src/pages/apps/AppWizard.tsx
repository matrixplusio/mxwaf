import { Button, Checkbox, Input, Modal, Radio, Select, Switch } from "@arco-design/web-react";
import { useState } from "react";
import type { ApiError } from "../../api/backend.ts";
import type { RouteSummary, WAFPolicySpec } from "../../api/types.ts";
import { I } from "../../components/icons.tsx";
import { ErrorBox, Tip } from "../../components/ui.tsx";
import { asApiError, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import "../attack/attack.css";
import "./list.css";
import { emptyRule, hostnameClashes, hostnameCovered, listenerChoices, redirectChoices, redirectName, routeSpec, splitHostnames, wizardProblems, type ListenerChoice, type WizardForm } from "../../lib/wizard.ts";
import { RulesEditor } from "./RulesEditor.tsx";

const GW = "gateway.networking.k8s.io";

function choiceKey(c: { gateway: { namespace: string; name: string }; listener: string }): string {
  return `${c.gateway.namespace}/${c.gateway.name}/${c.listener}`;
}

// Adds an application: an HTTPRoute of the wizard's subset on one listener, and, unless
// unticked, a WAF policy for it in Observe mode (watch first, block later). Certificates are
// the listeners' own: the wizard picks a listener, it never touches a Gateway or a Secret.
export function AppWizard({ existing, onClose, onDone }: { existing: RouteSummary[]; onClose: () => void; onDone: (name: string) => void }) {
  const { backend, namespace, info } = useApp();
  const { t } = useLang();
  const gateways = useLoad(async () => {
    try {
      return { items: (await backend.listGateways()).items, error: null };
    } catch (e) {
      // An account of some namespaces may not list Gateways: it types the listener in.
      return { items: [], error: asApiError(e) };
    }
  }, [backend]);
  const [form, setForm] = useState<WizardForm>({ name: "", gateway: null, hostnames: "", rules: [emptyRule()] });
  const [manual, setManual] = useState({ namespace: "", name: "", listener: "" });
  const [withPolicy, setWithPolicy] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [policyMade, setPolicyMade] = useState(false);
  const [routeMade, setRouteMade] = useState(false);
  const [redirectOn, setRedirectOn] = useState(true);
  const [redirectListener, setRedirectListener] = useState("");

  const choices: ListenerChoice[] = gateways.data ? listenerChoices(gateways.data.items, namespace) : [];
  const typed = gateways.data !== undefined && choices.length === 0;
  const picked = typed ? (manual.name ? { ...manual, namespace: manual.namespace || namespace } : null) : form.gateway;
  const full: WizardForm = { ...form, gateway: picked };
  // Taken names fail at the route, after the policy was made: said here first.
  const choice = choices.find((c) => picked && choiceKey(c) === choiceKey({ gateway: picked, listener: picked.listener }));
  const taken = !policyMade && existing.some((r) => r.metadata.name === form.name);
  // HTTP sent on to HTTPS, as a second route on an HTTP listener of the same Gateway. Offered
  // only where the list shows both; a typed listener's protocol is not known.
  const httpChoices = typed ? [] : redirectChoices(choices, form.gateway);
  // HTTPS off 443 beside an HTTP listener: said why no redirect is offered.
  const offPort = !typed && httpChoices.length === 0 && choice?.protocol === "HTTPS" && choice.port !== 443
    && choices.some((c) => c.gateway.namespace === choice.gateway.namespace && c.gateway.name === choice.gateway.name && c.protocol === "HTTP");
  const redirecting = redirectOn && httpChoices.length > 0;
  const httpListener = httpChoices.find((c) => c.listener === redirectListener)?.listener ?? httpChoices[0]?.listener ?? "";
  const redirectForm: WizardForm = { name: redirectName(form.name), gateway: picked && { namespace: picked.namespace, name: picked.name, listener: httpListener }, hostnames: form.hostnames, rules: [], redirect: true };
  const redirectTaken = redirecting && existing.some((r) => r.metadata.name === redirectForm.name);
  const redirectProblems = redirecting ? [...wizardProblems(redirectForm).map((p) => `redirect-${p}`), ...(redirectTaken ? ["redirect-taken"] : [])] : [];
  const problems = [...(routeMade ? [] : wizardProblems(full)), ...(taken && !routeMade ? ["taken"] : []), ...redirectProblems];
  const hosts = splitHostnames(form.hostnames);
  const uncovered = choice ? hosts.filter((h) => !hostnameCovered(h, choice.hostname)) : [];
  const clashes = hostnameClashes(hosts, existing.map((r) => ({ name: r.metadata.name, hostnames: r.hostnames })), form.name);
  const spec = routeSpec(full, namespace);
  // Marked once something is typed, so an empty form does not open in red.
  const typedAny = form.name !== "" || form.rules.some((r) => r.backends.some((b) => b.service !== "" || b.port !== ""));
  const bad = (field: string) => (typedAny ? problems.includes(field) : false);

  // The policy first: a route that is live before its policy would go uninspected if the
  // policy then failed. A policy whose route does not exist yet waits, harmlessly.
  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      if (withPolicy && !policyMade) {
        // No mode: the route takes what the namespace or the Gateway asks (Block stays Block),
        // and the default, Observe, where nothing does.
        const policy: WAFPolicySpec = { targetRef: { group: GW, kind: "HTTPRoute", name: form.name } };
        await backend.createPolicy("waf", namespace, `${form.name}-waf`, policy, { reason: "add-application wizard" });
        setPolicyMade(true);
      }
      if (!routeMade) {
        await backend.createRoute(namespace, form.name, spec);
        setRouteMade(true);
      }
      // A failed redirect leaves the application in place: it serves HTTPS, and the redirect
      // is retried here or added later.
      if (redirecting) await backend.createRoute(namespace, redirectForm.name, routeSpec(redirectForm, namespace));
      onDone(form.name);
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      visible
      unmountOnExit
      style={{ width: "min(680px, calc(100vw - 32px))" }}
      title={<span className="atk-dh"><I name="plus" />{t("添加应用", "Add an application")}</span>}
      onCancel={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("取消", "Cancel")}</Button>
          <Button type="primary" loading={busy} disabled={!info.writable || problems.length > 0 || busy} onClick={() => void save()}>
            {routeMade ? (redirecting ? t("重试创建跳转", "Retry the redirect") : t("完成", "Done")) : policyMade ? t("重试创建路由", "Retry the route") : t("创建", "Create")}
          </Button>
        </>
      }
    >
      <div className="wz">
        <label className="atk-field">
          <span className="lbl">{t("应用名（路由名）", "Name (the route's)")}<Tip>{t(`在命名空间 ${namespace} 里创建 HTTPRoute。小写字母、数字、- 和 .`, `Creates an HTTPRoute in ${namespace}. Lower-case letters, digits, - and .`)}</Tip></span>
          <Input value={form.name} disabled={policyMade || routeMade} onChange={(v) => setForm({ ...form, name: v.trim() })} placeholder="storefront" status={bad("name") ? "error" : undefined} />
          {taken && <span className="help warn">{t(`命名空间 ${namespace} 里已有应用 ${form.name}，换个名字。`, `${namespace} already has an application ${form.name}; pick another name.`)}</span>}
        </label>

        <div className="atk-field">
          <span className="lbl">{t("网关与监听器", "Gateway and listener")}<Tip>{t("HTTPS 的证书是监听器自己的。要换证书或加监听器，请网关管理员改 Gateway。", "An HTTPS listener serves its own certificate. To change it or add a listener, the Gateway's owner edits the Gateway.")}</Tip></span>
          {typed ? (
            <>
              <div className="wz-row">
                <Input value={manual.namespace} onChange={(v) => setManual({ ...manual, namespace: v.trim() })} placeholder={namespace} />
                <Input value={manual.name} onChange={(v) => setManual({ ...manual, name: v.trim() })} placeholder={t("网关名", "Gateway")} />
                <Input value={manual.listener} onChange={(v) => setManual({ ...manual, listener: v.trim() })} placeholder={t("监听器名", "Listener")} />
              </div>
              <span className="help">
                {gateways.data?.error
                  ? t("这个账号不能列出网关，请填网关所在命名空间、网关名和监听器名（问网关管理员）。", "This account cannot list Gateways: type the Gateway's namespace, name and listener (ask whoever runs it).")
                  : t("没有本命名空间的路由能挂上的监听器，请手填，或先请网关管理员放开 allowedRoutes。", "No listener takes routes from this namespace; type one, or ask for allowedRoutes to be opened.")}
              </span>
            </>
          ) : (
            <Radio.Group direction="vertical" value={form.gateway ? choiceKey({ gateway: form.gateway, listener: form.gateway.listener }) : undefined}
              onChange={(k: string) => {
                const c = choices.find((x) => choiceKey(x) === k);
                if (c) setForm({ ...form, gateway: { ...c.gateway, listener: c.listener } });
              }}>
              {choices.map((c) => (
                <Radio key={choiceKey(c)} value={choiceKey(c)}>
                  <span className="mono">{c.gateway.namespace}/{c.gateway.name} · {c.listener}</span>{" "}
                  <span className="dim">{c.protocol} {c.port ?? ""}{c.hostname ? ` · ${c.hostname}` : ""}</span>{" "}
                  {c.certificates.length > 0 && <span className="faint">{t("证书", "certificate")} {c.certificates.join(", ")}</span>}
                  {c.attach === "selector" && <span className="faint"> · {t("按命名空间标签放行，能否挂上看标签", "admits by namespace labels; whether this one attaches depends on them")}</span>}
                </Radio>
              ))}
            </Radio.Group>
          )}
        </div>

        <label className="atk-field">
          <span className="lbl">{t("域名", "Hostnames")}<Tip>{t("逗号或空格分隔，最多 16 个；可写 *.example.test。不填则接收监听器上的所有域名。", "Comma or space separated, at most 16; *.example.test is allowed. Empty takes every hostname of the listener.")}</Tip></span>
          <Input value={form.hostnames} onChange={(v) => setForm({ ...form, hostnames: v })} placeholder="shop.example.test" status={bad("hostnames") ? "error" : undefined} />
        </label>
        {uncovered.length > 0 && (
          <div className="atk-callout warn"><I name="alert" /><div>{t(`监听器只接收 ${choice?.hostname}，这些域名不会生效：${uncovered.join(", ")}`, `The listener takes only ${choice?.hostname}; these will not apply: ${uncovered.join(", ")}`)}</div></div>
        )}
        {clashes.length > 0 && (
          <div className="atk-callout warn"><I name="alert" /><div>{t(`本命名空间的应用 ${clashes.join(", ")} 已经用了同样的域名。挂在同一个监听器上时，路径前缀更长的一条接走流量。`, `${clashes.join(", ")} in this namespace already use these hostnames. On one listener the longer path prefix takes the traffic.`)}</div></div>
        )}

        {httpChoices.length > 0 && (
          <div className="atk-field">
            <span className="lbl">{t("HTTP 自动跳 HTTPS", "Send HTTP on to HTTPS")}<Tip>{t(`另建路由 ${redirectForm.name}，挂在同一网关的 HTTP 监听器上，这些域名的 HTTP 请求回 301 跳到同一地址的 HTTPS。只改协议，不改主机和路径。`, `Adds route ${redirectForm.name} on an HTTP listener of the same Gateway: HTTP requests for these hostnames get a 301 to the same address over HTTPS. Only the scheme changes, never the host or path.`)}</Tip></span>
            <div className="wz-redirect">
              <Switch checked={redirectOn} onChange={setRedirectOn} />
              {redirectOn && httpChoices.length > 1 && (
                <Select value={httpListener} onChange={setRedirectListener} style={{ width: 240 }}
                  options={httpChoices.map((c) => ({ value: c.listener, label: `${c.listener} · HTTP ${c.port ?? ""}` }))} />
              )}
              {redirectOn && httpChoices.length === 1 && <span className="dim mono">{httpListener} · HTTP {httpChoices[0]?.port ?? ""}</span>}
            </div>
            {redirectOn && splitHostnames(form.hostnames).length === 0 && <span className="help warn">{t("跳转要填域名。", "A redirect needs hostnames.")}</span>}
            {redirectTaken && <span className="help warn">{t(`命名空间 ${namespace} 里已有路由 ${redirectForm.name}，关掉跳转或换个应用名。`, `${namespace} already has a route ${redirectForm.name}; turn the redirect off or pick another name.`)}</span>}
          </div>
        )}

        {offPort && <p className="dim">{t(`HTTP 跳 HTTPS 只跳到 443 端口，这个 HTTPS 监听器在 ${choice?.port ?? "?"}，向导不建跳转。`, `HTTP is sent on to HTTPS on port 443 only; this HTTPS listener is on ${choice?.port ?? "?"}, so the wizard adds no redirect.`)}</p>}

        <div className="atk-field">
          <span className="lbl">{t("规则", "Rules")}</span>
          <RulesEditor rules={form.rules} onChange={(rules) => setForm({ ...form, rules })} bad={bad} fixedBackends={false} namespace={namespace} />
        </div>

        <Checkbox checked={withPolicy} onChange={setWithPolicy}>{t("同时为它创建 WAF 策略", "Also create a WAF policy for it")}<Tip>{t("以后在这条策略里加例外、调设置。", "For its own exceptions and settings later.")}{"\n"}{withPolicy
            ? t(`策略名 ${form.name || "<名字>"}-waf，不设模式：沿用命名空间或网关的模式，都没有时是观察（只记录不拦截）。先观察、处理完误报，再在应用里切到拦截。`, `Policy ${form.name || "<name>"}-waf, with no mode of its own: the namespace's or the Gateway's applies, Observe (records, does not block) where neither sets one. Watch first, clear false positives, then switch it to Block in the application.`)
            : t("不建策略时，这条路由按命名空间和网关上的策略检查；没有就不检查。", "Without one, the route is inspected as the namespace's and the Gateway's policies say; with none, not at all.")}</Tip></Checkbox>

        <details className="wz-preview">
          <summary>{redirecting ? t("预览将创建的路由（两条）", "Preview the routes (two)") : t("预览将创建的路由", "Preview the route")}</summary>
          <pre className="mono">{JSON.stringify({ apiVersion: `${GW}/v1`, kind: "HTTPRoute", metadata: { namespace, name: form.name }, spec }, null, 2)}</pre>
          {redirecting && <pre className="mono">{JSON.stringify({ apiVersion: `${GW}/v1`, kind: "HTTPRoute", metadata: { namespace, name: redirectForm.name }, spec: routeSpec(redirectForm, namespace) }, null, 2)}</pre>}
        </details>

        {routeMade && error && <div className="atk-callout warn"><I name="alert" /><div>{t(`应用 ${form.name} 已建好，HTTP 跳转没建成。可以重试，或关掉跳转后点完成。`, `Application ${form.name} was created; the HTTP redirect was not. Retry, or turn the redirect off and finish.`)}</div></div>}
        {policyMade && !routeMade && error && <div className="atk-callout warn"><I name="alert" /><div>{t(`WAF 策略 ${form.name}-waf 已创建，路由没有建成。改正后重试，或在策略页删掉这条策略。`, `WAF policy ${form.name}-waf was created; the route was not. Fix it and retry, or delete the policy on the policies page.`)}</div></div>}
        {!info.writable && <p className="dim">{t("这个控制面是只读的，不能在这里创建。", "This control plane is read-only; nothing can be created here.")}</p>}
        {error && <ErrorBox error={error} />}
      </div>
    </Modal>
  );
}
