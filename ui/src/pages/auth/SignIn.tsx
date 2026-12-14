import { Alert, Button, Input, Message, Popconfirm, Radio, Table, Tooltip } from "@arco-design/web-react";
import type { ColumnProps } from "@arco-design/web-react/es/Table/interface";
import { useState } from "react";
import type { ApiError } from "../../api/backend.ts";
import type { AuthPolicy } from "../../api/types.ts";
import { AuthArt } from "../../components/art/ExtrasArt.tsx";
import { I } from "../../components/icons.tsx";
import { Async, Badge, ConditionBadge, Drawer, Empty, ErrorBox, NotBuilt, PageHead, Panel, WiredEmpty } from "../../components/ui.tsx";
import { asApiError, readOnlyText, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { DEFAULT_REDIRECT, DEFAULT_SIGNOUT, emptyForm, formProblems, formSpec, policyForm, readOnlyWhy, setupCommands, type Field, type SignInForm } from "../../lib/signin.ts";
import "../attack/attack.css";
import { CopyButton } from "../attack/overview.tsx";
import "./signin.css";

type T = (zh: string, en: string) => string;

function Text({ form, field, bad, label, help, placeholder, set, disabled }: {
  form: SignInForm; field: Field; bad: Field[]; label: string; help?: string; placeholder?: string; disabled?: boolean;
  set: (f: SignInForm) => void;
}) {
  return (
    <label className="atk-field">
      <span className="lbl">{label}</span>
      <Input value={form[field] as string} disabled={disabled} placeholder={placeholder} status={bad.includes(field) ? "error" : undefined}
        onChange={(v) => set({ ...form, [field]: v.trim() })} />
      {help && <span className="help">{help}</span>}
    </label>
  );
}

// Creates or edits one sign-in. The client secret is a Secret's name: the console never
// holds the value, and the control plane gains no right to write Secrets.
function Editor({ initial, onClose, onSaved }: { initial: AuthPolicy | null; onClose: () => void; onSaved: () => void }) {
  const { backend, namespace, info } = useApp();
  const { t } = useLang();
  const [form, setForm] = useState<SignInForm>(initial ? policyForm(initial) : emptyForm());
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const problems = formProblems(form);
  const bad = touched ? problems : [];
  const save = async () => {
    setTouched(true);
    if (problems.length > 0) return;
    setBusy(true);
    setError(null);
    try {
      if (initial) await backend.replaceAuthPolicy(namespace, initial.metadata.name, initial.metadata.resourceVersion ?? "", formSpec(form));
      else await backend.createAuthPolicy(namespace, form.name, formSpec(form));
      Message.success(t("已保存。Secret、CA 与公钥是否可用看状态一列。", "Saved. Whether the Secret, CA and keys are usable shows in the status column."));
      onSaved();
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };
  const f = { form, bad, set: setForm };
  return (
    <Drawer
      width={720}
      title={initial ? t(`编辑登录：${initial.metadata.name}`, `Edit sign-in: ${initial.metadata.name}`) : t("新建登录", "New sign-in")}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose}>{t("取消", "Cancel")}</Button>
          <Button type="primary" loading={busy} disabled={!info.writable || busy} onClick={() => void save()}>{t("保存", "Save")}</Button>
        </>
      }
    >
      <div className="si-grid">
        <Text {...f} field="name" disabled={initial !== null} label={t("名称", "Name")} placeholder="console-login" help={t(`命名空间 ${namespace} 里的 AuthPolicy`, `An AuthPolicy in ${namespace}`)} />
        <Text {...f} field="route" disabled={initial !== null} label={t("保护的应用（HTTPRoute）", "Application to protect (HTTPRoute)")} placeholder="admin"
          help={initial ? t("建好后不能改；要换应用就删掉重建", "Fixed once made; to protect another application, delete and create again") : t("同命名空间的路由，须写了主机名，且没有别的认证策略", "A route of the namespace, with host names and no other authentication policy")} />
      </div>
      <div className="sec-t"><I name="key" />{t("身份源", "Identity provider")}</div>
      <Text {...f} field="issuer" label={t("发行方（iss）", "Issuer (iss)")} placeholder="https://idp.example.com/realms/staff" />
      <Text {...f} field="authorizationEndpoint" label={t("授权端点", "Authorization endpoint")} placeholder="https://idp.example.com/authorize" help={t("只收 https，主机须在安装方的白名单里（controlplane.auth.oidcAllowedHosts）", "https only, to a host on the installation's allow-list (controlplane.auth.oidcAllowedHosts)")} />
      <Text {...f} field="tokenEndpoint" label={t("令牌端点", "Token endpoint")} placeholder="https://idp.example.com/token" />
      <Text {...f} field="endSessionEndpoint" label={t("登出端点（可选）", "End-session endpoint (optional)")} placeholder="https://idp.example.com/logout" />
      <Text {...f} field="caConfigMaps" label={t("CA 证书 ConfigMap", "CA certificate ConfigMaps")} placeholder="idp-ca" help={t("校验令牌端点的证书，键 ca.crt；多个用逗号分开", "Verify the token endpoint, key ca.crt; separate several with commas")} />
      <div className="si-grid">
        <Text {...f} field="clientID" label={t("客户端 ID", "Client ID")} placeholder="shop-console" help={t("也是 ID 令牌必须带的受众", "Also the audience the ID token must carry")} />
        <Text {...f} field="clientSecret" label={t("客户端密钥所在的 Secret", "Secret holding the client secret")} placeholder="shop-console-oidc"
          help={t("只填名字。Secret 由安装方用下方命令建，类型 mxwaf.matrixplus.io/oidc-client，键 client-secret", "Its name only. The installer makes it with the command below: type mxwaf.matrixplus.io/oidc-client, key client-secret")} />
      </div>
      <Text {...f} field="scopes" label={t("请求的范围", "Scopes")} help={t("空格分开，必须含 openid", "Separated by spaces; openid is required")} />
      <div className="sec-t"><I name="shield" />{t("ID 令牌验签公钥", "Keys that verify the ID token")}</div>
      <Radio.Group type="button" size="small" value={form.jwksKind} onChange={(v: SignInForm["jwksKind"]) => setForm({ ...form, jwksKind: v })}>
        <Radio value="uri">{t("身份源地址", "Provider URL")}</Radio>
        <Radio value="configMap">ConfigMap</Radio>
        <Radio value="service">{t("集群内服务", "Service in the cluster")}</Radio>
      </Radio.Group>
      {form.jwksKind === "uri" && <Text {...f} field="jwksURI" label="JWKS URI" placeholder="https://idp.example.com/certs" help={t("用上面同一组 CA 校验", "Verified with the CA above")} />}
      {form.jwksKind === "configMap" && <Text {...f} field="jwksConfigMap" label="ConfigMap" placeholder="idp-keys" help={t("键 jwks.json；只收非对称密钥", "Key jwks.json; asymmetric keys only")} />}
      {form.jwksKind === "service" && (
        <div className="si-grid si-3">
          <Text {...f} field="jwksService" label={t("服务名", "Service")} placeholder="idp-keys" />
          <Text {...f} field="jwksPort" label={t("端口", "Port")} placeholder="8080" />
          <Text {...f} field="jwksPath" label={t("路径", "Path")} placeholder="/jwks" />
        </div>
      )}
      <div className="sec-t"><I name="sliders" />{t("更多", "More")}</div>
      <div className="si-grid">
        <Text {...f} field="redirectPath" label={t("回调路径", "Callback path")} placeholder={DEFAULT_REDIRECT} />
        <Text {...f} field="signoutPath" label={t("登出路径", "Sign-out path")} placeholder={DEFAULT_SIGNOUT} />
      </div>
      <Text {...f} field="claimHeaders" label={t("把声明转成请求头（可选）", "Claims as request headers (optional)")} placeholder="email=x-user-email" help={t("声明=头名，逗号分开；后端据此知道是谁", "claim=header, separated by commas: how the backend learns who signed in")} />
      <Panel title={t("先建好它引用的对象", "Make what it names first")} sub={t("在终端里执行，密钥不经过控制台", "Run in a terminal: the secret never passes through the console")}>
        <div className="si-cmd"><pre className="mono">{setupCommands(namespace, form)}</pre><CopyButton text={setupCommands(namespace, form)} label={t("复制命令", "Copy the commands")} /></div>
      </Panel>
      {touched && problems.length > 0 && <Alert type="warning" content={t("标红的项需要修改。", "Fix the fields marked in red.")} />}
      {error && <ErrorBox error={error} />}
    </Drawer>
  );
}

function columns(t: T, writable: boolean, edit: (p: AuthPolicy) => void, remove: (p: AuthPolicy) => void): ColumnProps<AuthPolicy>[] {
  return [
    { title: t("名称", "Name"), render: (_, p) => <b>{p.metadata.name}</b> },
    { title: t("保护的应用", "Protects"), render: (_, p) => <span className="mono">{p.spec.targetRef.name}</span> },
    {
      title: t("方式", "Method"),
      render: (_, p) => (
        <span className="si-tags">
          {p.spec.oidc && <Badge tone="info" icon="key">OIDC</Badge>}
          {p.spec.jwt !== undefined && <Badge tone="muted" icon={null}>JWT</Badge>}
          {p.spec.extAuth !== undefined && <Badge tone="muted" icon={null}>{t("外部认证", "ext_authz")}</Badge>}
        </span>
      ),
    },
    { title: t("发行方 / 客户端", "Issuer / client"), render: (_, p) => p.spec.oidc ? <span className="si-two"><span className="mono">{p.spec.oidc.issuer}</span><small className="faint mono">{p.spec.oidc.clientID}</small></span> : <span className="faint">—</span> },
    { title: t("状态", "Status"), render: (_, p) => <ConditionBadge c={p.status?.conditions?.[0]} /> },
    {
      title: "",
      align: "right",
      width: 150,
      render: (_, p) => {
        const why = readOnlyWhy(p);
        if (why) {
          return <Tooltip content={t("含 JWT 或外部认证，请用 kubectl 修改", "It has a JWT or an authorization service; edit it with kubectl")}><span className="faint"><I name="lock" />kubectl</span></Tooltip>;
        }
        if (!writable) return null;
        return (
          <span className="si-act">
            <Button size="mini" type="text" onClick={() => edit(p)}>{t("编辑", "Edit")}</Button>
            <Popconfirm title={t(`删除 ${p.metadata.name}？`, `Delete ${p.metadata.name}?`)} content={t("删除后这个应用不再要求登录。", "The application no longer asks anyone to sign in.")} okButtonProps={{ status: "danger" }} onOk={() => remove(p)}>
              <Button size="mini" type="text" status="danger">{t("删除", "Delete")}</Button>
            </Popconfirm>
          </span>
        );
      },
    },
  ];
}

export function SignIn() {
  const { backend, namespace, info } = useApp();
  const { t } = useLang();
  const served = info.authPolicies === true;
  const state = useLoad(async () => (served ? backend.listAuthPolicies(namespace) : null), [backend, namespace, served]);
  const [editing, setEditing] = useState<AuthPolicy | "new" | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const remove = async (p: AuthPolicy) => {
    setError(null);
    try {
      await backend.deleteAuthPolicy(namespace, p.metadata.name, p.metadata.resourceVersion ?? "", p.metadata.uid ?? "");
      Message.success(t("已删除", "Deleted"));
      state.reload();
    } catch (e) {
      setError(asApiError(e));
    }
  };
  return (
    <>
      <PageHead title={t("身份认证", "Authentication")} sub={t("访问应用前先在网关用企业身份源登录（OIDC）", "Sign in at the gateway with your identity provider (OIDC) before reaching an application")}
        actions={served && (info.writable
          ? <Button type="primary" icon={<I name="plus" />} onClick={() => setEditing("new")}>{t("新建登录", "New sign-in")}</Button>
          : <Tooltip content={readOnlyText(info, t)}><span className="faint"><I name="lock" />{t("只读", "Read-only")}</span></Tooltip>)} />
      {!served && (
        <Alert type="warning" title={t("这个集群没有 AuthPolicy 资源", "This cluster does not serve AuthPolicy")}
          content={t("安装或升级 chart 时会装上它的 CRD；装上后控制面重启即可在这里配置。", "The chart installs its CRD; once it is there and the control plane restarts, sign-ins are set up here.")} />
      )}
      {served && info.signIn !== true && (
        <Alert type="warning" title={t("安装方还没有允许任何身份源", "The installation allows no identity provider yet")}
          content={t("设置 controlplane.auth.oidcAllowedHosts 之前，每条登录策略都会在状态里被拒，对应应用回 503，不会放行。", "Until controlplane.auth.oidcAllowedHosts is set, every sign-in policy is refused in its status and its application answers 503; nothing is let through.")} />
      )}
      {served && (
        <Panel title={t("登录策略", "Sign-in policies")} sub={t(`命名空间 ${namespace}`, `Namespace ${namespace}`)} flush>
          <Async state={state}>
            {(page) => (page?.items.length ?? 0) === 0 ? (
              <div className="si-empty">
                <div className="si-art"><AuthArt side="with" /></div>
                <Empty>{t("还没有登录策略。新建一条，选要保护的应用，填身份源与客户端；Secret 与 CA 用表单里的命令先建好。", "No sign-in policies yet. Create one: pick the application, give the provider and client, and make the Secret and CA with the commands the form shows.")}</Empty>
              </div>
            ) : (
              <Table rowKey={(p) => p.metadata.name} data={page!.items} pagination={false} border={false}
                columns={columns(t, info.writable, (p) => setEditing(p), (p) => void remove(p))} />
            )}
          </Async>
          {error && <ErrorBox error={error} />}
        </Panel>
      )}
      <Panel title={<span className="si-title">{t("登录记录", "Sign-in records")}<NotBuilt /></span>} sub={t("网关的登录过滤器不产生登录事件", "The gateway's sign-in filter makes no sign-in events")}>
        <WiredEmpty what={t("谁在何时登录、失败原因", "who signed in when, and why sign-ins failed")} missing={t("1.0 不记录登录事件；查身份源自己的登录日志", "1.0 records no sign-ins; see the provider's own logs")} />
      </Panel>
      {editing !== null && (
        <Editor initial={editing === "new" ? null : editing} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); state.reload(); }} />
      )}
    </>
  );
}
