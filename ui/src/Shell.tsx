import "@arco-design/web-react/es/_util/react-19-adapter";
import "@arco-design/web-react/dist/css/arco.css";
import { Breadcrumb, Button, ConfigProvider, Dropdown, Input, Menu, Modal, Select, Tooltip } from "@arco-design/web-react";
import enUS from "@arco-design/web-react/es/locale/en-US";
import zhCN from "@arco-design/web-react/es/locale/zh-CN";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { Backend } from "./api/backend.ts";
import { setReauthPrompt, type ReauthKind } from "./api/reauth.ts";
import { currentSession, type Account, type TwoStepState } from "./api/session.ts";
import { PasswordModal } from "./components/PasswordModal.tsx";
import { ReauthModal } from "./components/ReauthModal.tsx";
import { SessionsModal } from "./components/SessionsModal.tsx";
import { TwoStepModal } from "./components/TwoStepModal.tsx";
import { I } from "./components/icons.tsx";
import { LogoLockup } from "./components/Logo.tsx";
import { Async, Badge, PageLoading } from "./components/ui.tsx";
import { App, currentPasswordRules, useLoad } from "./lib/app.tsx";
import { DEFAULT_PASSWORD_RULES, type PasswordRules } from "./lib/password.ts";
import { useLang } from "./lib/i18n.tsx";
import { hasUnsaved, setUnsaved } from "./lib/unsaved.ts";
import { firstNamespace, rememberedNamespace, rememberNamespace } from "./lib/namespace.ts";
import { LABEL_RE } from "./lib/policy.ts";
import { href, parseHash, type View } from "./lib/route.ts";
import { Page } from "./pages/index.tsx";
import { menuFor, type MenuEntry } from "./menu.ts";

// ask runs go once the user agrees to drop edits not yet saved (lib/unsaved.ts). A link or
// back has already moved the address when the page hears of it: the address is put back,
// and moved again if the user agrees.
function useView(ask: (go: () => void) => void): View {
  const [view, setView] = useState(() => parseHash(location.hash));
  const at = useRef(location.hash);
  const asking = useRef(ask);
  asking.current = ask;
  useEffect(() => {
    const on = () => {
      const to = location.hash;
      if (to === at.current) return;
      if (hasUnsaved()) {
        history.replaceState(null, "", at.current || location.pathname + location.search);
        asking.current(() => {
          location.hash = to;
        });
        return;
      }
      at.current = to;
      setView(parseHash(to));
      scrollTo(0, 0);
    };
    addEventListener("hashchange", on);
    return () => removeEventListener("hashchange", on);
  }, []);
  return view;
}

type Theme = "light" | "dark";

function storedTheme(): Theme {
  try {
    const v = localStorage.getItem("mxwaf.theme");
    if (v === "light" || v === "dark") return v;
  } catch {
    // Storage may be blocked; follow the system.
  }
  return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

// Our tokens follow data-theme on <html>; Arco's follow arco-theme on <body>.
function applyTheme(t: Theme) {
  document.documentElement.dataset.theme = t;
  if (t === "dark") document.body.setAttribute("arco-theme", "dark");
  else document.body.removeAttribute("arco-theme");
}

function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(storedTheme);
  useEffect(() => applyTheme(theme), [theme]);
  const toggle = () => {
    const next: Theme = theme === "dark" ? "light" : "dark";
    setTheme(next);
    try {
      localStorage.setItem("mxwaf.theme", next);
    } catch {
      // Not remembered; the switch still works for this page.
    }
  };
  return [theme, toggle];
}



function selectedKey(v: View): string {
  switch (v.page) {
    case "app":
    case "host": return "apps";
    case "gateway": return "gateways";
    case "policy":
    case "policy-new": return v.kind === "access" ? "acl" : "apps";
    default: return v.page;
  }
}

function crumbs(v: View, menu: MenuEntry[], t: (z: string, e: string) => string): { label: string; href?: string }[] {
  const find = (k: string) => {
    for (const m of menu) {
      if (m.key === k && !m.children) return [{ label: t(m.zh, m.en), href: m.href }];
      const c = m.children?.find((x) => x.key === k);
      if (c) return [{ label: t(m.zh, m.en) }, { label: t(c.zh, c.en), href: c.href }];
    }
    return [];
  };
  switch (v.page) {
    case "app": return [...find("apps"), { label: v.name }];
    case "gateway": return [...find("gateways"), { label: v.name }];
    case "policy": return [...find(v.kind === "access" ? "acl" : "apps"), { label: v.name }];
    case "policy-new": return [...find(v.kind === "access" ? "acl" : "apps"), { label: t("新建配置", "New policy") }];
    case "host": return find("apps");
    default: return find(v.page);
  }
}

function NamespaceField({ list, value, onChange }: { list: string[] | null; value: string; onChange: (ns: string) => void }) {
  const { t } = useLang();
  const [text, setText] = useState(value);
  useEffect(() => setText(value), [value]);
  // Typed when the list is cut short, empty or refused: not every caller may list them all.
  if (list && list.includes(value)) {
    return (
      <Select
        style={{ width: 180 }}
        value={value}
        onChange={(v: string) => onChange(v)}
        prefix={t("命名空间", "Namespace")}
        options={list.map((n) => ({ label: n, value: n }))}
        showSearch
      />
    );
  }
  const valid = LABEL_RE.test(text) && text.length <= 63;
  return (
    <Input
      style={{ width: 200 }}
      prefix={t("命名空间", "Namespace")}
      value={text}
      status={valid ? undefined : "error"}
      onChange={setText}
      onPressEnter={() => valid && onChange(text)}
      onBlur={() => valid && onChange(text)}
    />
  );
}

export function Shell({ backend, demo, onSignOut, account = null, csrf = null, passwordRules = DEFAULT_PASSWORD_RULES, twoStep = null }: { backend: Backend; demo: boolean; onSignOut?: () => void; account?: Account | null; csrf?: string | null; passwordRules?: PasswordRules; twoStep?: TwoStepState | null }) {
  const { t, lang, setLang } = useLang();
  const askLeave = useCallback((go: () => void) => {
    if (!hasUnsaved()) return go();
    Modal.confirm({
      title: t("有修改还没保存", "Changes not saved"),
      content: t("离开这一页，这些修改就没了。", "Leaving this page drops them."),
      okText: t("不保存，离开", "Leave without saving"),
      cancelText: t("留在这里", "Stay"),
      okButtonProps: { status: "danger" },
      onOk: () => {
        setUnsaved(false);
        go();
      },
    });
  }, [t]);
  const view = useView(askLeave);
  const [theme, toggleTheme] = useTheme();
  const info = useLoad(() => backend.info(), [backend]);
  const gateways = useLoad(() => backend.listGateways(), [backend]);
  const namespaces = useLoad(() => backend.namespaces(), [backend]);
  const [chosen, choose] = useState<string | null>(null);
  const [remembered] = useState(rememberedNamespace);
  const setNamespace = (ns: string) => {
    choose(ns);
    rememberNamespace(ns);
  };
  const [hours, setHours] = useState(24);
  const [twoStepOpen, setTwoStepOpen] = useState(false);
  const [passwordOpen, setPasswordOpen] = useState(false);
  // Taken at sign-in, read again when a password form opens: the rules may have changed since.
  const [pwRules, setPwRules] = useState(passwordRules);
  const refreshMinPassword = useCallback(() => {
    if (demo || !account) return;
    void currentPasswordRules(currentSession).then((v) => {
      if (v !== null) setPwRules(v);
    });
  }, [demo, account]);
  const [sessionsOpen, setSessionsOpen] = useState(false);
  // An operation that wants a fresh proof waits on this dialog; the request is sent again once proven.
  const [reauth, setReauth] = useState<{ kind: ReauthKind; done: (proven: boolean) => void } | null>(null);
  useEffect(() => {
    if (!csrf || !account) return;
    setReauthPrompt((kind) => new Promise<boolean>((resolve) => setReauth({ kind, done: resolve })));
    return () => setReauthPrompt(null);
  }, [csrf, account]);
  const [visit, setVisit] = useState(0);
  // Where the applications are: the routes on the first Gateway, by namespace. Not read when
  // a namespace is remembered or picked.
  const first = gateways.data?.items[0]?.metadata;
  const firstRoutes = useLoad(
    async () => (first && !remembered && !demo ? backend.listGatewayRoutes(first.namespace ?? "", first.name).catch(() => null) : null),
    [backend, first?.namespace, first?.name, remembered, demo],
  );

  // null until the guess can be made: pages asking with a namespace the caller
  // cannot read would only collect refusals.
  const namespace = useMemo(() => {
    if (info.data?.mode === "file") return "file";
    if (chosen) return chosen;
    // Sample data keeps its routes outside the Gateways' namespace.
    if (demo) return "shop";
    if (gateways.loading || namespaces.loading || firstRoutes.loading) return null;
    return firstNamespace(first?.namespace, namespaces.data, remembered, firstRoutes.data?.items);
  }, [info.data, chosen, demo, gateways, namespaces, first, remembered, firstRoutes]);

  const listed = namespaces.data && !namespaces.data.truncated ? namespaces.data.items : null;
  // A viewer's writes are refused by the server; the controls say so up front. Every write
  // control checks info.writable, so narrowing it here covers them all.
  const canWrite = demo || account === null || account.role === "admin";
  const content = (
    <Async state={info} page>
      {(i) =>
        namespace === null ? (
          <PageLoading />
        ) : (
          <App.Provider value={{ backend, info: { ...i, writable: i.writable && canWrite }, namespace, setNamespace, hours, setHours, account, csrf, demo, minPassword: pwRules.min, passwordRules: pwRules, refreshMinPassword, refreshInfo: info.reload, twoStep }}>
            <Page view={view} />
          </App.Provider>
        )
      }
    </Async>
  );

  const locale = lang === "zh" ? zhCN : enUS;
  if (view.page === "screen") return <ConfigProvider locale={locale}>{content}</ConfigProvider>;

  const menu = menuFor(info.data);
  const sel = selectedKey(view);
  const openKeys = menu.filter((m) => m.children?.some((c) => c.key === sel)).map((m) => m.key);
  // Clicking the page already open loads it again (a file edited by hand on a host shows),
  // the same as arriving from another page: unsaved edits go either way.
  const go = (to?: string) => {
    if (!to) return;
    if (to === location.hash) askLeave(() => setVisit((n) => n + 1));
    else location.hash = to;
  };
  const label = (e: { zh: string; en: string; soon?: boolean; hostless?: boolean }): ReactNode => (
    <>
      {t(e.zh, e.en)}
      {e.soon && <span className="soon">{t("未实现", "Soon")}</span>}
      {e.hostless && <span className="soon">{t("暂不支持", "N/A")}</span>}
    </>
  );
  const gwCount = gateways.data?.items.length;
  const userMenu = (
    <Menu onClickMenuItem={(k) => (k === "out" ? askLeave(() => onSignOut?.()) : k === "totp" ? setTwoStepOpen(true) : k === "password" ? (refreshMinPassword(), setPasswordOpen(true)) : k === "sessions" ? setSessionsOpen(true) : undefined)}>
      {account && <Menu.Item key="who" disabled>{account.name} · {account.role === "admin" ? t("管理员", "Administrator") : t("只读", "Viewer")}</Menu.Item>}
      {account && csrf && <Menu.Item key="password"><I name="lock" /> {t("修改密码", "Change password")}</Menu.Item>}
      {account && csrf && <Menu.Item key="sessions"><I name="monitor" /> {t("我的会话", "My sessions")}</Menu.Item>}
      {account && csrf && twoStep && <Menu.Item key="totp"><I name="phone" /> {t("两步验证", "Two-step verification")}{account.totpEnabled ? <> <Badge tone="good" icon={null}>{t("已开启", "On")}</Badge></> : null}</Menu.Item>}
      {onSignOut && <Menu.Item key="out"><I name="logout" /> {t("退出登录", "Sign out")}</Menu.Item>}
    </Menu>
  );

  return (
    <ConfigProvider locale={locale}>
      <div className="shell">
        <aside className="side">
          <a className="brand" href={href.stats()}><LogoLockup className="brand-mark" /><small>v0.1</small></a>
          <Menu selectedKeys={[sel]} defaultOpenKeys={openKeys} key={openKeys.join()} autoOpen={false} onClickMenuItem={(k) => go(menu.flatMap((m) => [m, ...(m.children ?? [])]).find((m) => m.key === k)?.href)}>
            {menu.map((m) =>
              m.children ? (
                <Menu.SubMenu key={m.key} title={<span className="menu-t"><I name={m.icon} />{t(m.zh, m.en)}</span>}>
                  {m.children.map((c) => <Menu.Item key={c.key}>{label(c)}</Menu.Item>)}
                </Menu.SubMenu>
              ) : (
                <Menu.Item key={m.key}><span className="menu-t"><I name={m.icon} />{label(m)}</span></Menu.Item>
              ),
            )}
          </Menu>
          <div className="side-foot">
            {gateways.error ? (
              <span className="health"><span className="dot mute" />{t("网关状态不可见", "Gateway status not visible")}</span>
            ) : (
              <span className="health"><span className={`dot${gwCount ? "" : " mute"}`} />{gwCount === undefined ? t("读取中…", "Loading…") : t(`${gwCount} 个网关`, `${gwCount} gateways`)}</span>
            )}
            {info.data && <span>{info.data.hostConfig ? t("主机版", "Host edition") : info.data.mode === "file" ? t("文件模式 · 只读", "File mode · read-only") : "Kubernetes"}</span>}
          </div>
        </aside>
        <div className="main">
          <header className="top">
            <Breadcrumb>
              {crumbs(view, menu, t).map((c, i) => <Breadcrumb.Item key={i} href={c.href}>{c.label}</Breadcrumb.Item>)}
            </Breadcrumb>
            <div className="grow" />
            {!canWrite && <Tooltip content={t("这个账号只能查看，修改需要管理员", "This account can only view; changes need an administrator")}><span className="badge"><I name="lock" />{t("只读账号", "Viewer")}</span></Tooltip>}
            {info.data?.mode !== "file" && namespace !== null && <NamespaceField list={listed} value={namespace} onChange={setNamespace} />}
            <Tooltip content={theme === "dark" ? t("浅色", "Light") : t("深色", "Dark")}>
              <Button shape="circle" type="text" icon={<I name={theme === "dark" ? "sun" : "moon"} />} onClick={toggleTheme} aria-label={t("切换主题", "Switch theme")} />
            </Tooltip>
            <Button type="text" onClick={() => setLang(lang === "zh" ? "en" : "zh")}>{lang === "zh" ? "EN" : "中文"}</Button>
            {(account || onSignOut) && (
              <Dropdown droplist={userMenu} position="br">
                <Button type="secondary" shape="round" icon={<I name="user" />}>{account?.name ?? t("账号", "Account")}</Button>
              </Dropdown>
            )}
          </header>
          {demo && <div className="demo-banner">{t("示例数据：没有连接控制面，所有数字都是示例，修改只留在这个页面里", "Sample data: not connected to a control plane; every number is an example and changes stay in this page")}</div>}
          <main className="page" key={`${location.hash}/${visit}`}>{content}</main>
          {sessionsOpen && csrf && <SessionsModal csrf={csrf} onClose={() => setSessionsOpen(false)} />}
          {reauth && account && csrf && <ReauthModal key={reauth.kind} account={account} csrf={csrf} kind={reauth.kind} onDone={(proven) => { setReauth(null); reauth.done(proven); }} />}
          {passwordOpen && account && csrf && <PasswordModal account={account} csrf={csrf} rules={pwRules} onClose={() => setPasswordOpen(false)} />}
          {twoStepOpen && account && csrf && <TwoStepModal account={account} csrf={csrf} twoStep={twoStep} onClose={() => setTwoStepOpen(false)} />}
        </div>
      </div>
    </ConfigProvider>
  );
}
