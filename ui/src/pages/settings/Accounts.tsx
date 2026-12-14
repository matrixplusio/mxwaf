import { Alert, Button, Input, Message, Modal, Popconfirm, Radio, Select, Switch, Table, Tag, Tooltip } from "@arco-design/web-react";
import type { ColumnProps } from "@arco-design/web-react/es/Table/interface";
import { useState } from "react";
import { ACCOUNT_NAME, MIN_PASSWORD, accountApi, accountChange, type AccountApi, type ManagedAccount } from "../../api/accounts.ts";
import type { ApiError } from "../../api/backend.ts";
import { I, type IconName } from "../../components/icons.tsx";
import { Avatar, Chips, KpiRow, When, type KpiItem } from "./parts.tsx";
import { Async, Badge, Empty, ErrorBox, KpiIcon, Panel } from "../../components/ui.tsx";
import { asApiError, isGlobalAdmin, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { LABEL_RE } from "../../lib/policy.ts";

type T = (zh: string, en: string) => string;
type Role = ManagedAccount["role"];

const MAX_PASSWORD_BYTES = 1024;
const MAX_NAMESPACES = 256;

// Passwords are limited in bytes on the server, not characters.
const bytes = (s: string) => new TextEncoder().encode(s).length;

function passwordProblem(pw: string, again: string, t: T): string | null {
  if (pw === "") return null;
  if (bytes(pw) < MIN_PASSWORD) return t(`至少 ${MIN_PASSWORD} 个字符`, `At least ${MIN_PASSWORD} characters`);
  if (bytes(pw) > MAX_PASSWORD_BYTES) return t("太长", "Too long");
  if (again !== "" && again !== pw) return t("两次输入不一致", "The two entries differ");
  return null;
}

// The server's 409 says why in English; which case it is depends on the operation.
function conflictHint(op: "create" | "change", t: T): string {
  return op === "create"
    ? t("同名账号已存在。", "An account of this name exists.")
    : t("不能停用、降级或删除最后一个可用的全局管理员；或者这里的账号不能修改。", "The last enabled administrator of all namespaces cannot be disabled, demoted or deleted; or accounts cannot be changed here.");
}

// Administrators of all namespaces who can still sign in: the server keeps at least one.
export function enabledGlobalAdmins(rows: { role: string; allNamespaces: boolean; disabled?: boolean }[]): number {
  return rows.filter((a) => a.role === "admin" && a.allNamespaces && !a.disabled).length;
}

function Problem({ error, op }: { error: ApiError; op: "create" | "change" }) {
  const { t } = useLang();
  if (error.status === 409) return <Alert type="error" title={conflictHint(op, t)} content={<span className="mono faint">{error.message}</span>} />;
  return <ErrorBox error={error} />;
}

function NamespaceFields({ all, list, options, onAll, onList }: { all: boolean; list: string[]; options: string[]; onAll: (b: boolean) => void; onList: (l: string[]) => void }) {
  const { t } = useLang();
  const bad = list.filter((n) => !LABEL_RE.test(n) || n.length > 63);
  return (
    <div className="set-f">
      <span>{t("可访问的命名空间", "Namespaces")}</span>
      <label className="set-check"><Switch size="small" checked={all} onChange={onAll} />{t("全部命名空间（含以后新建的）", "All namespaces, including future ones")}</label>
      {!all && (
        <>
          <Select mode="multiple" allowCreate value={list} placeholder={t("选择或输入命名空间", "Pick or type namespaces")} options={options} onChange={(v: string[]) => onList(v.slice(0, MAX_NAMESPACES))} />
          {bad.length > 0 && <span className="set-err">{t("命名空间名不合法：", "Not a namespace name: ")}{bad.join(", ")}</span>}
          {list.length === 0 && <span className="faint set-help">{t("不选就什么也看不到", "With none, nothing is visible")}</span>}
        </>
      )}
    </div>
  );
}

// Length is the one thing the page can judge without a word list, and it is what the
// server enforces; anything cleverer would need a dependency and still guess.
function strength(pw: string): 0 | 1 | 2 | 3 | 4 {
  const n = bytes(pw);
  if (n === 0) return 0;
  if (n < MIN_PASSWORD) return 1;
  if (n < 16) return 2;
  if (n < 20) return 3;
  return 4;
}

function Strength({ pw }: { pw: string }) {
  const { t } = useLang();
  const s = strength(pw);
  if (s === 0) return null;
  const text = [
    "",
    t(`太短：还差 ${MIN_PASSWORD - bytes(pw)} 个字符`, `Too short: ${MIN_PASSWORD - bytes(pw)} more characters`),
    t("可用：够最低长度", "Usable: meets the minimum"),
    t("较好", "Good"),
    t("长，难猜", "Long, hard to guess"),
  ][s];
  return (
    <div className={`set-pw s${s}`} aria-live="polite">
      <span className="bars" aria-hidden="true"><i /><i /><i /><i /></span>
      <span className="txt">{text}</span>
      <span className="faint">{t("只按长度估计", "Judged by length only")}</span>
    </div>
  );
}

function PasswordFields({ pw, again, setPw, setAgain }: { pw: string; again: string; setPw: (s: string) => void; setAgain: (s: string) => void }) {
  const { t } = useLang();
  const problem = passwordProblem(pw, again, t);
  return (
    <>
      <label className="set-f"><span>{t("初始密码", "Initial password")}</span>
        <Input.Password value={pw} autoComplete="new-password" onChange={setPw} status={problem && pw ? "error" : undefined} />
      </label>
      <label className="set-f"><span>{t("再输入一次", "Repeat")}</span>
        <Input.Password value={again} autoComplete="new-password" onChange={setAgain} />
      </label>
      <Strength pw={pw} />
      {problem && <span className="set-err">{problem}</span>}
      <span className="faint set-help">{t(`至少 ${MIN_PASSWORD} 个字符。对方首次登录时必须改掉它；请用另外的渠道交给对方，不要发在聊天记录里。`, `At least ${MIN_PASSWORD} characters. It must be changed at first sign-in; hand it over another way, not in a chat log.`)}</span>
    </>
  );
}

function RoleHint({ role }: { role: Role }) {
  const { t } = useLang();
  return <span className="faint set-help">{role === "admin" ? t("管理员：在可访问的命名空间里能改策略；同时拥有全部命名空间才能管理账号。", "Administrator: changes policies in its namespaces; with all namespaces it also manages accounts.") : t("只读：只能查看，不能做任何修改。", "Viewer: can look, cannot change anything.")}</span>;
}

function CreateModal({ api, options, onClose, onDone }: { api: AccountApi; options: string[]; onClose: () => void; onDone: () => void }) {
  const { t } = useLang();
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [all, setAll] = useState(false);
  const [list, setList] = useState<string[]>([]);
  const [pw, setPw] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const nameOk = ACCOUNT_NAME.test(name);
  const nsOk = all || list.every((n) => LABEL_RE.test(n) && n.length <= 63);
  const ok = nameOk && nsOk && pw !== "" && again === pw && passwordProblem(pw, again, t) === null;
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.create({ name, role, allNamespaces: all, namespaces: all ? [] : list, password: pw });
      Message.success(t(`已创建 ${name}，首次登录时须改密`, `Created ${name}; the password must be changed at first sign-in`));
      onDone();
    } catch (e) {
      setError(asApiError(e));
    } finally {
      // The password never outlives the attempt.
      setPw("");
      setAgain("");
      setBusy(false);
    }
  };
  return (
    <Modal visible title={t("新建账号", "New account")} onCancel={onClose} unmountOnExit okText={t("创建", "Create")} cancelText={t("取消", "Cancel")} okButtonProps={{ disabled: !ok }} confirmLoading={busy} onOk={() => void submit()}>
      <div className="set-form">
        <label className="set-f"><span>{t("账号名", "Name")}</span>
          <Input value={name} maxLength={63} spellCheck={false} autoComplete="off" status={name && !nameOk ? "error" : undefined} onChange={(v) => setName(v.trim())} />
          <span className="faint set-help">{t("小写字母、数字、. _ -，1–63 个字符，首尾是字母或数字", "Lower-case letters, digits, . _ -, 1 to 63, starting and ending with a letter or digit")}</span>
        </label>
        <label className="set-f"><span>{t("角色", "Role")}</span>
          <Radio.Group type="button" value={role} onChange={(v: Role) => setRole(v)} options={[{ label: t("只读", "Viewer"), value: "viewer" }, { label: t("管理员", "Administrator"), value: "admin" }]} />
          <RoleHint role={role} />
        </label>
        <NamespaceFields all={all} list={list} options={options} onAll={setAll} onList={setList} />
        <PasswordFields pw={pw} again={again} setPw={setPw} setAgain={setAgain} />
        {error && <Problem error={error} op="create" />}
      </div>
    </Modal>
  );
}

function EditModal({ api, account, self, options, onClose, onDone }: { api: AccountApi; account: ManagedAccount; self: boolean; options: string[]; onClose: () => void; onDone: () => void }) {
  const { t } = useLang();
  const [role, setRole] = useState<Role>(account.role);
  const [all, setAll] = useState(account.allNamespaces);
  const [list, setList] = useState<string[]>(account.namespaces);
  const [disabled, setDisabled] = useState(account.disabled);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const nsOk = all || list.every((n) => LABEL_RE.test(n) && n.length <= 63);
  const change = accountChange(account, { role, allNamespaces: all, namespaces: list, disabled });
  const changed = Object.keys(change).length > 0;
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.update(account.name, change);
      Message.success(t(`已修改 ${account.name}，它的会话已全部退出`, `Changed ${account.name}; its sessions were ended`));
      onDone();
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal visible title={<span className="set-mtitle"><Avatar name={account.name} admin={account.role === "admin"} />{t("编辑账号", "Edit account")} <span className="mono">{account.name}</span></span>} onCancel={onClose} unmountOnExit okText={t("保存", "Save")} cancelText={t("取消", "Cancel")} okButtonProps={{ disabled: !nsOk || !changed }} confirmLoading={busy} onOk={() => void submit()}>
      <div className="set-form">
        {self && <Alert type="warning" content={t("这是你自己的账号：降级、缩小范围或停用后，你会被退出，可能再也进不了账号管理。", "This is your own account: demoting, narrowing or disabling it signs you out and may lock you out of account management.")} />}
        <label className="set-f"><span>{t("角色", "Role")}</span>
          <Radio.Group type="button" value={role} onChange={(v: Role) => setRole(v)} options={[{ label: t("只读", "Viewer"), value: "viewer" }, { label: t("管理员", "Administrator"), value: "admin" }]} />
          <RoleHint role={role} />
        </label>
        <NamespaceFields all={all} list={list} options={options} onAll={setAll} onList={setList} />
        <label className="set-check"><Switch size="small" checked={disabled} onChange={setDisabled} />{t("停用（不能登录，现有会话立即失效）", "Disabled (cannot sign in; sessions end at once)")}</label>
        {error && <Problem error={error} op="change" />}
      </div>
    </Modal>
  );
}

function ResetModal({ api, account, onClose, onDone }: { api: AccountApi; account: ManagedAccount; onClose: () => void; onDone: () => void }) {
  const { t } = useLang();
  const [pw, setPw] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const ok = pw !== "" && again === pw && passwordProblem(pw, again, t) === null;
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.resetPassword(account.name, pw);
      Message.success(t(`已重置 ${account.name} 的密码，下次登录时须改密`, `Reset; ${account.name} must change it at next sign-in`));
      onDone();
    } catch (e) {
      setError(asApiError(e));
    } finally {
      setPw("");
      setAgain("");
      setBusy(false);
    }
  };
  return (
    <Modal visible title={<span className="set-mtitle"><Avatar name={account.name} admin={account.role === "admin"} />{t("重置密码", "Reset password")} <span className="mono">{account.name}</span></span>} onCancel={onClose} unmountOnExit okText={t("重置", "Reset")} cancelText={t("取消", "Cancel")} okButtonProps={{ disabled: !ok, status: "warning" }} confirmLoading={busy} onOk={() => void submit()}>
      <div className="set-form">
        <p className="dim">{t("重置后这个账号的会话全部退出，下次登录必须改密。", "Its sessions end, and it must change the password at next sign-in.")}</p>
        <PasswordFields pw={pw} again={again} setPw={setPw} setAgain={setAgain} />
        {error && <Problem error={error} op="change" />}
      </div>
    </Modal>
  );
}

type Dialog = { kind: "create" } | { kind: "edit" | "reset"; account: ManagedAccount } | null;

export function Accounts() {
  const { account, csrf, demo, backend } = useApp();
  const { t } = useLang();
  // Sample accounts load only on the development server: the production build drops the branch.
  const loaded = useLoad<AccountApi | null>(async () => {
    if (import.meta.env.DEV && demo) return (await import("../../api/accountSample.ts")).sampleAccountApi();
    return csrf ? accountApi(csrf) : null;
  }, [demo, csrf]);
  const api = loaded.data ?? null;
  const allowed = isGlobalAdmin(account, demo);
  const state = useLoad(async () => (api && allowed ? api.list() : []), [api, allowed]);
  const nsState = useLoad(() => backend.namespaces(), [backend]);
  const [dialog, setDialog] = useState<Dialog>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [query, setQuery] = useState("");
  const [roleFilter, setRoleFilter] = useState<"all" | Role | "off">("all");

  if (!allowed) {
    return <><Alert type="info" title={t("需要全局管理员", "Administrator of all namespaces required")} content={t("账号管理只给能访问全部命名空间的管理员。需要新账号或改权限时，请联系他们。", "Accounts are managed by administrators of all namespaces. Ask one of them for a new account or other access.")} /><LoginSecurity /></>;
  }
  if (!api) return <Alert type="error" content={t("没有会话的 CSRF 值，请重新登录。", "No CSRF value for this session; sign in again.")} />;

  const options = nsState.data?.items ?? [];
  const done = () => {
    setDialog(null);
    state.reload();
  };
  const remove = async (name: string) => {
    setError(null);
    try {
      await api.remove(name);
      Message.success(t(`已删除 ${name}`, `Deleted ${name}`));
      state.reload();
    } catch (e) {
      setError(asApiError(e));
    }
  };
  const columns: ColumnProps<ManagedAccount>[] = [
    { title: t("账号", "Name"), render: (_, a) => (
      <span className="set-name">
        <Avatar name={a.name} admin={a.role === "admin"} />
        <span className="mono">{a.name}</span>
        {account?.name === a.name && <Tag size="small" color="arcoblue">{t("当前登录", "You")}</Tag>}
      </span>
    ) },
    { title: t("角色", "Role"), width: 110, render: (_, a) => (a.role === "admin" ? <Badge tone="info" icon="key">{t("管理员", "Admin")}</Badge> : <Badge tone="muted" icon="eye">{t("只读", "Viewer")}</Badge>) },
    { title: t("命名空间", "Namespaces"), render: (_, a) => (a.allNamespaces ? <Badge tone="info" icon="layers">{t("全部命名空间", "All namespaces")}</Badge> : a.namespaces.length === 0 ? <Tooltip content={t("不选命名空间就什么也看不到", "With no namespace nothing is visible")}><span className="faint">{t("无", "None")}</span></Tooltip> : <Chips items={a.namespaces} />) },
    { title: t("状态", "State"), width: 190, render: (_, a) => (
      <span className="set-state">
        {a.disabled ? <Badge tone="bad" icon="ban">{t("已停用", "Disabled")}</Badge> : <Badge tone="good">{t("可用", "Enabled")}</Badge>}
        {a.mustChangePassword && <Tooltip content={t("初始或重置后的密码，下次登录必须改掉", "An initial or reset password; it must be changed at next sign-in")}><span><Badge tone="warn" icon="lock">{t("须改密", "Must change")}</Badge></span></Tooltip>}
      </span>
    ) },
    { title: t("创建", "Created"), width: 110, render: (_, a) => <When iso={a.created} /> },
    { title: t("最近修改", "Updated"), width: 110, render: (_, a) => <When iso={a.updated} /> },
    {
      title: "", width: 220, align: "right", render: (_, a) => (
        <span className="set-actions">
          <Button size="small" type="text" icon={<I name="sliders" />} onClick={() => setDialog({ kind: "edit", account: a })}>{t("编辑", "Edit")}</Button>
          <Button size="small" type="text" icon={<I name="key" />} onClick={() => setDialog({ kind: "reset", account: a })}>{t("重置密码", "Reset password")}</Button>
          {(() => {
            // Refused by the server anyway; the control says so up front.
            const lastAdmin = a.role === "admin" && a.allNamespaces && !a.disabled && enabledGlobalAdmins(rows) <= 1;
            const why = a.name === account?.name
              ? t("不能删除当前登录的账号", "The account signed in cannot be deleted")
              : lastAdmin ? t("不能删除最后一个可用的全局管理员", "The last enabled administrator of all namespaces cannot be deleted") : null;
            if (why) {
              return <Tooltip content={why}><span><Button size="small" type="text" status="danger" disabled>{t("删除", "Delete")}</Button></span></Tooltip>;
            }
            return (
              <Popconfirm title={t(`删除 ${a.name}？`, `Delete ${a.name}?`)} content={t("删除后它的会话立即失效，不能恢复。", "Its sessions end at once; this cannot be undone.")} okButtonProps={{ status: "danger" }} onOk={() => remove(a.name)}>
                <Button size="small" type="text" status="danger">{t("删除", "Delete")}</Button>
              </Popconfirm>
            );
          })()}
        </span>
      ),
    },
  ];
  const rows = state.data ?? [];
  const kpis: KpiItem[] = [
    { icon: "users", label: t("账号", "Accounts"), value: state.data?.length },
    { icon: "key", label: t("管理员", "Administrators"), value: state.data && rows.filter((a) => a.role === "admin").length, foot: state.data && t(`其中全局 ${rows.filter((a) => a.role === "admin" && a.allNamespaces && !a.disabled).length} 个可用`, `${rows.filter((a) => a.role === "admin" && a.allNamespaces && !a.disabled).length} enabled for all namespaces`) },
    { icon: "eye", label: t("只读", "Viewers"), value: state.data && rows.filter((a) => a.role === "viewer").length },
    { icon: "ban", tone: "bad", label: t("已停用", "Disabled"), value: state.data && rows.filter((a) => a.disabled).length },
    { icon: "lock", tone: "warn", label: t("须改密", "Must change password"), value: state.data && rows.filter((a) => a.mustChangePassword).length, foot: t("还没换掉初始或重置的密码", "Still on an initial or reset password") },
  ];
  const q = query.trim().toLowerCase();
  const shown = rows.filter((a) =>
    (q === "" || a.name.includes(q) || a.namespaces.some((n) => n.includes(q))) &&
    (roleFilter === "all" || (roleFilter === "off" ? a.disabled : a.role === roleFilter)),
  );
  return (
    <>
      <KpiRow items={kpis} />
      <Panel
        title={t("账号", "Accounts")}
        sub={t("管理界面的登录账号；命令行与自动化仍用 Bearer 令牌", "Sign-in accounts of this UI; the command line and automation keep bearer tokens")}
        actions={<Button size="small" type="primary" icon={<I name="plus" />} onClick={() => setDialog({ kind: "create" })}>{t("新建账号", "New account")}</Button>}
        flush
      >
        <div className="toolbar set-toolbar">
          <Input size="small" allowClear prefix={<I name="search" />} placeholder={t("按账号名或命名空间搜索", "Search by name or namespace")} value={query} onChange={setQuery} className="set-search" />
          <Radio.Group type="button" size="small" value={roleFilter} onChange={(v: typeof roleFilter) => setRoleFilter(v)} options={[
            { label: t("全部", "All"), value: "all" },
            { label: t("管理员", "Admins"), value: "admin" },
            { label: t("只读", "Viewers"), value: "viewer" },
            { label: t("已停用", "Disabled"), value: "off" },
          ]} />
        </div>
        {error && <div className="set-pad"><Problem error={error} op="change" /></div>}
        <Async state={state}>
          {(all) => all.length === 0 ? (
            <Empty>{t("还没有账号。点「新建账号」给同事开一个，首次登录时对方必须改密。", "No accounts yet. Use \"New account\"; the password must be changed at first sign-in.")}</Empty>
          ) : shown.length === 0 ? (
            <Empty kind="filter">{t("没有符合筛选的账号，换个关键词或筛选。", "No account matches; change the search or filter.")}</Empty>
          ) : (
            <Table rowKey="name" columns={columns} data={shown} pagination={false} border={false} rowClassName={(a) => `${a.disabled ? "set-off" : ""}${account?.name === a.name ? " set-me" : ""}`} />
          )}
        </Async>
      </Panel>
      <p className="faint set-note">{t("改角色、命名空间、停用或重置密码时，这个账号的会话全部退出。登录、改密和账号的每一次修改都写入审计记录。", "Changing a role, namespaces, disabling or resetting a password ends the account's sessions. Sign-ins, password changes and every account change are audited.")}</p>
      <LoginSecurity />
      {dialog?.kind === "create" && <CreateModal api={api} options={options} onClose={() => setDialog(null)} onDone={done} />}
      {dialog?.kind === "edit" && <EditModal api={api} account={dialog.account} self={account?.name === dialog.account.name} options={options} onClose={() => setDialog(null)} onDone={done} />}
      {dialog?.kind === "reset" && <ResetModal api={api} account={dialog.account} onClose={() => setDialog(null)} onDone={done} />}
    </>
  );
}

// What the server does at sign-in (docs/design/ui-accounts.md). Fixed in the control plane; there
// is no API to change it, so the page states the facts and the edit button stays off.
function LoginSecurity() {
  const { t } = useLang();
  const { info } = useApp();
  const facts: { icon: IconName; title: string; value: string; detail: string }[] = [
    { icon: "clock", title: t("会话时长", "Session lifetime"), value: t("空闲 30 分钟 · 最长 12 小时", "30 min idle · 12 h at most"), detail: t("每个账号最多 20 个会话，多了删最旧的。改密、重置、停用、改角色或命名空间时，这个账号的会话全部退出。", "At most 20 per account, the oldest going first. A password change or reset, disabling, or a change of role or namespaces ends all of the account's sessions.") },
    { icon: "lock", title: t("登录失败锁定", "Lockout"), value: t("同一来源连错 10 次 · 锁 15 分钟", "10 failures from one source · 15 min"), detail: t("锁的是「某来源对某账号」，别的来源不受影响，所以谁也锁不住管理员。同一账号连续失败 5 次起，每次登录先等待（250 毫秒起翻倍，最多 5 秒）。", "A source is locked out of one account; other sources are not, so nobody can lock the administrator out. After 5 failures in a row each sign-in first waits (from 250 ms, doubling, at most 5 s).") },
    { icon: "gauge", title: t("来源限流", "Rate per source"), value: t("每分钟约 10 次失败", "About 10 failures a minute"), detail: t("来源是连接的对端；经代理访问时要配可信代理地址段，否则所有人共用一个来源。", "The source is the peer; behind a proxy, list the proxy's addresses as trusted, or everyone shares one source.") },
    { icon: "key", title: t("密码", "Passwords"), value: t(`至少 ${MIN_PASSWORD} 个字符`, `At least ${MIN_PASSWORD} characters`), detail: t("初始与重置的密码首次登录必须改。忘记密码或被锁时，用集群权限从界面之外解锁或重置。", "Initial and reset passwords must be changed at first sign-in. Locked out or forgotten: unlock or reset from outside the UI with cluster permissions.") },
  ];
  return (
    <Panel
      title={t("登录安全", "Sign-in security")}
      sub={t("控制面固定的行为，这里只读", "Fixed in the control plane; read-only here")}
      actions={<Tooltip content={t("未接入：这些值还不能在界面里改", "Not wired: these cannot be changed from the UI yet")}><span><Button size="small" disabled icon={<I name="sliders" />}>{t("修改", "Edit")}</Button></span></Tooltip>}
    >
      {info.mode === "file" && <Alert type="info" className="set-gap" content={t("文件模式没有账号库：只有一个账号 operator，密码就是静态令牌；会话在内存里，进程退出即失效。下面的锁定与限流按 Kubernetes 模式描述。", "File mode has no account database: one account, operator, whose password is the static token; sessions live in memory and end with the process. The lockout and limits below describe Kubernetes mode.")} />}
      <div className="set-facts">
        {facts.map((f) => (
          <div key={f.title} className="set-fact">
            <KpiIcon name={f.icon} />
            <div>
              <span className="dim">{f.title}</span>
              <b>{f.value}</b>
              <p className="faint">{f.detail}</p>
            </div>
          </div>
        ))}
      </div>
      <p className="faint set-note">{t("还没有：多因素认证、自助找回密码、多副本之间的全局限流。", "Not yet: multi-factor sign-in, password recovery, rate limits across replicas.")}</p>
    </Panel>
  );
}
