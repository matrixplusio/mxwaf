import { Alert, Button, Dropdown, Input, Menu, Message, Modal, Popconfirm, Radio, Select, Switch, Table, Tag, Tooltip } from "@arco-design/web-react";
import type { ColumnProps } from "@arco-design/web-react/es/Table/interface";
import { useEffect, useState } from "react";
import { ACCOUNT_NAME, accountApi, accountChange, locked, type AccountApi, type ManagedAccount } from "../../api/accounts.ts";
import type { ApiError } from "../../api/backend.ts";
import { I } from "../../components/icons.tsx";
import { Avatar, Chips, KpiRow, When, type KpiItem } from "./parts.tsx";
import { Async, Badge, Empty, ErrorBox, Panel, Tip } from "../../components/ui.tsx";
import { asApiError, isGlobalAdmin, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { LoginSecurity } from "./loginSecurity.tsx";
import { LABEL_RE } from "../../lib/policy.ts";
import { dateTime } from "../../lib/time.ts";
import { charClasses, classesRuleText, containsName, isWeakPassword, weakPasswordText, type PasswordRules } from "../../lib/password.ts";

type T = (zh: string, en: string) => string;
type Role = ManagedAccount["role"];

const MAX_PASSWORD_BYTES = 1024;
const MAX_NAMESPACES = 256;

// Passwords are limited in bytes on the server, not characters.
const bytes = (s: string) => new TextEncoder().encode(s).length;

function passwordProblem(pw: string, again: string, t: T, rules: PasswordRules, name: string): string | null {
  const min = rules.min;
  if (pw === "") return null;
  if (bytes(pw) < min) return t(`至少 ${min} 个字符`, `At least ${min} characters`);
  if (bytes(pw) > MAX_PASSWORD_BYTES) return t("太长", "Too long");
  if (containsName(pw, name)) return t("不能包含账号名或 mxwaf", "Must contain neither the account name nor mxwaf");
  if (charClasses(pw) < rules.classes) return t(`至少包含 ${rules.classes} 类字符：大写、小写、数字、符号`, `Needs ${rules.classes} kinds: upper-case, lower-case, digits, symbols`);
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

function Problem({ error, op, name = "" }: { error: ApiError; op: "create" | "change"; name?: string }) {
  const { t } = useLang();
  if (isWeakPassword(error)) return <Alert type="error" content={weakPasswordText(error, t, name)} />;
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
function strength(pw: string, min: number): 0 | 1 | 2 | 3 | 4 {
  const n = bytes(pw);
  if (n === 0) return 0;
  if (n < min) return 1;
  if (n < min + 4) return 2;
  if (n < min + 8) return 3;
  return 4;
}

function Strength({ pw }: { pw: string }) {
  const { t } = useLang();
  const min = useApp().minPassword;
  const s = strength(pw, min);
  if (s === 0) return null;
  const text = [
    "",
    t(`太短：还差 ${min - bytes(pw)} 个字符`, `Too short: ${min - bytes(pw)} more characters`),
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

function PasswordFields({ pw, again, name, setPw, setAgain }: { pw: string; again: string; name: string; setPw: (s: string) => void; setAgain: (s: string) => void }) {
  const { t } = useLang();
  const rules = useApp().passwordRules;
  const min = rules.min;
  const problem = passwordProblem(pw, again, t, rules, name);
  const classesRule = classesRuleText(rules.classes, t);
  return (
    <>
      <label className="set-f"><span>{t("初始密码", "Initial password")}<Tip>{t(`至少 ${min} 个字符${classesRule ? `，${classesRule}` : ""}，不含账号名和 mxwaf${rules.allowWeak ? "" : "；服务端还会拒绝常见词、键盘或字母连续、重复字符"}。对方首次登录时必须改掉它；请用另外的渠道交给对方，不要发在聊天记录里。`, `At least ${min} characters${classesRule ? `, ${classesRule}` : ""}, neither the name nor mxwaf${rules.allowWeak ? "" : "; the server also refuses common words, keyboard or alphabet runs, repeats"}. It must be changed at first sign-in; hand it over another way, not in a chat log.`)}</Tip></span>
        <Input.Password value={pw} autoComplete="new-password" onChange={setPw} status={problem && pw ? "error" : undefined} />
      </label>
      <label className="set-f"><span>{t("再输入一次", "Repeat")}</span>
        <Input.Password value={again} autoComplete="new-password" onChange={setAgain} />
      </label>
      <Strength pw={pw} />
      {problem && <span className="set-err">{problem}</span>}
    </>
  );
}

function RoleHint() {
  const { t } = useLang();
  const host = useApp().info.hostConfig;
  return <Tip>{t("只读：只能查看，不能做任何修改。", "Viewer: can look, cannot change anything.")}{"\n"}{host ? t("管理员：能改全部设置并管理账号。", "Administrator: changes every setting and manages accounts.") : t("管理员：在可访问的命名空间里能改策略；同时拥有全部命名空间才能管理账号。", "Administrator: changes policies in its namespaces; with all namespaces it also manages accounts.")}</Tip>;
}

function CreateModal({ api, options, onClose, onDone }: { api: AccountApi; options: string[]; onClose: () => void; onDone: () => void }) {
  const { t } = useLang();
  const { refreshMinPassword, info } = useApp();
  // A host has one configuration and no namespaces: every account sees all of it.
  const host = info.hostConfig === true;
  useEffect(() => refreshMinPassword(), [refreshMinPassword]);
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [all, setAll] = useState(host);
  const [list, setList] = useState<string[]>([]);
  const [pw, setPw] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const nameOk = ACCOUNT_NAME.test(name);
  const nsOk = all || list.every((n) => LABEL_RE.test(n) && n.length <= 63);
  const ok = nameOk && nsOk && pw !== "" && again === pw && passwordProblem(pw, again, t, useApp().passwordRules, name) === null;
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
        <label className="set-f"><span>{t("账号名", "Name")}<Tip>{t("小写字母、数字、. _ -，1–63 个字符，首尾是字母或数字", "Lower-case letters, digits, . _ -, 1 to 63, starting and ending with a letter or digit")}</Tip></span>
          <Input value={name} maxLength={63} spellCheck={false} autoComplete="off" status={name && !nameOk ? "error" : undefined} onChange={(v) => setName(v.trim())} />
          {name && !nameOk && <span className="set-err">{t("小写字母、数字、. _ -，1–63 个字符，首尾是字母或数字", "Lower-case letters, digits, . _ -, 1 to 63, starting and ending with a letter or digit")}</span>}
        </label>
        <div className="set-f"><span>{t("角色", "Role")}<RoleHint /></span>
          <Radio.Group type="button" value={role} onChange={(v: Role) => setRole(v)} options={[{ label: t("只读", "Viewer"), value: "viewer" }, { label: t("管理员", "Administrator"), value: "admin" }]} />
        </div>
        {!host && <NamespaceFields all={all} list={list} options={options} onAll={setAll} onList={setList} />}
        <PasswordFields pw={pw} again={again} name={name} setPw={(s) => { setPw(s); setError(null); }} setAgain={(s) => { setAgain(s); setError(null); }} />
        {error && <Problem error={error} op="create" name={name} />}
      </div>
    </Modal>
  );
}

function EditModal({ api, account, self, options, onClose, onDone }: { api: AccountApi; account: ManagedAccount; self: boolean; options: string[]; onClose: () => void; onDone: () => void }) {
  const { t } = useLang();
  const host = useApp().info.hostConfig === true;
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
        <div className="set-f"><span>{t("角色", "Role")}<RoleHint /></span>
          <Radio.Group type="button" value={role} onChange={(v: Role) => setRole(v)} options={[{ label: t("只读", "Viewer"), value: "viewer" }, { label: t("管理员", "Administrator"), value: "admin" }]} />
        </div>
        {!host && <NamespaceFields all={all} list={list} options={options} onAll={setAll} onList={setList} />}
        <label className="set-check"><Switch size="small" checked={disabled} onChange={setDisabled} />{t("停用（不能登录，现有会话立即失效）", "Disabled (cannot sign in; sessions end at once)")}</label>
        {error && <Problem error={error} op="change" />}
      </div>
    </Modal>
  );
}

function ResetModal({ api, account, onClose, onDone }: { api: AccountApi; account: ManagedAccount; onClose: () => void; onDone: () => void }) {
  const { t } = useLang();
  const { refreshMinPassword } = useApp();
  useEffect(() => refreshMinPassword(), [refreshMinPassword]);
  const [pw, setPw] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const ok = pw !== "" && again === pw && passwordProblem(pw, again, t, useApp().passwordRules, account.name) === null;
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
        <PasswordFields pw={pw} again={again} name={account.name} setPw={(s) => { setPw(s); setError(null); }} setAgain={(s) => { setAgain(s); setError(null); }} />
        {error && <Problem error={error} op="change" name={account.name} />}
      </div>
    </Modal>
  );
}

function lockText(a: ManagedAccount, t: T): string {
  const parts: string[] = [];
  if ((a.lockedSources ?? 0) > 0) parts.push(a.lockedUntil ? t(`${a.lockedSources} 个来源被锁，最晚到 ${dateTime(a.lockedUntil)}`, `${a.lockedSources} sources locked, the last until ${dateTime(a.lockedUntil)}`) : t(`${a.lockedSources} 个来源被锁`, `${a.lockedSources} sources locked`));
  if (a.secondStepSuspendedUntil && Date.parse(a.secondStepSuspendedUntil) > Date.now()) parts.push(t(`两步验证暂停到 ${dateTime(a.secondStepSuspendedUntil)}`, `two-step paused until ${dateTime(a.secondStepSuspendedUntil)}`));
  return parts.join("；");
}

type Dialog = { kind: "create" } | { kind: "edit" | "reset"; account: ManagedAccount } | null;

export function Accounts() {
  const { account, csrf, demo, backend, info } = useApp();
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
    return <><Alert type="info" title={t("需要全局管理员", "Administrator of all namespaces required")} content={t("账号管理只给能访问全部命名空间的管理员。需要新账号或改权限时，请联系他们。", "Accounts are managed by administrators of all namespaces. Ask one of them for a new account or other access.")} /><LoginSecurity api={api} /></>;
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
  const resetTOTP = async (name: string) => {
    setError(null);
    try {
      await api.resetTOTP(name);
      Message.success(t(`已重置 ${name} 的两步验证`, `Reset ${name}'s two-step verification`));
      state.reload();
    } catch (e) {
      const err = asApiError(e);
      // Your own is turned off from the account menu, with a code or the password.
      if (err.status === 409 && name === account?.name) Message.warning(t("不能重置自己的两步验证：从右上角账号菜单「两步验证」里自己关闭。", "Your own cannot be reset here: turn it off yourself from the account menu, under Two-step verification."));
      else setError(err);
    }
  };
  const unlock = async (name: string) => {
    setError(null);
    try {
      await api.unlock(name);
      Message.success(t(`已解锁 ${name}`, `Unlocked ${name}`));
      state.reload();
    } catch (e) {
      setError(asApiError(e));
    }
  };
  const endSessions = async (name: string) => {
    setError(null);
    try {
      const n = await api.endSessions(name);
      if (n === 0) Message.info(t(`${name} 没有进行中的会话`, `${name} has no open session`));
      else Message.success(t(`${name} 的 ${n} 个会话已结束`, `${n} of ${name}'s sessions ended`));
    } catch (e) {
      setError(asApiError(e));
    }
  };
  const columns: ColumnProps<ManagedAccount>[] = [
    { title: t("账号", "Name"), width: 200, render: (_, a) => (
      <span className="set-name">
        <Avatar name={a.name} admin={a.role === "admin"} />
        <span className="mono">{a.name}</span>
        {account?.name === a.name && <Tag size="small" color="arcoblue">{t("当前登录", "You")}</Tag>}
      </span>
    ) },
    { title: t("角色", "Role"), width: 110, render: (_, a) => (a.role === "admin" ? <Badge tone="info" icon="key">{t("管理员", "Admin")}</Badge> : <Badge tone="muted" icon="eye">{t("只读", "Viewer")}</Badge>) },
    ...(info.hostConfig ? [] : [{ title: t("命名空间", "Namespaces"), render: (_: unknown, a: ManagedAccount) => (a.allNamespaces ? <Badge tone="info" icon="layers">{t("全部命名空间", "All namespaces")}</Badge> : a.namespaces.length === 0 ? <Tooltip content={t("不选命名空间就什么也看不到", "With no namespace nothing is visible")}><span className="faint">{t("无", "None")}</span></Tooltip> : <Chips items={a.namespaces} />) }]),
    { title: t("状态", "State"), width: 240, render: (_, a) => (
      <span className="set-state">
        {a.disabled ? <Badge tone="bad" icon="ban">{t("已停用", "Disabled")}</Badge> : <Badge tone="good">{t("可用", "Enabled")}</Badge>}
        {a.mustChangePassword && <Tooltip content={t("初始或重置后的密码，下次登录必须改掉", "An initial or reset password; it must be changed at next sign-in")}><span><Badge tone="warn" icon="lock">{t("须改密", "Must change")}</Badge></span></Tooltip>}
        {a.totpEnabled && <Tooltip content={t("登录要输入验证器应用里的 6 位数字", "Signing in takes a code from an authenticator app")}><span><Badge tone="info" icon="phone">{t("两步验证", "Two-step")}</Badge></span></Tooltip>}
        {locked(a) && <Tooltip content={lockText(a, t)}><span><Badge tone="bad" icon="lock">{t("锁定中", "Locked")}</Badge></span></Tooltip>}
      </span>
    ) },
    { title: t("最近登录", "Last sign-in"), width: 150, render: (_, a) => (a.lastSignIn ? (
      <span className="set-last" style={{ display: "grid" }}><When iso={a.lastSignIn.time} />{a.lastSignIn.source && <span className="mono faint nowrap">{a.lastSignIn.source}</span>}</span>
    ) : a.lastSignIn === null ? <span className="faint">{t("从未", "Never")}</span> : <span className="faint">—</span>) },
    { title: t("创建", "Created"), width: 110, render: (_, a) => <When iso={a.created} /> },
    { title: t("最近修改", "Updated"), width: 110, render: (_, a) => <When iso={a.updated} /> },
    {
      title: "", width: 300, align: "right", render: (_, a) => (
        <span className="set-actions">
          <Button size="small" type="text" icon={<I name="sliders" />} onClick={() => setDialog({ kind: "edit", account: a })}>{t("编辑", "Edit")}</Button>
          <Button size="small" type="text" icon={<I name="key" />} onClick={() => setDialog({ kind: "reset", account: a })}>{t("重置密码", "Reset password")}</Button>
          {locked(a) && (
            <Popconfirm title={t(`解锁 ${a.name}？`, `Unlock ${a.name}?`)} content={t("清掉这个账号在各来源的失败次数与锁定，以及两步验证的暂停；来源的人机验证次数不清，那里登录可能仍要先过安全验证。确认是本人在试再解锁；会写入审计记录（放宽）。", "Clears this account's failures and locks from every source, and the two-step pause; the sources' challenge counts stay, so signing in from them may still run a security check first. Unlock only once sure it is the owner trying; audited as a relaxation.")} okButtonProps={{ status: "warning" }} onOk={() => void unlock(a.name)}>
              <Button size="small" type="text" icon={<I name="undo" />}>{t("解锁", "Unlock")}</Button>
            </Popconfirm>
          )}
          {(() => {
            // The rarer and harsher ones under More, each with its own confirmation.
            const lastAdmin = a.role === "admin" && a.allNamespaces && !a.disabled && enabledGlobalAdmins(rows) <= 1;
            const self = a.name === account?.name;
            const noDelete = self
              ? t("不能删除当前登录的账号", "The account signed in cannot be deleted")
              : lastAdmin ? t("不能删除最后一个可用的全局管理员", "The last enabled administrator of all namespaces cannot be deleted") : null;
            const ask = (key: string) => {
              if (key === "out") {
                Modal.confirm({ title: t(`让 ${a.name} 全部下线？`, `Sign ${a.name} out everywhere?`), content: t("它所有的会话立即结束，要重新登录。密码不变。", "All its sessions end at once; it must sign in again. The password stays."), okButtonProps: { status: "warning" }, onOk: () => endSessions(a.name) });
              } else if (key === "totp") {
                Modal.confirm({ title: t(`重置 ${a.name} 的两步验证？`, `Reset ${a.name}'s two-step verification?`), content: t("用于手机和恢复码都丢了的情况：关掉它的两步验证，它的会话全部退出，之后用密码登录、再自己重新开启。会写入审计记录。", "For a lost phone and lost recovery codes: its two-step verification goes off and its sessions end; it then signs in with the password and sets it up again. Audited."), okButtonProps: { status: "warning" }, onOk: () => resetTOTP(a.name) });
              } else if (key === "delete" && !noDelete) {
                Modal.confirm({ title: t(`删除 ${a.name}？`, `Delete ${a.name}?`), content: t("删除后它的会话立即失效，不能恢复。", "Its sessions end at once; this cannot be undone."), okButtonProps: { status: "danger" }, onOk: () => remove(a.name) });
              }
            };
            return (
              <Dropdown
                trigger="click"
                position="br"
                droplist={
                  <Menu onClickMenuItem={ask}>
                    {/* One's own: end-others from the account menu; the server answers 409 here. */}
                    {!self && <Menu.Item key="out"><I name="logout" /> {t("全部下线", "Sign out everywhere")}</Menu.Item>}
                    {/* One's own goes off from the account menu, with a code or the password: the server refuses it here. */}
                    {a.totpEnabled && !self && <Menu.Item key="totp"><I name="phone" /> {t("重置两步验证", "Reset two-step")}</Menu.Item>}
                    <Menu.Item key="delete" disabled={noDelete !== null}>
                      <span style={{ color: noDelete ? undefined : "rgb(var(--danger-6))" }}>{t("删除", "Delete")}</span>
                      {noDelete && <span className="faint"> · {noDelete}</span>}
                    </Menu.Item>
                  </Menu>
                }
              >
                <Button size="small" type="text" icon={<I name="more" />}>{t("更多", "More")}</Button>
              </Dropdown>
            );
          })()}
        </span>
      ),
    },
  ];
  const rows = state.data ?? [];
  const kpis: KpiItem[] = [
    { icon: "users", label: t("账号", "Accounts"), value: state.data?.length },
    { icon: "key", label: t("管理员", "Administrators"), value: state.data && rows.filter((a) => a.role === "admin").length, foot: state.data && (info.hostConfig ? t(`其中 ${rows.filter((a) => a.role === "admin" && !a.disabled).length} 个可用`, `${rows.filter((a) => a.role === "admin" && !a.disabled).length} enabled`) : t(`其中全局 ${rows.filter((a) => a.role === "admin" && a.allNamespaces && !a.disabled).length} 个可用`, `${rows.filter((a) => a.role === "admin" && a.allNamespaces && !a.disabled).length} enabled for all namespaces`) )},
    { icon: "eye", label: t("只读", "Viewers"), value: state.data && rows.filter((a) => a.role === "viewer").length },
    { icon: "ban", tone: "bad", label: t("已停用", "Disabled"), value: state.data && rows.filter((a) => a.disabled).length },
    { icon: "lock", tone: "bad", label: t("锁定中", "Locked"), value: state.data && rows.filter((a) => locked(a)).length, foot: t("连续输错被锁或两步验证暂停", "Locked by failures, or two-step paused") },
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
        title={<>{t("账号", "Accounts")}<Tip>{t("管理界面的登录账号；命令行与自动化用 API 令牌。", "Sign-in accounts of this UI; the command line and automation use API tokens.")}{"\n"}{info.hostConfig ? t("改角色、停用或重置密码时，这个账号的会话全部退出。登录、改密和账号的每一次修改都写入审计记录。", "Changing a role, disabling or resetting a password ends the account's sessions. Sign-ins, password changes and every account change are audited.") : t("改角色、命名空间、停用或重置密码时，这个账号的会话全部退出。登录、改密和账号的每一次修改都写入审计记录。", "Changing a role, namespaces, disabling or resetting a password ends the account's sessions. Sign-ins, password changes and every account change are audited.")}</Tip></>}
        actions={<Button size="small" type="primary" icon={<I name="plus" />} onClick={() => setDialog({ kind: "create" })}>{t("新建账号", "New account")}</Button>}
        flush
      >
        <div className="toolbar set-toolbar">
          <Input size="small" allowClear prefix={<I name="search" />} placeholder={info.hostConfig ? t("按账号名搜索", "Search by name") : t("按账号名或命名空间搜索", "Search by name or namespace")} value={query} onChange={setQuery} className="set-search" />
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
      <LoginSecurity api={api} />
      {dialog?.kind === "create" && <CreateModal api={api} options={options} onClose={() => setDialog(null)} onDone={done} />}
      {dialog?.kind === "edit" && <EditModal api={api} account={dialog.account} self={account?.name === dialog.account.name} options={options} onClose={() => setDialog(null)} onDone={done} />}
      {dialog?.kind === "reset" && <ResetModal api={api} account={dialog.account} onClose={() => setDialog(null)} onDone={done} />}
    </>
  );
}
