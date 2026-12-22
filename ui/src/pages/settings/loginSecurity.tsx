import { Alert, Button, Input, InputNumber, Message, Modal, Switch } from "@arco-design/web-react";
import { useEffect, useMemo, useState } from "react";
import { RelaxError, type AccountApi, type LoginSecurityRelaxation, type LoginSecuritySettings, type LoginSecurityView } from "../../api/accounts.ts";
import type { ApiError } from "../../api/backend.ts";
import { I, type IconName } from "../../components/icons.tsx";
import { ErrorBox, KpiIcon, Panel, Tip } from "../../components/ui.tsx";
import { asApiError, isGlobalAdmin, useApp, useLoad } from "../../lib/app.tsx";
import { useLang } from "../../lib/i18n.tsx";
import { FIELDS, LONG_REAUTH_SECONDS, PASSWORD_GROUP, duration, fieldLabel, fromForm, loosened, rangeProblems, settingsBody, toForm, valueOf, valueText } from "./loginSec.ts";

type T = (zh: string, en: string) => string;

const MAX_REASON = 500;

// The sign-in rules (docs/design/ui-accounts.md section 6c): every signed-in account reads them,
// administrators of all namespaces change them. A control plane without them gets the fixed
// facts it always had.
export function LoginSecurity({ api }: { api: AccountApi | null }) {
  const { info } = useApp();
  if (!info.loginSecurity || !api) return <FixedRules />;
  return <Rules api={api} />;
}

function Rules({ api }: { api: AccountApi }) {
  const { t } = useLang();
  const { account, demo, info, refreshMinPassword } = useApp();
  const state = useLoad(() => api.loginSecurity(), [api]);
  const [view, setView] = useState<LoginSecurityView | null>(null);
  const [editing, setEditing] = useState(false);
  useEffect(() => {
    if (state.data) setView(state.data);
  }, [state.data]);
  const admin = isGlobalAdmin(account, demo);

  if (state.error?.status === 503) return <FixedRules note={t("这个安装没有保存登录安全设置，按内置值执行。", "This installation keeps no sign-in rules; the built-in ones are in force.")} />;
  if (state.error) return <Panel title={t("登录安全", "Sign-in security")}><ErrorBox error={state.error} /></Panel>;
  if (!view) return <Panel title={t("登录安全", "Sign-in security")}><span className="faint">{t("加载中…", "Loading…")}</span></Panel>;

  const e = (k: (typeof FIELDS)[number]["key"]) => valueOf(view.effective, view.builtIn, k);
  const weakOff = Boolean(view.effective.allowWeakPasswords);
  const classes = e("passwordCharClasses");
  const facts: { icon: IconName; title: string; value: string; detail: string; warn?: string }[] = [
    { icon: "clock", title: t("会话时长", "Session lifetime"), value: t(`空闲 ${duration(e("idleTimeoutSeconds"), t)} · 最长 ${duration(e("absoluteTimeoutSeconds"), t)}`, `${duration(e("idleTimeoutSeconds"), t)} idle · ${duration(e("absoluteTimeoutSeconds"), t)} at most`), detail: t(`每个账号最多 ${e("maxSessions")} 个会话，多了删最旧的。改密、重置、停用、改角色${info.hostConfig ? "" : "或命名空间"}时，这个账号的会话全部退出。`, `At most ${e("maxSessions")} per account, the oldest going first. A password change or reset, disabling, or a change of role or namespaces ends all of the account's sessions.`) + (e("reauthSeconds") > 0 ? t(` 登录或重新验证后 ${duration(e("reauthSeconds"), t)}内，敏感操作不再要密码。`, ` For ${duration(e("reauthSeconds"), t)} after signing in or re-authenticating, sensitive operations do not ask for the password.`) : "") },
    { icon: "lock", title: t("登录失败锁定", "Lockout"), value: t(`同一来源连错 ${e("maxFailures")} 次 · 锁 ${duration(e("lockSeconds"), t)}`, `${e("maxFailures")} failures from one source · ${duration(e("lockSeconds"), t)}`), detail: t("锁的是「某来源对某账号」，别的来源不受影响，所以谁也锁不住管理员。同一账号连续失败 5 次起，每次登录先等待（250 毫秒起翻倍，最多 5 秒）。", "A source is locked out of one account; other sources are not, so nobody can lock the administrator out. After 5 failures in a row each sign-in first waits (from 250 ms, doubling, at most 5 s).") },
    { icon: "gauge", title: t("来源限流", "Rate per source"), value: t(`每分钟 ${e("sourceSignInsPerMinute")} 次登录`, `${e("sourceSignInsPerMinute")} sign-ins a minute`), detail: t("来源是连接的对端；经代理访问时要配可信代理地址段，否则所有人共用一个来源。", "The source is the peer; behind a proxy, list the proxy's addresses as trusted, or everyone shares one source.") },
    { icon: "key", title: t("密码", "Passwords"), value: [t(`至少 ${e("minPasswordLength")} 个字符`, `At least ${e("minPasswordLength")} characters`), weakOff ? t("弱密码检查关", "Weak-password check off") : t("弱密码检查开", "Weak-password check on"), ...(classes > 0 ? [t(`须含 ${classes} 类字符`, `${classes} kinds of character`)] : [])].join(" · "), warn: weakOff ? t("弱密码检查已关：常见词、键盘连续、重复字符的密码也能设。", "The weak-password check is off: common words, keyboard runs and repeats are accepted.") : undefined, detail: t("弱密码检查拦常见词、键盘或字母连续、重复字符；字符种类指大写、小写、数字、符号。这两项只对新设的密码生效。初始与重置的密码首次登录必须改。忘记密码由管理员在界面重置；管理员自己忘了，在服务器上用命令解锁。", "The weak-password check refuses common words, keyboard or alphabet runs and repeats; the kinds are upper-case, lower-case, digits and symbols. Both apply to passwords set from now on. Initial and reset passwords must be changed at first sign-in. A forgotten password is reset by an administrator here; an administrator's own, from the command line on the server.") },
    { icon: "phone", title: t("两步验证", "Two-step verification"), value: view.effective.requireTOTP ? t("所有账号必须开启", "Required for every account") : t("账号自愿开启", "Each account's choice"), detail: view.twoStep.available ? t("验证器应用里的 6 位动态码（TOTP）。在右上角账号菜单里开启或关闭；丢了手机找管理员重置。", "A 6-digit code from an authenticator app (TOTP). Turn it on or off from the account menu at the top right; a lost phone is reset by an administrator.") : t(`现在不能用：${view.twoStep.reason ?? "控制面没有两步验证的密钥"}`, `Not available: ${view.twoStep.reason ?? "the control plane has no key for it"}`) },
  ];
  const canEdit = admin && view.problem !== "missing";
  return (
    <>
      <Panel
        title={<>{t("登录安全", "Sign-in security")}<Tip>{t("保存后立即生效。", "In force when saved.")}{"\n"}{info.hostConfig
          ? t("保存在本机设置。每次修改记在审计日志里（对象选「登录安全」）。还没有：自助找回密码。", "Kept in this host's settings. Every change is in the audit log (object: Sign-in security). Not yet: password recovery.")
          : t(`保存在 ${view.configMap}。每次修改记在审计日志里（对象选「登录安全」）。还没有：自助找回密码、多副本之间的全局限流。`, `Kept in ${view.configMap}. Every change is in the audit log (object: Sign-in security). Not yet: password recovery, rate limits across replicas.`)}</Tip></>}
        sub={admin ? undefined : t("只读", "Read only")}
        actions={canEdit ? <Button size="small" icon={<I name="sliders" />} onClick={() => setEditing(true)}>{t("修改", "Edit")}</Button> : undefined}
      >
        <Trouble view={view} t={t} />
        <div className="set-facts">
          {facts.map((f) => (
            <div key={f.title} className="set-fact">
              <KpiIcon name={f.icon} />
              <div>
                <span className="dim">{f.title}<Tip>{f.detail}</Tip></span>
                <b>{f.value}</b>
                {f.warn && <span className="set-err">{f.warn}</span>}
              </div>
            </div>
          ))}
        </div>
      </Panel>
      {editing && <EditRules api={api} view={view} onClose={() => setEditing(false)} onSaved={(v) => { setView(v); setEditing(false); refreshMinPassword(); }} onStale={() => { setEditing(false); state.reload(); }} />}
    </>
  );
}

function Trouble({ view, t }: { view: LoginSecurityView; t: T }) {
  if (!view.problem) return null;
  const title = view.problem === "missing"
    ? t("保存设置的对象不见了：现在按内置值与最后读到的值里更严的执行。重新运行 helm upgrade 会建回来。", "The object that keeps the settings is gone: the stricter of the built-in and the last values read is in force. Running helm upgrade again makes it.")
    : view.problem === "unreadable"
      ? t("保存的设置读不懂（被绕过接口改坏了）：现在按内置值与最后读到的值里更严的执行。保存一次会覆盖它，需要填原因。", "The stored settings do not read (changed past the API): the stricter of the built-in and the last values read is in force. A save replaces them, with a reason.")
      : t("现在读不到保存的设置：按内置值与最后读到的值里更严的执行。", "The stored settings cannot be read now: the stricter of the built-in and the last values read is in force.");
  return <Alert type="warning" className="set-gap" title={title} content={view.problemDetail ? <span className="mono faint">{view.problemDetail}</span> : undefined} />;
}

// What the server listed as loosened, or what the page expects it to.
function Loosening({ fields, server, t }: { fields: string[]; server: LoginSecurityRelaxation[] | null; t: T }) {
  const items = server ? server.map((r) => `${fieldLabel(r.field, t)}：${r.from} → ${r.to}`) : fields.map((f) => fieldLabel(f, t));
  if (items.length === 0) return null;
  return (
    <Alert
      type="warning"
      className="set-gap"
      title={t("这次修改会放宽登录安全，需要填写原因", "This change loosens the sign-in rules; give a reason")}
      content={<ul className="set-list">{items.map((s) => <li key={s}>{s}</li>)}</ul>}
    />
  );
}

function EditRules({ api, view, onClose, onSaved, onStale }: { api: AccountApi; view: LoginSecurityView; onClose: () => void; onSaved: (v: LoginSecurityView) => void; onStale: () => void }) {
  const { t } = useLang();
  const [form, setForm] = useState<LoginSecuritySettings>(() => {
    const f: LoginSecuritySettings = {};
    for (const x of FIELDS) f[x.key] = valueOf(view.settings, view.builtIn, x.key);
    f.requireTOTP = Boolean(view.settings.requireTOTP);
    f.allowWeakPasswords = Boolean(view.settings.allowWeakPasswords);
    return f;
  });
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [server, setServer] = useState<{ relaxations: LoginSecurityRelaxation[]; beforeUnknown: boolean } | null>(null);
  const body = useMemo(() => settingsBody(form, view.builtIn), [form, view.builtIn]);
  const bad = rangeProblems(form, view);
  const loose = loosened(form, view);
  const needReason = loose.length > 0 || server !== null || view.problem === "unreadable";
  const ok = bad.length === 0 && (!needReason || reason.trim() !== "") && !busy;
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const v = await api.putLoginSecurity({ settings: body, resourceVersion: view.resourceVersion, ...(reason.trim() ? { reason: reason.trim() } : {}) });
      Message.success(t("已保存，登录安全设置立即生效", "Saved; the sign-in rules are in force"));
      onSaved(v);
    } catch (e) {
      if (e instanceof RelaxError) setServer({ relaxations: e.loosened, beforeUnknown: e.beforeUnknown });
      else if (asApiError(e).status === 409) {
        Message.warning(t("设置在你打开后被别人改过，已重新读取，请再改一次。", "The settings changed since you opened them; they are read again, change them once more."));
        onStale();
      } else setError(asApiError(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal visible title={t("修改登录安全", "Edit sign-in rules")} onCancel={onClose} unmountOnExit okText={t("保存", "Save")} cancelText={t("取消", "Cancel")} okButtonProps={{ disabled: !ok, status: needReason ? "warning" : undefined }} confirmLoading={busy} onOk={() => void submit()} style={{ width: 620 }}>
      {error && <ErrorBox error={error} />}
      <div className="set-ls-grid">
        {FIELDS.filter((f) => !PASSWORD_GROUP.includes(f.key)).map((f) => {
          const r = view.ranges[f.key];
          const minutes = f.unit === "seconds";
          const v = form[f.key] ?? 0;
          return (
            <label key={f.key} className="set-f">
              <span>{fieldLabel(f.key, t)}<Tip>
                {r ? t(`${valueText(f.key, r.min, t)} 到 ${valueText(f.key, r.max, t)}`, `${valueText(f.key, r.min, t)} to ${valueText(f.key, r.max, t)}`) : ""}
                {t(`，默认 ${valueText(f.key, view.builtIn[f.key], t)}`, `; default ${valueText(f.key, view.builtIn[f.key], t)}`)}
                {f.key === "absoluteTimeoutSeconds" && t("，不短于空闲超时", "; not below the idle timeout")}
                {f.key === "reauthSeconds" && t("。刚登录或重新验证后，这段时间内敏感操作不再要求输入密码；新建 API 令牌、换验证器、重生恢复码每次仍需验证。调短立即生效。", ". Just after signing in or re-authenticating, sensitive operations do not ask for the password again for this long; making an API token, changing the authenticator and new recovery codes ask every time. Shortening applies at once.")}
              </Tip></span>
              <InputNumber
                size="small"
                min={r ? toForm(f.key, r.min) : 1}
                max={r ? toForm(f.key, r.max) : undefined}
                precision={0}
                value={toForm(f.key, v)}
                suffix={minutes ? t("分钟", "min") : undefined}
                onChange={(n) => setForm({ ...form, [f.key]: typeof n === "number" ? fromForm(f.key, n) : 0 })}
                error={bad.includes(f.key)}
              />
              {f.key === "reauthSeconds" && v > LONG_REAUTH_SECONDS && <span className="set-err">{t("时长越长，会话被盗后可直接做敏感操作的时间越长。", "The longer it is, the longer a stolen session can do sensitive things outright.")}</span>}
            </label>
          );
        })}
      </div>
      <div className="set-f">
        <span className="dim">{t("密码", "Passwords")}<Tip>{t("只对之后新设、重置、新建的密码生效；已有的密码下次修改时才按新规则查。", "Apply to passwords set, reset or created from now on; a password already set is checked at its next change.")}</Tip></span>
        <label className="set-check">
          <Switch size="small" checked={!form.allowWeakPasswords} onChange={(b) => setForm({ ...form, allowWeakPasswords: !b })} />
          {fieldLabel("allowWeakPasswords", t)}
          <Tip>{t("拦常见词、键盘连续、重复字符。", "Refuses common words, keyboard runs and repeated characters.")}</Tip>
        </label>
        {form.allowWeakPasswords && <span className="set-err">{t("关掉后，常见词、键盘连续、重复字符的密码也能设。", "Off, passwords of common words, keyboard runs and repeats are accepted.")}</span>}
        <label className="set-check">
          {t("至少包含", "At least")}
          <InputNumber size="small" style={{ width: 72 }} min={view.ranges.passwordCharClasses?.min ?? 0} max={view.ranges.passwordCharClasses?.max ?? 4} precision={0} value={form.passwordCharClasses ?? 0} onChange={(n) => setForm({ ...form, passwordCharClasses: typeof n === "number" ? n : 0 })} error={bad.includes("passwordCharClasses")} />
          {t("类字符：大写/小写/数字/符号", "kinds: upper, lower, digit, symbol")}
          <Tip>{t("0 = 不要求，只对新设的密码生效。", "0 asks for none; applies to passwords set from now on.")}</Tip>
        </label>
      </div>
      <div className="set-f">
        <label className="set-check">
          <Switch size="small" checked={Boolean(form.requireTOTP)} disabled={!view.twoStep.available && !form.requireTOTP} onChange={(b) => setForm({ ...form, requireTOTP: b })} />
          {fieldLabel("requireTOTP", t)}
          {view.twoStep.available && <Tip>{t("打开后，还没开两步验证的账号登录后只能先设置两步验证，其余都用不了；已登录的会话在下一次请求时同样受限。", "Once on, an account without it can only set it up after signing in; sessions already open are held to the same at their next request.")}</Tip>}
        </label>
        {!view.twoStep.available && <span className="faint set-help">{t(`现在不能打开：${view.twoStep.reason ?? "控制面没有两步验证的密钥"}`, `Cannot be turned on now: ${view.twoStep.reason ?? "the control plane has no key for it"}`)}</span>}
      </div>
      <Loosening fields={loose} server={server?.relaxations ?? null} t={t} />
      {server?.beforeUnknown && <Alert type="warning" className="set-gap" content={t("保存的设置读不懂，任何保存都要填原因。", "The stored settings do not read; every save needs a reason.")} />}
      {needReason && (
        <div className="set-f">
          <span>{t("原因（写入审计记录）", "Reason (goes into the audit log)")}</span>
          <Input.TextArea className="ta-grow" value={reason} maxLength={MAX_REASON} showWordLimit onChange={setReason} placeholder={t("为什么要放宽", "Why loosen them")} />
        </div>
      )}
    </Modal>
  );
}

// A control plane before the sign-in rules were kept, or file mode without accounts.
function FixedRules({ note }: { note?: string }) {
  const { t } = useLang();
  const { info } = useApp();
  const facts: { icon: IconName; title: string; value: string; detail: string; warn?: string }[] = [
    { icon: "clock", title: t("会话时长", "Session lifetime"), value: t("空闲 30 分钟 · 最长 12 小时", "30 min idle · 12 h at most"), detail: t("每个账号最多 20 个会话，多了删最旧的。", "At most 20 per account, the oldest going first.") },
    { icon: "lock", title: t("登录失败锁定", "Lockout"), value: t("同一来源连错 10 次 · 锁 15 分钟", "10 failures from one source · 15 min"), detail: t("锁的是「某来源对某账号」，别的来源不受影响。", "A source is locked out of one account; other sources are not.") },
    { icon: "gauge", title: t("来源限流", "Rate per source"), value: t("每分钟约 10 次", "About 10 a minute"), detail: t("来源是连接的对端；经代理访问时要配可信代理地址段。", "The source is the peer; behind a proxy, list the proxy's addresses as trusted.") },
    { icon: "key", title: t("密码", "Passwords"), value: t("至少 12 个字符", "At least 12 characters"), detail: t("初始与重置的密码首次登录必须改。", "Initial and reset passwords must be changed at first sign-in.") },
  ];
  return (
    <Panel title={t("登录安全", "Sign-in security")} sub={t("这个控制面按内置值执行", "The built-in rules are in force here")}>
      {info.mode === "file" && !info.hostConfig && <Alert type="info" className="set-gap" content={t("文件模式没有账号库：只有一个账号 operator，密码就是静态令牌；会话在内存里，进程退出即失效。", "File mode has no account database: one account, operator, whose password is the static token; sessions live in memory and end with the process.")} />}
      {note && <Alert type="info" className="set-gap" content={note} />}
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
    </Panel>
  );
}
