import { Alert, Button, Input, Modal } from "@arco-design/web-react";
import { useEffect, useState } from "react";
import { ApiError } from "../api/backend.ts";
import { solveInWorker } from "../api/pow.ts";
import { changePassword, type Account } from "../api/session.ts";
import { useLang } from "../lib/i18n.tsx";
import { MAX_PASSWORD, classesRuleText, passwordChecks, passwordProblem, type PasswordRules } from "../lib/password.ts";

// The account menu's password change. A change ends every session of the account and the
// answer carries a new one in its cookie, so the page reloads to pick up its CSRF token.
export function PasswordModal({ account, csrf, rules, onClose }: { account: Account; csrf: string; rules: PasswordRules; onClose: () => void }) {
  const minPassword = rules.min;
  const { t } = useLang();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const c = passwordChecks(current, next, again, account.name, minPassword, rules.classes);
  const classesRule = classesRuleText(rules.classes, t);
  // A refusal is about the password that was sent; once it is edited the message is stale.
  useEffect(() => setError(null), [next, again]);

  const save = async () => {
    if (!c.ok || busy) return;
    setBusy(true);
    setError(null);
    try {
      await changePassword(csrf, current, next, { solve: solveInWorker, onChallenge: () => setChecking(true) });
      setDone(true);
      setTimeout(() => location.reload(), 1500);
    } catch (e) {
      setError(passwordProblem(e, t, account.name));
      // Only a refused current password is cleared: after a weak new one it was right.
      if (e instanceof ApiError && e.status === 403) setCurrent("");
    } finally {
      setBusy(false);
      setChecking(false);
    }
  };

  const rule = (met: boolean, zh: string, en: string) => <li style={{ color: met ? "rgb(var(--green-6))" : "var(--color-text-3)" }}>{met ? "✓" : "·"} {t(zh, en)}</li>;
  return (
    <Modal
      visible
      title={t("修改密码", "Change password")}
      onCancel={done ? undefined : onClose}
      maskClosable={false}
      unmountOnExit
      footer={done ? null : (
        <>
          <Button onClick={onClose} disabled={busy}>{t("取消", "Cancel")}</Button>
          <Button type="primary" disabled={!c.ok} loading={busy} onClick={() => void save()}>
            {busy && checking ? t("正在进行安全验证…", "Running a security check…") : t("修改密码", "Change password")}
          </Button>
        </>
      )}
      style={{ width: 460 }}
    >
      {done ? (
        <Alert type="success" content={t("密码已修改。这个账号的其他会话已全部退出，页面即将刷新。", "The password is changed. The account's other sessions have ended; the page reloads now.")} />
      ) : (
        <form className="set-form" onSubmit={(e) => { e.preventDefault(); void save(); }}>
          <p className="faint">{t(`账号 ${account.name}。改好后这个账号在其他浏览器、设备上的登录会全部退出。`, `Account ${account.name}. Once changed, its sign-ins on other browsers and devices end.`)}</p>
          <Input.Password autoComplete="current-password" autoFocus maxLength={MAX_PASSWORD} value={current} onChange={setCurrent} placeholder={t("当前密码", "Current password")} />
          <Input.Password autoComplete="new-password" maxLength={MAX_PASSWORD + 1} value={next} onChange={setNext} placeholder={t("新密码", "New password")} />
          <Input.Password autoComplete="new-password" maxLength={MAX_PASSWORD + 1} value={again} onChange={setAgain} placeholder={t("再输一次新密码", "New password again")} />
          <ul style={{ listStyle: "none", margin: 0, padding: 0, display: "grid", gridTemplateColumns: "1fr 1fr", gap: "4px 12px", fontSize: 13 }}>
            {rule(c.long, `至少 ${minPassword} 个字符`, `At least ${minPassword} characters`)}
            {rule(c.differs, "与当前密码不同", "Not the current password")}
            {rule(c.notName, "不含用户名和 mxwaf", "Neither the name nor mxwaf")}
            {rule(c.matches, "两次输入一致", "Both entries match")}
            {classesRule && <li style={{ gridColumn: "1 / -1", color: c.classes ? "rgb(var(--green-6))" : "var(--color-text-3)" }}>{c.classes ? "✓" : "·"} {classesRule}</li>}
          </ul>
          {!rules.allowWeak && <p className="faint">{t("服务端还会拒绝常见词、键盘或字母连续、重复字符等弱密码。", "The server also refuses weak ones: common words, keyboard or alphabet runs, repeats.")}</p>}
          {error && <Alert type="error" content={error} />}
          <button type="submit" hidden />
        </form>
      )}
    </Modal>
  );
}
