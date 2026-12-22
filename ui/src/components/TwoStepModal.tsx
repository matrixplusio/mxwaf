import { Alert, Button, Input, Modal, Popconfirm, Radio } from "@arco-design/web-react";
import { useState } from "react";
import { ApiError } from "../api/backend.ts";
import { disableTOTP, newRecoveryCodes, type Account, type TwoStepState } from "../api/session.ts";
import { useLang } from "../lib/i18n.tsx";
import { Badge } from "./ui.tsx";
import { RecoveryCodes, TotpSetup } from "./TotpSetup.tsx";
import { codeOf, isCode, pausedText, waitText } from "../lib/totp.ts";

// The account menu's two-step verification: set it up, or turn it off with a code or the
// password. Turning it on replaces the session, so the page reloads when done.
export function TwoStepModal({ account, csrf, twoStep, onClose }: { account: Account; csrf: string; twoStep: TwoStepState | null; onClose: () => void }) {
  const { t } = useLang();
  const [setting, setSetting] = useState(false);
  const [by, setBy] = useState<"code" | "password">("code");
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [rebinding, setRebinding] = useState(false);
  const [codes, setCodes] = useState<string[] | null>(null);
  const left = twoStep?.recoveryCodesLeft;
  const on = account.totpEnabled === true;
  const available = twoStep?.available !== false;
  const ok = !busy && (by === "code" ? isCode(value) : value !== "" && value.length <= 1024);

  const turnOff = async () => {
    setBusy(true);
    setError(null);
    try {
      await disableTOTP(csrf, by === "code" ? { code: codeOf(value) } : { password: value });
      location.reload();
    } catch (e) {
      setValue("");
      if (e instanceof ApiError && e.status === 403) setError(by === "code" ? t("验证码不对。连续错误会锁定。", "The code is wrong. Repeated failures lock the account.") : t("密码不对。连续错误会锁定。", "The password is wrong. Repeated failures lock the account."));
      else if (e instanceof ApiError && e.status === 409) setError(t("关不了：管理员要求所有账号开启两步验证。", "It cannot be turned off: an administrator requires it for every account."));
      else if (e instanceof ApiError && e.status === 429) setError(by === "code" ? pausedText(e.retryAfter, t) : t(`尝试太频繁，${waitText(e.retryAfter, t)}再试。`, `Too many attempts; try again ${waitText(e.retryAfter, t)}.`));
      else setError(t("没有关掉，请稍后再试。", "Not turned off; try again later."));
    } finally {
      setBusy(false);
    }
  };

  const regenerate = async () => {
    setBusy(true);
    setError(null);
    try {
      setCodes(await newRecoveryCodes(csrf));
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) setError(t("需要先确认身份才能重新生成。", "It takes a fresh proof that it is you."));
      else if (e instanceof ApiError && e.status === 404) setError(t("这个控制面还不能重新生成恢复码。", "This control plane cannot make new recovery codes yet."));
      else setError(t("没有生成，请稍后再试。", "Not made; try again later."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      visible
      title={t("两步验证", "Two-step verification")}
      onCancel={onClose}
      unmountOnExit
      footer={on && !setting && !rebinding && !codes ? (
        <>
          <Button onClick={onClose}>{t("取消", "Cancel")}</Button>
          <Button status="danger" type="primary" disabled={!ok} loading={busy} onClick={() => void turnOff()}>{t("关闭两步验证", "Turn it off")}</Button>
        </>
      ) : null}
      style={{ width: 460 }}
    >
      {codes ? (
        <RecoveryCodes codes={codes} onFinished={() => location.reload()} lead={t("新的 10 个恢复码只显示这一次，旧的已全部作废。", "The 10 new recovery codes are shown this once; the old ones no longer work.")} />
      ) : rebinding ? (
        <TotpSetup csrf={csrf} onFinished={() => location.reload()} compact rebind />
      ) : on ? (
        <div className="set-form">
          <p><Badge tone="good">{t("已开启", "On")}</Badge> {t("登录时除了密码，还要输入验证器应用里的 6 位数字。", "Signing in takes the 6 digits from the authenticator app as well as the password.")}</p>
          {left !== undefined && (
            <p>
              {left <= 2 ? <Badge tone="warn">{t(`剩余恢复码 ${left} 个`, `${left} recovery codes left`)}</Badge> : <span className="faint">{t(`剩余恢复码 ${left} 个`, `${left} recovery codes left`)}</span>}
            </p>
          )}
          <div className="set-actions">
            {left !== undefined && (
              <Popconfirm title={t("重新生成恢复码？", "Make new recovery codes?")} content={t("旧的恢复码全部作废，新的 10 个只显示一次。", "All the old ones stop working; the 10 new ones are shown once.")} okButtonProps={{ status: "warning" }} onOk={() => void regenerate()}>
                <Button size="small" disabled={busy}>{t("重新生成恢复码", "New recovery codes")}</Button>
              </Popconfirm>
            )}
            <Button size="small" disabled={busy} onClick={() => { setError(null); setRebinding(true); }}>{t("换验证器", "Change authenticator")}</Button>
          </div>
          <p className="faint">{t("换手机用「换验证器」，确认前旧的照常能用。手机和恢复码都丢了，请管理员在「账号管理」里重置。", "A new phone: use Change authenticator; the old one works until the new one is confirmed. With both the phone and the recovery codes lost, ask an administrator to reset it under Accounts.")}</p>
          <Radio.Group type="button" size="small" value={by} onChange={(v: "code" | "password") => { setBy(v); setValue(""); }} options={[{ label: t("用验证码确认", "Confirm with a code"), value: "code" }, { label: t("用密码确认", "Confirm with the password"), value: "password" }]} />
          {by === "code"
            ? <Input className="mono" inputMode="numeric" autoComplete="one-time-code" maxLength={8} value={value} onChange={setValue} placeholder={t("6 位验证码", "6-digit code")} />
            : <Input.Password autoComplete="current-password" value={value} onChange={setValue} placeholder={t("当前密码", "Current password")} />}
          {error && <Alert type="error" content={error} />}
        </div>
      ) : !available ? (
        <Alert type="warning" content={t(`现在不能开启：${twoStep?.reason ?? "控制面没有两步验证的密钥"}。请联系管理员。`, `It cannot be set up now: ${twoStep?.reason ?? "the control plane has no key for it"}. Ask an administrator.`)} />
      ) : setting ? (
        <TotpSetup csrf={csrf} onFinished={() => location.reload()} compact />
      ) : (
        <div className="set-form">
          <p><Badge tone="muted">{t("未开启", "Off")}</Badge> {t("开启后，登录时除了密码，还要输入手机验证器应用里每 30 秒变化的 6 位数字。密码泄露了也登录不进来。", "Once on, signing in takes a 6-digit code that changes every 30 seconds in an authenticator app, as well as the password. A leaked password is then not enough.")}</p>
          <p className="faint">{t("开启时这个账号的其他会话会全部退出。", "Setting it up ends the account's other sessions.")}</p>
          <Button type="primary" onClick={() => setSetting(true)}>{t("开始设置", "Set it up")}</Button>
        </div>
      )}
    </Modal>
  );
}
