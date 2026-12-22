import { Alert, Button, Input, Modal, Radio } from "@arco-design/web-react";
import { useState } from "react";
import { ApiError } from "../api/backend.ts";
import { solveInWorker } from "../api/pow.ts";
import type { ReauthKind } from "../api/reauth.ts";
import { reauthenticate, type Account } from "../api/session.ts";
import { useLang } from "../lib/i18n.tsx";
import { codeOf, isCode, pausedText, waitText } from "../lib/totp.ts";

type By = "password" | "code" | "recovery";

// Asked for when an operation wants a fresh proof (section 6e). Proven, the operation is sent
// again by the caller; cancelled, it fails with the server's 403. The second factor's own
// settings ("second-factor") are not changed on the password alone.
export function ReauthModal({ account, csrf, kind, onDone }: { account: Account; csrf: string; kind: ReauthKind; onDone: (proven: boolean) => void }) {
  const { t } = useLang();
  const factorOnly = kind === "second-factor";
  const codeOn = account.totpEnabled === true || factorOnly;
  const choices: By[] = factorOnly ? ["code", "recovery"] : codeOn ? ["code", "password"] : ["password"];
  const [by, setBy] = useState<By>(choices[0] ?? "password");
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [checking, setChecking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const recovery = value.trim();
  const ok = !busy && (by === "code" ? isCode(value) : by === "recovery" ? recovery.length >= 8 && recovery.length <= 64 : value !== "" && value.length <= 1024);
  const label: Record<By, string> = { code: t("验证码", "Code"), recovery: t("恢复码", "Recovery code"), password: t("密码", "Password") };

  const prove = async () => {
    if (!ok) return;
    setBusy(true);
    setError(null);
    try {
      await reauthenticate(csrf, by === "code" ? { code: codeOf(value) } : by === "recovery" ? { recoveryCode: recovery } : { password: value }, { solve: solveInWorker, onChallenge: () => setChecking(true) });
      onDone(true);
    } catch (e) {
      setValue("");
      if (e instanceof ApiError && e.status === 403) {
        setError(by === "code" ? t("验证码不对。连续错误会暂停两步验证。", "The code is wrong. Repeated failures pause two-step verification.")
          : by === "recovery" ? t("恢复码不对或已用过。", "The recovery code is wrong or used.")
          : t("密码不对。连续输错会和登录一样被锁定。", "The password is wrong. Repeated failures lock the account, as at sign-in."));
      } else if (e instanceof ApiError && e.status === 429) {
        setError(by === "password"
          ? t(`尝试太频繁，${waitText(e.retryAfter, t)}再试。`, `Too many attempts; try again ${waitText(e.retryAfter, t)}.`)
          : `${pausedText(e.retryAfter, t)}${choices.includes("password") ? t("现在可以改用密码确认。", " Meanwhile, confirm with the password.") : ""}`);
      } else if (e instanceof ApiError && e.status === 401) setError(t("登录已过期，请重新登录。", "The session has ended; sign in again."));
      else if (e instanceof ApiError && e.status === 428) setError(t("安全验证没有通过，请稍后再试。", "The security check did not pass; try again shortly."));
      else setError(t("没有验证成功，请稍后再试。", "Not verified; try again later."));
    } finally {
      setBusy(false);
      setChecking(false);
    }
  };

  return (
    <Modal
      visible
      title={t("确认是你本人", "Confirm it is you")}
      onCancel={() => onDone(false)}
      maskClosable={false}
      unmountOnExit
      footer={
        <>
          <Button onClick={() => onDone(false)} disabled={busy}>{t("取消", "Cancel")}</Button>
          <Button type="primary" disabled={!ok} loading={busy} onClick={() => void prove()}>{busy && checking ? t("正在进行安全验证…", "Running a security check…") : t("确认并继续", "Confirm and continue")}</Button>
        </>
      }
      style={{ width: 420 }}
    >
      <form className="set-form" onSubmit={(e) => { e.preventDefault(); void prove(); }}>
        <p className="faint">{factorOnly
          ? t("改两步验证本身的设置，要用验证器里的验证码或一个恢复码确认，密码不行；验证后 5 分钟内不用再输。恢复码用过就作废。", "Changing two-step verification itself takes a code from the authenticator or a recovery code, not the password; it lasts 5 minutes. A recovery code works once.")
          : t("这项操作会改动账号或安全设置，需要先验证身份；验证后 5 分钟内不用再输。", "This changes accounts or security settings and needs a fresh proof; it lasts 5 minutes.")}</p>
        {choices.length > 1 && (
          <Radio.Group type="button" size="small" value={by} onChange={(v: By) => { setBy(v); setValue(""); setError(null); }} options={choices.map((c) => ({ label: label[c], value: c }))} />
        )}
        {by === "code" ? <Input className="mono" autoFocus inputMode="numeric" autoComplete="one-time-code" maxLength={8} value={value} onChange={setValue} placeholder={t("验证器里的 6 位数字", "6 digits from the authenticator")} />
          : by === "recovery" ? <Input className="mono" autoFocus spellCheck={false} autoComplete="off" maxLength={64} value={value} onChange={setValue} placeholder={t("一个恢复码", "One recovery code")} />
          : <Input.Password autoFocus autoComplete="current-password" maxLength={1024} value={value} onChange={setValue} placeholder={t("当前密码", "Current password")} />}
        {error && <Alert type="error" content={error} />}
        <button type="submit" hidden />
      </form>
    </Modal>
  );
}
