import { useMemo, useState } from "react";
import { ApiError } from "../api/backend.ts";
import { beginRebind, beginTOTP, confirmRebind, confirmTOTP, type TOTPEnrollment } from "../api/session.ts";
import { useLang } from "../lib/i18n.tsx";
import { encode, svgPath } from "../lib/qr.ts";
import { codeOf, grouped, isCode, waitText } from "../lib/totp.ts";
import "./totp.css";
import { timeOnly } from "../lib/time.ts";

// Setting two-step verification up (docs/design/ui-accounts.md section 6d), on the sign-in page
// for a session that must, and in the console for one that chooses to. Plain markup: the
// sign-in page ships without the console's component library.

type T = (zh: string, en: string) => string;

function enrollError(e: unknown, t: T): string {
  if (e instanceof ApiError) {
    if (e.status === 503) return t(`两步验证现在不能用：${e.message}${e.retryAfter !== undefined ? `。${waitText(e.retryAfter, t)}再试。` : "。请稍后重试，仍不行请联系管理员。"}`, `Two-step verification is unavailable: ${e.message}${e.retryAfter !== undefined ? `. Try again ${waitText(e.retryAfter, t)}.` : ". Try again later; if it persists, ask an administrator."}`);
    if (e.status === 409) return t("这个账号已经开了两步验证，或者验证超时了。请刷新后重试。", "This account already uses two-step verification, or the setup timed out. Reload and try again.");
    if (e.status === 400) return t("验证码不对。看一下手机上的时间是否准确，再输入当前的 6 位数字。", "The code is wrong. Check the phone's clock and enter the current 6 digits.");
    if (e.status === 429) return t(`尝试太频繁，${waitText(e.retryAfter, t)}再试。`, `Too many attempts; try again ${waitText(e.retryAfter, t)}.`);
    if (e.status === 404) return t("这个控制面不提供两步验证。", "This control plane does not offer two-step verification.");
    if (e.status === 0) return t("连不上控制面。", "The control plane cannot be reached.");
  }
  return t("没有成功，请稍后再试。", "That did not work; try again later.");
}

export function TotpSetup({ csrf, onFinished, compact, rebind }: { csrf: string; onFinished: () => void; compact?: boolean; rebind?: boolean }) {
  const { t } = useLang();
  const [enrollment, setEnrollment] = useState<TOTPEnrollment | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [showSecret, setShowSecret] = useState(false);
  const [password, setPassword] = useState("");

  const qr = useMemo(() => (enrollment ? encode(enrollment.uri) : null), [enrollment]);

  if (codes) return <RecoveryCodes codes={codes} onFinished={onFinished} lead={t("两步验证已开启。下面 10 个恢复码只显示这一次：手机丢了时，每个码可代替一次验证码登录。", "Two-step verification is on. These 10 recovery codes are shown this once: if the phone is lost, each signs in once in place of a code.")} />;

  // A new authenticator: the server asks for a fresh proof itself (Mxwaf-Reauth), so no password here.
  if (!enrollment && rebind) {
    return (
      <div className={`totp${compact ? " compact" : ""}`}>
        <p className="totp-lead">{t("换一个验证器（比如换了手机）：先拿到新密钥，用新验证器输入一个码确认后才替换；确认之前旧验证器照常能用，恢复码不变。", "A new authenticator (a new phone, say): get a new secret, and only a code from the new one confirms the swap; until then the old one keeps working, and the recovery codes stay.")}</p>
        {error && <div className="totp-error" role="alert">{error}</div>}
        <button
          type="button"
          className="totp-primary"
          disabled={busy}
          onClick={() => {
            setBusy(true);
            setError(null);
            beginRebind(csrf)
              .then((r) => setEnrollment(r))
              .catch((err: unknown) => setError(err instanceof ApiError && err.status === 403 ? t("需要先确认身份才能更换。", "It takes a fresh proof that it is you.") : enrollError(err, t)))
              .finally(() => setBusy(false));
          }}
        >
          {busy ? t("正在准备…", "Preparing…") : t("开始更换", "Start")}
        </button>
      </div>
    );
  }

  // First the current password: the server will not start setting it up on the cookie alone.
  // The password is dropped from state once it has been sent.
  if (!enrollment) {
    const ready = password.length > 0 && password.length <= 1024 && !busy;
    return (
      <form
        className={`totp${compact ? " compact" : ""}`}
        onSubmit={(e) => {
          e.preventDefault();
          if (!ready) return;
          setBusy(true);
          setError(null);
          beginTOTP(csrf, password)
            .then((r) => setEnrollment(r))
            .catch((err: unknown) => setError(err instanceof ApiError && err.status === 403
              ? t("密码不对。连续输错会和登录一样被锁定。", "The password is wrong. Repeated failures lock the account, as at sign-in.")
              : enrollError(err, t)))
            .finally(() => {
              setPassword("");
              setBusy(false);
            });
        }}
      >
        <p className="totp-lead">{t("先输入当前账号的密码，确认是你本人在开启。", "First enter this account's password, to confirm it is you turning it on.")}</p>
        {error && <div className="totp-error" role="alert">{error}</div>}
        <label className="totp-field">
          <span>{t("当前密码", "Current password")}</span>
          <input type="password" autoComplete="current-password" maxLength={1024} value={password} onChange={(e) => setPassword(e.target.value)} autoFocus />
        </label>
        <button type="submit" className="totp-primary" disabled={!ready}>{busy ? t("正在确认…", "Checking…") : t("下一步", "Next")}</button>
      </form>
    );
  }

  return (
    <form
      className={`totp${compact ? " compact" : ""}`}
      onSubmit={(e) => {
        e.preventDefault();
        if (!isCode(code) || busy) return;
        setBusy(true);
        setError(null);
        (rebind ? confirmRebind(csrf, codeOf(code)).then(onFinished) : confirmTOTP(csrf, codeOf(code)).then((r) => setCodes(r.recoveryCodes)))
          .catch((err: unknown) => {
            setCode("");
            // A swap is confirmed in the session that started it, within 10 minutes.
            if (rebind && err instanceof ApiError && err.status === 409) setError(t("要在发起更换的同一个浏览器里、10 分钟内确认。请关掉重新开始。", "Confirm in the browser that started the change, within 10 minutes. Close this and start again."));
            else setError(enrollError(err, t));
          })
          .finally(() => setBusy(false));
      }}
    >
      <ol className="totp-steps">
        <li>{t("在手机上装一个验证器应用（如 Google Authenticator、Microsoft Authenticator、1Password）。", "Install an authenticator app on the phone (Google Authenticator, Microsoft Authenticator, 1Password and the like).")}</li>
        <li>{t("用它扫描下面的二维码；扫不了就手动输入密钥。", "Scan the code below with it; or type the secret in by hand.")}</li>
        <li>{t("输入应用里显示的 6 位数字。", "Enter the 6 digits the app shows.")}</li>
      </ol>
      {error && <div className="totp-error" role="alert">{error}</div>}
      {(
        <>
          <div className="totp-qr">
            {qr ? (
              <svg viewBox={`0 0 ${qr.length + 8} ${qr.length + 8}`} role="img" aria-label={t("两步验证二维码", "Two-step verification QR code")} shapeRendering="crispEdges">
                <rect width="100%" height="100%" fill="#fff" />
                <path d={svgPath(qr)} fill="#000" />
              </svg>
            ) : (
              <span className="totp-faint">{t("地址太长，画不了二维码，请手动输入密钥。", "The address is too long for a QR code; type the secret in.")}</span>
            )}
          </div>
          <div className="totp-secret">
            <span className="totp-faint">{t("密钥", "Secret")}</span>
            {showSecret ? <code className="mono">{grouped(enrollment.secret)}</code> : <button type="button" className="totp-link" onClick={() => setShowSecret(true)}>{t("显示密钥", "Show the secret")}</button>}
          </div>
          <p className="totp-faint">{t(`请在 ${timeOnly(enrollment.expires)} 之前完成，过期要重新开始。`, `Finish before ${timeOnly(enrollment.expires)}; after that, start again.`)}</p>
        </>
      )}
      <label className="totp-field">
        <span>{t("6 位验证码", "6-digit code")}</span>
        <input className="mono" inputMode="numeric" autoComplete="one-time-code" maxLength={8} value={code} onChange={(e) => setCode(e.target.value)} />
      </label>
      <button type="submit" className="totp-primary" disabled={!isCode(code) || busy}>{busy ? t("正在验证…", "Checking…") : rebind ? t("换成这个验证器", "Use this authenticator") : t("开启两步验证", "Turn it on")}</button>
    </form>
  );
}

// Recovery codes, shown once: copy, download, and a check that they were kept.
export function RecoveryCodes({ codes, lead, onFinished }: { codes: string[]; lead: string; onFinished: () => void }) {
  const { t } = useLang();
  const [kept, setKept] = useState(false);
  const text = codes.join("\n");
  return (
      <div className="totp">
        <p className="totp-lead">{lead}</p>
        <ol className="totp-codes">{codes.map((c) => <li key={c} className="mono">{c}</li>)}</ol>
        <div className="totp-row">
          <button type="button" className="totp-btn" onClick={() => void navigator.clipboard?.writeText(text)}>{t("复制", "Copy")}</button>
          <button
            type="button"
            className="totp-btn"
            onClick={() => {
              const a = document.createElement("a");
              a.href = URL.createObjectURL(new Blob([`${text}\n`], { type: "text/plain" }));
              a.download = "mxwaf-recovery-codes.txt";
              a.click();
              URL.revokeObjectURL(a.href);
            }}
          >
            {t("下载为文本", "Download as text")}
          </button>
        </div>
        <p className="totp-warn">{t("像密码一样保管：放进密码管理器或打印后锁好，不要存在聊天记录里。", "Keep them like a password: in a password manager, or printed and locked away; not in a chat log.")}</p>
        <label className="totp-check"><input type="checkbox" checked={kept} onChange={(e) => setKept(e.target.checked)} />{t("我已保存好恢复码", "I have kept the recovery codes")}</label>
        <button type="button" className="totp-primary" disabled={!kept} onClick={onFinished}>{t("完成", "Done")}</button>
      </div>
  );
}
