import { useEffect, useState, type ReactNode } from "react";
import { ApiError } from "./api/backend.ts";
import { solveInWorker } from "./api/pow.ts";
import { changePassword, currentSession, signIn, type Session } from "./api/session.ts";
import { LogoLockup, LogoSymbol } from "./components/Logo.tsx";
import { useLang } from "./lib/i18n.tsx";
import "./login.css";

const MIN_PASSWORD = 12;
const MAX_PASSWORD = 1024;

type Theme = "light" | "dark";

// The sign-in page has no shell, so it keeps the theme itself, under the same key the UI uses.
function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(() => {
    try {
      const v = localStorage.getItem("mxwaf.theme");
      if (v === "light" || v === "dark") return v;
    } catch {
      // Storage may be blocked; follow the system.
    }
    return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  });
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);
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

// Login signs in, and makes an account whose password must change do that first. onDone runs
// once the session may see the UI; the page reloads, and the server then serves it.
export function Login({ onDone }: { onDone: () => void }) {
  const { t, lang, setLang } = useLang();
  const [theme, toggleTheme] = useTheme();
  const [session, setSession] = useState<Session | null>(null);
  const [checked, setChecked] = useState(false);

  // A session that must change its password is sent here by the server.
  useEffect(() => {
    let live = true;
    currentSession()
      .then((s) => {
        if (!live) return;
        if (s && !s.account.mustChangePassword) onDone();
        else setSession(s);
      })
      .catch(() => {})
      .finally(() => live && setChecked(true));
    return () => {
      live = false;
    };
  }, [onDone]);

  const changing = Boolean(session?.account.mustChangePassword);

  return (
    <div className="auth">
      <Brand />
      <main className="auth-side">
        <div className="auth-tools">
          <button type="button" className="auth-tool" onClick={toggleTheme} aria-label={t("切换主题", "Switch theme")}>
            <Glyph name={theme === "dark" ? "sun" : "moon"} />
          </button>
          <button type="button" className="auth-tool" onClick={() => setLang(lang === "zh" ? "en" : "zh")}>{lang === "zh" ? "EN" : "中文"}</button>
        </div>
        <div className="auth-card" aria-busy={!checked}>
          {!checked ? (
            <div className="auth-wait" aria-label={t("正在检查登录状态", "Checking the session")}>
              <span className="auth-spin" />
            </div>
          ) : changing && session ? (
            <ChangePassword session={session} onDone={onDone} />
          ) : (
            <SignIn
              onSignedIn={(s) => {
                if (s.account.mustChangePassword) setSession(s);
                else onDone();
              }}
            />
          )}
        </div>
        <p className="auth-foot">{t("登录与每一次修改都写入审计记录。忘记密码请联系管理员重置。", "Every sign-in and change is audited. Forgot the password? Ask an administrator to reset it.")}</p>
      </main>
    </div>
  );
}

// The left half: name, one line on what the product is, facts that hold without measurement.
function Brand() {
  const { t } = useLang();
  return (
    <section className="auth-brand" aria-hidden="false">
      <div className="auth-grid" />
      <div className="auth-glow" />
      <Rings />
      <LogoLockup className="auth-logo" />
      <div className="auth-pitch">
        <h1>{t("云原生入口网关", "Cloud-native gateway")}<br />{t("与 Web 应用防火墙", "and web application firewall")}</h1>
        <p>{t("Envoy 数据面，五层检测加统一裁决，每次拦截与放行都能解释、能回看。", "Envoy data plane, five detection layers and one verdict: every block and every pass can be explained and looked back on.")}</p>
        <ul className="auth-facts">
          <li><b>5</b><span>{t("检测层", "detection layers")}</span></li>
          <li><b>Envoy</b><span>{t("数据面", "data plane")}</span></li>
          <li><b>AGPL-3.0</b><span>{t("开源许可", "open source")}</span></li>
        </ul>
      </div>
    </section>
  );
}

// Concentric rings around the mark: drawn in SVG, coloured in login.css.
function Rings() {
  return (
    <svg className="auth-rings" viewBox="0 0 400 400" aria-hidden="true">
      <circle className="r1" cx="200" cy="200" r="190" />
      <circle className="r2" cx="200" cy="200" r="140" />
      <circle className="r3" cx="200" cy="200" r="92" />
      <g className="sweep"><path d="M200 200 L200 10 A190 190 0 0 1 334 66 Z" /></g>
      <circle className="core" cx="200" cy="200" r="54" />
      <svg x="160" y="160" width="80" height="80"><LogoSymbol /></svg>
      <circle className="dot d1" cx="320" cy="140" r="4" />
      <circle className="dot d2" cx="96" cy="280" r="3" />
      <circle className="dot d3" cx="270" cy="320" r="3" />
    </svg>
  );
}

function Glyph({ name }: { name: "sun" | "moon" | "eye" | "eyeOff" | "alert" | "check" | "lock" }) {
  const p: Record<typeof name, ReactNode> = {
    sun: <><circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" /></>,
    moon: <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" />,
    eye: <><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z" /><circle cx="12" cy="12" r="3" /></>,
    eyeOff: <><path d="M3 3l18 18" /><path d="M10.6 5.1A10.7 10.7 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4.1M6.6 6.6C3.8 8.4 2 12 2 12s3.5 7 10 7c1.8 0 3.4-.5 4.8-1.3" /></>,
    alert: <><path d="M12 3l9 16H3z" /><path d="M12 10v4M12 17h.01" /></>,
    check: <path d="M5 12l5 5 9-10" />,
    lock: <><rect x="4" y="11" width="16" height="10" rx="2" /><path d="M8 11V7a4 4 0 0 1 8 0v4" /></>,
  };
  return <svg className="g" viewBox="0 0 24 24" aria-hidden="true">{p[name]}</svg>;
}

function message(t: (zh: string, en: string) => string, e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 401) return t("用户名或密码不对，或账号已锁定。连续失败会锁定一段时间。", "The name or password was not accepted, or the account is locked. Repeated failures lock it for a while.");
    if (e.status === 429) return t("尝试太频繁，请稍后再试。", "Too many attempts; try again shortly.");
    if (e.status === 428) return t("安全验证没有通过，请稍后再试。", "The security check did not pass; try again shortly.");
    if (e.status === 503) return t("登录暂时不可用：控制面连不上账号库。", "Signing in is unavailable: the control plane cannot reach its account store.");
    if (e.status === 0) return t("连不上控制面。", "The control plane cannot be reached.");
  }
  return t("登录失败，请稍后再试。", "Signing in failed; try again later.");
}

function Password({ value, onChange, label, autoComplete, autoFocus, hint }: { value: string; onChange: (v: string) => void; label: string; autoComplete: string; autoFocus?: boolean; hint?: ReactNode }) {
  const { t } = useLang();
  const [shown, setShown] = useState(false);
  const [caps, setCaps] = useState(false);
  return (
    <label className="auth-field">
      <span className="auth-label">{label}</span>
      <span className="auth-input">
        <Glyph name="lock" />
        <input
          type={shown ? "text" : "password"}
          autoComplete={autoComplete}
          autoFocus={autoFocus}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          onKeyUp={(e) => setCaps(e.getModifierState("CapsLock"))}
          onBlur={() => setCaps(false)}
        />
        <button type="button" className="auth-eye" onClick={() => setShown(!shown)} aria-label={shown ? t("隐藏密码", "Hide password") : t("显示密码", "Show password")}>
          <Glyph name={shown ? "eyeOff" : "eye"} />
        </button>
      </span>
      {caps && <span className="auth-caps"><Glyph name="alert" />{t("大写锁定已开启", "Caps Lock is on")}</span>}
      {hint}
    </label>
  );
}

// Each submit clears the problem first, so a repeated one mounts again and shakes again.
function Problem({ text }: { text: string }) {
  return <div className="auth-problem" role="alert"><Glyph name="alert" /><span>{text}</span></div>;
}

function SignIn({ onSignedIn }: { onSignedIn: (s: Session) => void }) {
  const { t } = useLang();
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Set once the server asks for a challenge after failures; the worker solves it.
  const [checking, setChecking] = useState(false);
  const ok = name.trim() !== "" && password !== "" && password.length <= MAX_PASSWORD && !busy;
  return (
    <form
      className="auth-form"
      onSubmit={(e) => {
        e.preventDefault();
        if (!ok) return;
        setBusy(true);
        setError(null);
        signIn(name.trim(), password, { solve: solveInWorker, onChallenge: () => setChecking(true) })
          .then(onSignedIn)
          .catch((err: unknown) => {
            setPassword("");
            setError(message(t, err));
          })
          .finally(() => {
            setBusy(false);
            setChecking(false);
          });
      }}
    >
      <header className="auth-head">
        <LogoSymbol className="auth-head-mark" />
        <h2>{t("登录控制台", "Sign in")}</h2>
        <p>{t("使用管理员分配的账号登录", "Use the account an administrator gave you")}</p>
      </header>
      {error && <Problem text={error} />}
      <label className="auth-field">
        <span className="auth-label">{t("用户名", "Name")}</span>
        <span className="auth-input">
          <svg className="g" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="8" r="4" /><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6" /></svg>
          <input autoComplete="username" spellCheck={false} autoFocus value={name} onChange={(e) => setName(e.target.value)} />
        </span>
      </label>
      <Password label={t("密码", "Password")} autoComplete="current-password" value={password} onChange={setPassword} />
      <button type="submit" className="auth-submit" disabled={!ok}>
        {busy && <span className="auth-spin small" />}
        {busy ? (checking ? t("正在进行安全验证…", "Running a security check…") : t("正在登录…", "Signing in…")) : t("登录", "Sign in")}
      </button>
    </form>
  );
}

function Rule({ met, children }: { met: boolean; children: ReactNode }) {
  return <li className={met ? "met" : ""}><span className="auth-rule-mark">{met ? <Glyph name="check" /> : null}</span>{children}</li>;
}

function ChangePassword({ session, onDone }: { session: Session; onDone: () => void }) {
  const { t } = useLang();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [checking, setChecking] = useState(false);
  // The server counts bytes, so the page does too.
  const bytes = new TextEncoder().encode(next).length;
  const long = bytes >= MIN_PASSWORD && bytes <= MAX_PASSWORD;
  const differs = next !== "" && next !== current;
  const notName = next !== "" && next !== session.account.name;
  const matches = next !== "" && next === again;
  const ok = current !== "" && long && matches && differs && notName && !busy;
  // Length only: no strength library is shipped, and the hint says so.
  const level = bytes === 0 ? 0 : bytes < MIN_PASSWORD ? 1 : bytes < 16 ? 2 : bytes < 24 ? 3 : 4;
  return (
    <form
      className="auth-form"
      onSubmit={(e) => {
        e.preventDefault();
        if (!ok) return;
        setBusy(true);
        setError(null);
        changePassword(session.csrfToken, current, next, { solve: solveInWorker, onChallenge: () => setChecking(true) })
          .then(() => onDone())
          .catch((err: unknown) => {
            // 403 also covers an expired session or CSRF token, so it does not blame the password alone.
            if (err instanceof ApiError && err.status === 403) setError(t("没有改成：当前密码不对，或登录已过期（请刷新后重试）。", "Not changed: the current password is wrong, or the session has expired (reload and try again)."));
            else if (err instanceof ApiError && err.status === 400) setError(t("新密码不符合要求：不能含用户名或 mxwaf，不能是常见词、键盘或字母连续、重复的字符，加上数字符号也不行。", "The new password is not accepted: it must not contain the name or mxwaf, and must not be a common word, a keyboard or alphabet run, or a repeat, digits and symbols around it or not."));
            else setError(message(t, err));
          })
          .finally(() => {
            setBusy(false);
            setChecking(false);
          });
      }}
    >
      <ol className="auth-steps" aria-label={t("步骤", "Steps")}>
        <li className="done"><span>1</span>{t("登录", "Sign in")}</li>
        <li className="now"><span>2</span>{t("设置新密码", "New password")}</li>
        <li><span>3</span>{t("进入控制台", "Console")}</li>
      </ol>
      <header className="auth-head">
        <h2>{t("先修改密码", "Change the password first")}</h2>
        <p>{t(`账号 ${session.account.name} 使用的是管理员设置的初始密码，改过之后才能使用控制台。`, `Account ${session.account.name} still has the password an administrator set; change it to use the console.`)}</p>
      </header>
      {error && <Problem text={error} />}
      <Password label={t("当前密码", "Current password")} autoComplete="current-password" autoFocus value={current} onChange={setCurrent} />
      <Password
        label={t("新密码", "New password")}
        autoComplete="new-password"
        value={next}
        onChange={setNext}
        hint={
          <span className="auth-meter" data-level={level}>
            <i /><i /><i /><i />
            <em>{level === 0 ? t("按长度估计", "Judged by length") : level === 1 ? t("太短", "Too short") : level === 2 ? t("够用", "Enough") : level === 3 ? t("较好", "Good") : t("很好", "Strong")}</em>
          </span>
        }
      />
      <Password label={t("再输一次", "Again")} autoComplete="new-password" value={again} onChange={setAgain} />
      <ul className="auth-rules">
        <Rule met={long}>{t("至少 12 个字符", "At least 12 characters")}</Rule>
        <Rule met={differs}>{t("与当前密码不同", "Not the current password")}</Rule>
        <Rule met={notName}>{t("不是用户名", "Not the name")}</Rule>
        <Rule met={matches}>{t("两次输入一致", "Both entries match")}</Rule>
      </ul>
      <button type="submit" className="auth-submit" disabled={!ok}>
        {busy && <span className="auth-spin small" />}
        {busy ? (checking ? t("正在进行安全验证…", "Running a security check…") : t("正在保存…", "Saving…")) : t("修改密码并进入", "Change and continue")}
      </button>
    </form>
  );
}
