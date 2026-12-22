import { useEffect, useState, type ReactNode } from "react";
import { ApiError } from "./api/backend.ts";
import { solveInWorker } from "./api/pow.ts";
import { changePassword, currentSession, signIn, signInSecondStep, type SecondStep, type Session } from "./api/session.ts";
import { TotpSetup } from "./components/TotpSetup.tsx";
import { codeOf, isCode, pausedText, waitText } from "./lib/totp.ts";
import { LogoLockup, LogoSymbol } from "./components/Logo.tsx";
import { useLang } from "./lib/i18n.tsx";
import "./login.css";
import { timeOnly } from "./lib/time.ts";
import { charClasses, classesRuleText, containsName, passwordProblem, passwordRulesOf } from "./lib/password.ts";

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
        if (s && !s.account.mustChangePassword && !s.account.mustEnrollTOTP) onDone();
        else setSession(s);
      })
      .catch(() => {})
      .finally(() => live && setChecked(true));
    return () => {
      live = false;
    };
  }, [onDone]);

  const changing = Boolean(session?.account.mustChangePassword);
  const enrolling = !changing && Boolean(session?.account.mustEnrollTOTP);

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
          ) : enrolling && session ? (
            <Enroll session={session} onDone={onDone} />
          ) : (
            <SignIn
              onSignedIn={(s) => {
                if (s.account.mustChangePassword || s.account.mustEnrollTOTP) setSession(s);
                else onDone();
              }}
            />
          )}
        </div>
        <p className="auth-foot">© 2026 MatrixPlus · MXWAF v0.1</p>
      </main>
    </div>
  );
}

// The left half: name, one line on what the product is, facts that hold without measurement.
function Brand() {
  const { t } = useLang();
  return (
    <section className="auth-brand">
      <div className="auth-grid" />
      <div className="auth-glow" />
      <Gate />
      <LogoLockup className="auth-logo" />
      <div className="auth-pitch">
        <h1>{t("云原生网关型 WAF", "Cloud-native gateway WAF")}</h1>
        <p>{t("网关与 WAF 合一，检测引擎完全开源", "Gateway and WAF in one, with a fully open-source detection engine")}</p>
        <ul className="auth-facts">
          <li><b>Envoy</b><span>{t("数据面", "data plane")}</span></li>
          <li><b>K8s · {t("主机", "host")}</b><span>{t("两种部署", "two ways to deploy")}</span></li>
          <li><b>AGPL-3.0</b><span>{t("开源许可", "open source")}</span></li>
        </ul>
      </div>
    </section>
  );
}

// Requests run along four lanes into a pixel gate: two pass through to the servers, two are
// stopped there with a 403. Drawn in SVG and moved by login.css, so it runs under the CSP.
const COLS = 6;
const ROWS = 35;
const px = (c: number) => 358 + 8 * c;
const py = (r: number) => 44 + 8 * r;
// A lane runs through the middle of a pixel row.
const LANES = [
  { row: 5, ok: true, text: "GET /api/orders", w: 132 },
  { row: 13, ok: false, text: "' OR 1=1--", w: 96 },
  { row: 21, ok: true, text: "POST /login", w: 104 },
  { row: 29, ok: false, text: "<script>", w: 82 },
];
const laneY = (row: number) => py(row) + 2;
// Dim towards the ends of the column, so it fades in and out rather than stopping hard.
const BASE = Array.from({ length: ROWS }, (_, r) => Math.max(0.03, 0.22 * Math.min(1, Math.min(r, ROWS - 1 - r) / 7)));

function Gate() {
  return (
    <svg className="auth-gate" viewBox="0 0 760 340" aria-hidden="true">
      <defs>
        <linearGradient id="auth-lane-in" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="352" y2="0">
          <stop offset="0" stopColor="#8caaff" stopOpacity="0" />
          <stop offset="1" stopColor="#8caaff" stopOpacity="0.45" />
        </linearGradient>
        <linearGradient id="auth-lane-out" gradientUnits="userSpaceOnUse" x1="408" y1="0" x2="700" y2="0">
          <stop offset="0" stopColor="#3c7eff" stopOpacity="0.7" />
          <stop offset="1" stopColor="#3c7eff" stopOpacity="0.25" />
        </linearGradient>
        <linearGradient id="auth-column" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0" stopColor="#3c7eff" stopOpacity="0" />
          <stop offset="0.5" stopColor="#3c7eff" stopOpacity="0.22" />
          <stop offset="1" stopColor="#3c7eff" stopOpacity="0" />
        </linearGradient>
        <linearGradient id="auth-column-fade" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#fff" stopOpacity="0" />
          <stop offset="0.2" stopColor="#fff" />
          <stop offset="0.8" stopColor="#fff" />
          <stop offset="1" stopColor="#fff" stopOpacity="0" />
        </linearGradient>
        <mask id="auth-column-mask"><rect x="320" y="20" width="120" height="320" fill="url(#auth-column-fade)" /></mask>
        <radialGradient id="auth-hit">
          <stop offset="0" stopColor="#ff5a5a" stopOpacity="0.8" />
          <stop offset="0.4" stopColor="#eb4c4c" stopOpacity="0.25" />
          <stop offset="1" stopColor="#eb4c4c" stopOpacity="0" />
        </radialGradient>
      </defs>

      {LANES.map((l) => (
        <g key={l.row} className="lane">
          <line className="in" x1="0" y1={laneY(l.row)} x2="352" y2={laneY(l.row)} />
          <line className={l.ok ? "out" : "out shut"} x1="408" y1={laneY(l.row)} x2="700" y2={laneY(l.row)} />
        </g>
      ))}

      {/* Under the gate, so a request that passes slips behind it and comes out the other side. */}
      {LANES.map((l, i) => (
        <g key={l.row} transform={`translate(0 ${laneY(l.row)})`}>
          <g className={`req ${l.ok ? "ok" : "bad"} l${i}`}>
            <rect className="pill" x={-l.w} y="-13" width={l.w} height="26" rx="13" />
            {!l.ok && <rect className={`alarm l${i}`} x={-l.w} y="-13" width={l.w} height="26" rx="13" />}
            <text x={-l.w / 2} y="4" textAnchor="middle">{l.text}</text>
          </g>
        </g>
      ))}

      <rect className="column" x="320" y="20" width="120" height="320" mask="url(#auth-column-mask)" />
      <rect className="panel" x="352" y="36" width="56" height="292" rx="10" />
      {BASE.map((o, r) => Array.from({ length: COLS }, (_, c) => (
        <rect key={`${r}-${c}`} className="px" x={px(c)} y={py(r)} width="4" height="4" rx="1" opacity={o} />
      )))}
      <g className="scan"><rect x="354" y="40" width="52" height="2" rx="1" /></g>

      {LANES.map((l, i) => l.ok ? (
        <g key={l.row} className={`pass l${i}`}>
          {[-1, 0, 1].flatMap((d) => Array.from({ length: COLS }, (_, c) => (
            <rect key={`${d}-${c}`} x={px(c) - 0.5} y={py(l.row + d) - 0.5} width="5" height="5" rx="1" opacity={d === 0 ? 0.9 : 0.55} />
          )))}
        </g>
      ) : (
        <g key={l.row} className={`hit l${i}`}>
          <circle cx="358" cy={laneY(l.row)} r="30" fill="url(#auth-hit)" />
          {[-4, -3, -2, -1, 0, 1, 2, 3, 4].flatMap((d) => [0, 1, 2, 3].map((c) => (
            <rect key={`${d}-${c}`} x={px(c) - 0.5} y={py(l.row + d) - 0.5} width="5" height="5" rx="1"
              opacity={(Math.pow(1 - Math.abs(d) / 5, 1.5) * (c === 1 || c === 2 ? 1 : 0.8)).toFixed(2)} />
          )))}
          <g className="deny" transform={`translate(326 ${laneY(l.row) - 28})`}>
            <rect x="-22" y="-10" width="44" height="20" rx="10" />
            <text y="4" textAnchor="middle">403</text>
          </g>
        </g>
      ))}

      <g className="tag" transform="translate(380 16)">
        <rect x="-34" y="-12" width="68" height="24" rx="12" />
        <circle cx="-20" cy="0" r="3" />
        <text x="4" y="4" textAnchor="middle">WAF</text>
      </g>

      {/* The application behind: one rack unit per lane. */}
      {LANES.map((l) => (
        <g key={l.row} className="server" transform={`translate(726 ${laneY(l.row)})`}>
          <rect x="-26" y="-22" width="52" height="44" rx="8" />
          <circle cx="-12" cy="0" r="3" />
          <line x1="-2" y1="0" x2="14" y2="0" />
        </g>
      ))}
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
    // A paused second step answers the right password with 429 as well; the two are not told
    // apart on the wire, so the text names both.
    if (e.status === 429) return t(`尝试太频繁，或两步验证错误次数过多已暂停，${waitText(e.retryAfter, t)}再试；两步验证暂停也可请管理员解锁。`, `Too many attempts, or two-step verification is paused after too many wrong codes; try again ${waitText(e.retryAfter, t)}. An administrator can also unlock a paused second step.`);
    if (e.status === 428) return t("安全验证没有通过，请稍后再试。", "The security check did not pass; try again shortly.");
    // The detail says why (no sign-in rules read yet, no account store, no key); it is shown
    // as sent, with a retry when the server says when.
    if (e.status === 503) return t(`登录暂时不可用：${e.message}${e.retryAfter !== undefined ? `。${waitText(e.retryAfter, t)}再点登录重试。` : "。请稍后重试，仍不行请联系管理员。"}`, `Signing in is unavailable: ${e.message}${e.retryAfter !== undefined ? `. Try again ${waitText(e.retryAfter, t)}.` : ". Try again later; if it persists, ask an administrator."}`);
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
  const [second, setSecond] = useState<SecondStep | null>(null);
  const ok = name.trim() !== "" && password !== "" && password.length <= MAX_PASSWORD && !busy;
  if (second) {
    return (
      <SecondStepForm
        step={second}
        name={name.trim()}
        onSignedIn={onSignedIn}
        onRestart={(why) => {
          setSecond(null);
          setError(why);
        }}
      />
    );
  }
  return (
    <form
      className="auth-form"
      onSubmit={(e) => {
        e.preventDefault();
        if (!ok) return;
        setBusy(true);
        setError(null);
        signIn(name.trim(), password, { solve: solveInWorker, onChallenge: () => setChecking(true) })
          .then((r) => {
            setPassword("");
            if ("secondStep" in r) setSecond(r.secondStep);
            else onSignedIn(r);
          })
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

function Rule({ met, wide = false, children }: { met: boolean; wide?: boolean; children: ReactNode }) {
  return <li className={[met ? "met" : "", wide ? "wide" : ""].filter(Boolean).join(" ")}><span className="auth-rule-mark">{met ? <Glyph name="check" /> : null}</span>{children}</li>;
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
  const rules = passwordRulesOf(session);
  const min = rules.min;
  const long = bytes >= min && bytes <= MAX_PASSWORD;
  const differs = next !== "" && next !== current;
  const notName = next !== "" && !containsName(next, session.account.name);
  useEffect(() => setError(null), [next, again]);
  const matches = next !== "" && next === again;
  const classes = next !== "" && charClasses(next) >= rules.classes;
  const classesRule = classesRuleText(rules.classes, t);
  const ok = current !== "" && long && matches && differs && notName && classes && !busy;
  // Length only: no strength library is shipped, and the hint says so.
  const level = bytes === 0 ? 0 : bytes < min ? 1 : bytes < min + 4 ? 2 : bytes < min + 12 ? 3 : 4;
  return (
    <form
      className="auth-form"
      onSubmit={(e) => {
        e.preventDefault();
        if (!ok) return;
        setBusy(true);
        setError(null);
        changePassword(session.csrfToken, current, next, { solve: solveInWorker, onChallenge: () => setChecking(true) })
          .then((s) => (s.account.mustEnrollTOTP ? location.reload() : onDone()))
          .catch((err: unknown) => {
            // 403 names its cause in the problem type: the password, a lock or a stale page.
            // 400 names the broken rule in its reason.
            if (err instanceof ApiError && (err.status === 403 || err.status === 400)) setError(passwordProblem(err, t, session.account.name));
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
        <Rule met={long}>{t(`至少 ${min} 个字符`, `At least ${min} characters`)}</Rule>
        <Rule met={differs}>{t("与当前密码不同", "Not the current password")}</Rule>
        <Rule met={notName}>{t("不含用户名和 mxwaf", "Neither the name nor mxwaf")}</Rule>
        <Rule met={matches}>{t("两次输入一致", "Both entries match")}</Rule>
        {classesRule && <Rule met={classes} wide>{classesRule}</Rule>}
      </ul>
      {!rules.allowWeak && <p className="auth-small">{t("服务端还会拒绝常见词、键盘或字母连续、重复的字符。", "The server also refuses common words, keyboard or alphabet runs and repeats.")}</p>}
      <button type="submit" className="auth-submit" disabled={!ok}>
        {busy && <span className="auth-spin small" />}
        {busy ? (checking ? t("正在进行安全验证…", "Running a security check…") : t("正在保存…", "Saving…")) : t("修改密码并进入", "Change and continue")}
      </button>
    </form>
  );
}

// The second step of a sign-in: the token from the password's 202 and one code. Any answer but
// a session spends the token, so a failure goes back to the password.
function SecondStepForm({ step, name, onSignedIn, onRestart }: { step: SecondStep; name: string; onSignedIn: (s: Session) => void; onRestart: (why: string) => void }) {
  const { t } = useLang();
  const [recovery, setRecovery] = useState(false);
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const canRecover = step.methods.includes("recovery");
  const ok = !busy && (recovery ? value.trim().length >= 8 && value.length <= 64 : isCode(value));
  return (
    <form
      className="auth-form"
      onSubmit={(e) => {
        e.preventDefault();
        if (!ok) return;
        setBusy(true);
        signInSecondStep(step.token, recovery ? { recoveryCode: value.trim() } : { code: codeOf(value) })
          .then(onSignedIn)
          .catch((err: unknown) => {
            setBusy(false);
            if (err instanceof ApiError && err.status === 429) onRestart(pausedText(err.retryAfter, t));
            else if (err instanceof ApiError && (err.status === 401 || err.status === 403 || err.status === 400)) {
              onRestart(recovery ? t("恢复码不对或已用过。请重新输入密码登录。", "The recovery code is wrong or used. Sign in with the password again.") : t("验证码不对或已过期。请重新输入密码登录；连续错误会锁定。", "The code is wrong or expired. Sign in with the password again; repeated failures lock the account."));
            } else onRestart(message(t, err));
          });
      }}
    >
      <ol className="auth-steps" aria-label={t("步骤", "Steps")}>
        <li className="done"><span>1</span>{t("密码", "Password")}</li>
        <li className="now"><span>2</span>{t("两步验证", "Two-step")}</li>
        <li><span>3</span>{t("进入控制台", "Console")}</li>
      </ol>
      <header className="auth-head">
        <h2>{recovery ? t("输入恢复码", "Enter a recovery code") : t("输入验证码", "Enter the code")}</h2>
        <p>{recovery
          ? t(`账号 ${name} 开启时保存的 10 个恢复码之一；用过就作废。`, `One of the 10 recovery codes kept when ${name} turned it on; each works once.`)
          : t(`打开手机上的验证器应用，输入账号 ${name} 当前的 6 位数字。`, `Open the authenticator app and enter the current 6 digits for ${name}.`)}</p>
      </header>
      <label className="auth-field">
        <span className="auth-label">{recovery ? t("恢复码", "Recovery code") : t("6 位验证码", "6-digit code")}</span>
        <span className="auth-input">
          <Glyph name="lock" />
          <input
            key={recovery ? "r" : "c"}
            className="auth-code"
            autoFocus
            spellCheck={false}
            inputMode={recovery ? "text" : "numeric"}
            autoComplete={recovery ? "off" : "one-time-code"}
            maxLength={recovery ? 64 : 8}
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
        </span>
      </label>
      <button type="submit" className="auth-submit" disabled={!ok}>
        {busy && <span className="auth-spin small" />}
        {busy ? t("正在验证…", "Checking…") : t("验证并登录", "Verify and sign in")}
      </button>
      {canRecover && (
        <button type="button" className="auth-alt" onClick={() => { setRecovery(!recovery); setValue(""); }}>
          {recovery ? t("改用验证码", "Use a code instead") : t("手机不在身边？用恢复码", "No phone? Use a recovery code")}
        </button>
      )}
      <p className="auth-small">{t(`请在 ${timeOnly(step.expires)} 之前完成，过期需重新登录。`, `Finish before ${timeOnly(step.expires)}; after that, sign in again.`)}</p>
    </form>
  );
}

// Two-step verification required for every account and this one has none: the session may
// only set it up.
function Enroll({ session, onDone }: { session: Session; onDone: () => void }) {
  const { t } = useLang();
  return (
    <div className="auth-form">
      <ol className="auth-steps" aria-label={t("步骤", "Steps")}>
        <li className="done"><span>1</span>{t("登录", "Sign in")}</li>
        <li className="now"><span>2</span>{t("开启两步验证", "Two-step")}</li>
        <li><span>3</span>{t("进入控制台", "Console")}</li>
      </ol>
      <header className="auth-head">
        <h2>{t("先开启两步验证", "Set up two-step verification first")}</h2>
        <p>{t(`管理员要求所有账号开启两步验证。账号 ${session.account.name} 开好之后才能使用控制台。`, `An administrator requires two-step verification for every account. ${session.account.name} can use the console once it is set up.`)}</p>
      </header>
      <TotpSetup csrf={session.csrfToken} onFinished={onDone} compact />
    </div>
  );
}
