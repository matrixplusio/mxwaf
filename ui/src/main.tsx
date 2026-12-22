import { Message } from "@arco-design/web-react";
import { StrictMode, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import type { Backend } from "./api/backend.ts";
import { httpBackend } from "./api/http.ts";
import { currentSession, signOut, type Session } from "./api/session.ts";
import { LangProvider, useLang } from "./lib/i18n.tsx";
import { passwordRulesOf } from "./lib/password.ts";
import { Login } from "./Login.tsx";
import { Shell } from "./Shell.tsx";
import "./styles.css";

const reload = () => location.reload();

// The server serves this page to a session only; one that has ended since, or the development
// server, which serves it to anyone, gets the sign-in form here.
function Connected() {
  const { t } = useLang();
  const [session, setSession] = useState<Session | null | undefined>(undefined);
  useEffect(() => {
    currentSession()
      .then((s) => setSession(s && !s.account.mustChangePassword && !s.account.mustEnrollTOTP ? s : null))
      .catch(() => setSession(null));
  }, []);
  const backend = useMemo(() => (session ? httpBackend(session.csrfToken, reload) : null), [session]);
  if (session === undefined) return null;
  if (!session || !backend) return <Login onDone={reload} />;
  return (
    <Shell
      backend={backend}
      demo={false}
      account={session.account}
      csrf={session.csrfToken}
      passwordRules={passwordRulesOf(session)}
      twoStep={session.twoStep ?? null}
      onSignOut={() => {
        // A refused sign-out leaves the session alive, so say so rather than reload into a
        // page that looks signed in, or show a sign-in form for a session that still works.
        signOut(session.csrfToken).then(reload, () => {
          Message.error(t("没有退出：服务器拒绝了这次请求，会话仍然有效。请刷新页面后再试。", "Not signed out: the server refused, and the session is still valid. Reload the page and try again."));
        });
      }}
    />
  );
}

function render(mock: Backend | null) {
  createRoot(document.getElementById("root") as HTMLElement).render(
    <StrictMode>
      <LangProvider>{mock ? <Shell backend={mock} demo /> : <Connected />}</LangProvider>
    </StrictMode>,
  );
}

// The sample backend only when asked for, on the development server: VITE_MXWAF_DEMO=1 npm run dev.
// import.meta.env.DEV is replaced at build time, so a production bundle has neither this branch
// nor the sample backend (nor sample accounts), and no way in without signing in. It does carry
// the per-page sample figures shown, marked "not wired", where the API has nothing yet.
if (import.meta.env.DEV && import.meta.env.VITE_MXWAF_DEMO === "1") {
  void import("./api/mock.ts").then((m) => render(m.mockBackend()));
} else {
  render(null);
}
