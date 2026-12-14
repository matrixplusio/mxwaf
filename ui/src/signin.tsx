import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { LangProvider } from "./lib/i18n.tsx";
import { Login } from "./Login.tsx";

// The page without a session: the server serves this, and only what it names, until signed in.
// Once signed in, the same address serves the UI: a reload, since replacing the address with
// itself, hash and all, loads nothing.
const done = () => location.reload();

createRoot(document.getElementById("root") as HTMLElement).render(
  <StrictMode>
    <LangProvider>
      <Login onDone={done} />
    </LangProvider>
  </StrictMode>,
);
