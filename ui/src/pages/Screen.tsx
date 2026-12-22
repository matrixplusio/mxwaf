import { Button, Input, Popover, Radio } from "@arco-design/web-react";
import { useEffect, useMemo, useState } from "react";
import { I } from "../components/icons.tsx";
import { useApp, useLoad } from "../lib/app.tsx";
import { useLang } from "../lib/i18n.tsx";
import { href } from "../lib/route.ts";
import { DarkScreen } from "./screen/DarkScreen.tsx";
import { LightScreen } from "./screen/LightScreen.tsx";
import { devMode, ScopePicker, simulated, useScreenData } from "./screen/parts.tsx";
import { ALL } from "./screen/scope.ts";
import "./stats/stats.css";

type WallTheme = "dark" | "light";

// The wall keeps its own theme whatever the console's; the console's choice comes back on leaving.
function useThemeWhileMounted(theme: WallTheme) {
  useEffect(() => {
    const root = document.documentElement;
    const before = root.dataset.theme;
    const arco = document.body.getAttribute("arco-theme");
    root.dataset.theme = theme;
    if (theme === "dark") document.body.setAttribute("arco-theme", "dark");
    else document.body.removeAttribute("arco-theme");
    return () => {
      if (before === undefined) delete root.dataset.theme;
      else root.dataset.theme = before;
      if (arco === null) document.body.removeAttribute("arco-theme");
      else document.body.setAttribute("arco-theme", arco);
    };
  }, [theme]);
}

const HOURS = 48;
const TITLE_KEY = "mxwaf.screen.title";
const TITLE_MAX = 40;
const THEME_KEY = "mxwaf.screen.theme";

// A per-browser preference; the dot-map light wall unless dark was chosen here before.
function readTheme(): WallTheme {
  try {
    return localStorage.getItem(THEME_KEY) === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

function saveTheme(v: WallTheme) {
  try {
    localStorage.setItem(THEME_KEY, v);
  } catch {
    // Not remembered in this browser; the choice holds until the page is left.
  }
}

// The custom title is a per-browser preference, nothing more; it is rendered as text only.
function readTitle(): string {
  try {
    return (localStorage.getItem(TITLE_KEY) ?? "").slice(0, TITLE_MAX);
  } catch {
    return "";
  }
}

function saveTitle(v: string) {
  try {
    if (v) localStorage.setItem(TITLE_KEY, v);
    else localStorage.removeItem(TITLE_KEY);
  } catch {
    // Not remembered in this browser; the title still applies until the page is left.
  }
}

export function Screen() {
  const { t } = useLang();
  const app = useApp();
  // Development only, with the sample backend: ?screen-empty / ?screen-partial.
  const backend = useMemo(() => {
    const m = devMode(app.backend);
    return m ? simulated(app.backend, m) : app.backend;
  }, [app.backend]);
  // The wall counts every readable namespace by default, not the console's current one:
  // attacks elsewhere would otherwise read as "nothing blocked".
  // A host has one, its configuration file's: counted as itself, not as a list that failed.
  const [scope, setScope] = useState(app.info.hostConfig ? app.namespace : ALL);
  // A host has no namespaces to list or pick from.
  const listed = useLoad(() => (app.info.hostConfig ? Promise.resolve(undefined) : backend.namespaces()), [backend]);
  const state = useScreenData(backend, scope, app.namespace, app.info.eventStore, HOURS);
  const [theme, setTheme] = useState<WallTheme>(readTheme);
  useThemeWhileMounted(theme);
  const [title, setTitle] = useState(readTitle);
  const [draftTitle, setDraftTitle] = useState(title);
  const pickTheme = (v: WallTheme) => {
    setTheme(v);
    saveTheme(v);
  };

  const settings = (
    <div className="scr-set">
      <label>
        <span>{t("标题", "Title")}</span>
        <Input value={draftTitle} maxLength={TITLE_MAX} placeholder={t("MXWAF 安全态势", "MXWAF security wall")} onChange={(v) => setDraftTitle(v)} allowClear />
      </label>
      <div>
        <span>{t("主题", "Theme")}</span>
        <Radio.Group type="button" size="small" value={theme} onChange={(v: WallTheme) => pickTheme(v)} options={[{ value: "dark", label: t("深色", "Dark") }, { value: "light", label: t("浅色", "Light") }]} />
      </div>
      <p className="faint">{t("设置只保存在这个浏览器里。", "Settings are kept in this browser only.")}</p>
      <Button
        type="primary"
        size="small"
        onClick={() => {
          const v = draftTitle.trim().slice(0, TITLE_MAX);
          setTitle(v);
          saveTitle(v);
        }}
      >
        {t("应用", "Apply")}
      </Button>
    </div>
  );

  const tools = (
    <>
      {!app.info.hostConfig && <ScopePicker value={scope} onChange={setScope} listed={listed.data} current={app.namespace} />}
      <Popover trigger="click" position="br" title={t("大屏设置", "Wall settings")} content={settings}>
        <button type="button"><I name="gear" />{t("设置", "Settings")}</button>
      </Popover>
      <button type="button" onClick={() => pickTheme(theme === "dark" ? "light" : "dark")} aria-label={t("切换深浅色", "Switch light or dark")}>
        <I name={theme === "dark" ? "sun" : "moon"} />{theme === "dark" ? t("浅色", "Light") : t("深色", "Dark")}
      </button>
      <button type="button" onClick={() => void document.documentElement.requestFullscreen?.().catch(() => undefined)}><I name="screen" />{t("全屏", "Full screen")}</button>
      <a href={href.stats()}><I name="undo" />{t("返回", "Back")}</a>
    </>
  );

  return theme === "light" ? <LightScreen title={title} tools={tools} state={state} /> : <DarkScreen title={title} tools={tools} state={state} />;
}
