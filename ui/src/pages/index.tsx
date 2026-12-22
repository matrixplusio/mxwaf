import { lazy, Suspense } from "react";
import { PageLoading } from "../components/ui.tsx";
import type { View } from "../lib/route.ts";

// Pages load on first visit: the chart library and each page's code stay out of the first
// download, so the sign-in-to-first-page path is small.
const named = <K extends string>(load: () => Promise<Record<K, React.ComponentType<never>>>, name: K) =>
  lazy(async () => ({ default: (await load())[name] as React.ComponentType<Record<string, unknown>> }));

const Acl = named(() => import("./acl/Acl.tsx"), "Acl");
const AppDetail = named(() => import("./apps/AppDetail.tsx"), "AppDetail");
const AppList = named(() => import("./apps/AppList.tsx"), "AppList");
const Attack = named(() => import("./attack/Attack.tsx"), "Attack");
const RuleLibrary = named(() => import("./attack/RuleLibrary.tsx"), "RuleLibrary");
const Semantic = named(() => import("./attack/Semantic.tsx"), "Semantic");
const Captcha = named(() => import("./captcha/Captcha.tsx"), "Captcha");
const RateLimit = named(() => import("./cc/RateLimit.tsx"), "RateLimit");
const SignIn = named(() => import("./auth/SignIn.tsx"), "SignIn");
const WaitingRoom = named(() => import("./room/WaitingRoom.tsx"), "WaitingRoom");
const AccessLog = named(() => import("./accesslog/AccessLog.tsx"), "AccessLog");
const Host = named(() => import("./host/Host.tsx"), "Host");
const Gateways = named(() => import("./gateways/Gateways.tsx"), "Gateways");
const GatewayDetail = named(() => import("./gateways/Gateways.tsx"), "GatewayDetail");
const PolicyEdit = named(() => import("./PolicyEdit.tsx"), "PolicyEdit");
const PolicyNew = named(() => import("./PolicyEdit.tsx"), "PolicyNew");
const Screen = named(() => import("./Screen.tsx"), "Screen");
const Settings = named(() => import("./settings/Settings.tsx"), "Settings");
const Security = named(() => import("./stats/Security.tsx"), "Security");
const Traffic = named(() => import("./stats/Traffic.tsx"), "Traffic");

export function Page({ view }: { view: View }) {
  return <Suspense fallback={<PageLoading />}>{route(view)}</Suspense>;
}

function route(view: View) {
  switch (view.page) {
    case "stats": return view.tab === "security" ? <Security /> : <Traffic />;
    case "screen": return <Screen />;
    case "apps": return <AppList />;
    case "app": return <AppDetail namespace={view.namespace} name={view.name} tab={view.tab} />;
    case "attack": return <Attack tab={view.tab} />;
    case "semantic": return <Semantic />;
    case "rules": return <RuleLibrary />;
    case "acl": return <Acl tab={view.tab} />;
    case "rate": return <RateLimit />;
    case "room": return <WaitingRoom />;
    case "captcha": return <Captcha />;
    case "auth": return <SignIn />;
    case "gateways": return <Gateways />;
    case "access-log": return <AccessLog />;
    case "gateway": return <GatewayDetail namespace={view.namespace} name={view.name} />;
    case "settings": return <Settings tab={view.tab} />;
    case "host": return <Host tab={view.tab} />;
    case "policy": return <PolicyEdit kind={view.kind} namespace={view.namespace} name={view.name} />;
    case "policy-new": return <PolicyNew kind={view.kind} namespace={view.namespace} />;
  }
}
