import type { CertificateState, CertificateUse, ListenerCertificate } from "../api/types.ts";
import type { Tone } from "../components/ui.tsx";
import { dateOnly } from "./time.ts";

// Certificates as the management API reports them: names, dates and states only. The console
// never asks for, nor shows, any key material.

type T = (zh: string, en: string) => string;

export function certStateLabel(state: CertificateState, t: T, host = false): { text: string; tone: Tone } {
  switch (state) {
    case "expired":
      return { text: t("已过期", "Expired"), tone: "bad" };
    case "critical":
      return { text: t("严重", "Critical"), tone: "bad" };
    case "warning":
      return { text: t("将到期", "Expiring"), tone: "warn" };
    case "ok":
      return { text: t("正常", "OK"), tone: "good" };
    case "missing":
      return host ? { text: t("找不到文件", "File not found"), tone: "muted" } : { text: t("找不到 Secret", "Secret not found"), tone: "muted" };
    case "unreadable":
      return { text: t("读不出证书", "Unreadable"), tone: "muted" };
    default:
      // A state a newer control plane may add: said as it is, not as OK.
      return { text: String(state), tone: "muted" };
  }
}

// What the certificate is: a Secret, namespace/name, or one of the control plane's own.
export function certName(c: Pick<CertificateUse, "namespace" | "name" | "file">, t: T): string {
  if (c.file) {
    const own = c.file === "xDS" ? "xDS" : c.file === "management API" ? t("管理接口", "management API") : c.file;
    return t(`控制面：${own}`, `Control plane: ${own}`);
  }
  // A host's listener certificates: the file's one namespace, named <listener>.c<index>.
  const own = c.namespace === HOST_NAMESPACE ? /^(.+)\.c(\d+)$/.exec(c.name ?? "") : null;
  if (own) return t(`监听器 ${own[1]} · 第 ${Number(own[2]) + 1} 张`, `Listener ${own[1]} · #${Number(own[2]) + 1}`);
  return `${c.namespace ?? ""}/${c.name ?? ""}`;
}

// fileconfig.Namespace: the namespace a host's (file mode's) objects are in.
export const HOST_NAMESPACE = "file";

// The first few names, and how many more.
export function firstNames(names: string[] | undefined, max = 3): { shown: string[]; rest: number } {
  const all = names ?? [];
  return { shown: all.slice(0, max), rest: Math.max(0, all.length - max) };
}

// The expiry of one name a listener's certificates list: a bare name is a Secret of the
// Gateway's own namespace, namespace/name one of another.
export function expiryOf(name: string, gatewayNamespace: string, expiry: ListenerCertificate[] | undefined): ListenerCertificate | undefined {
  if (!expiry?.length) return undefined;
  const i = name.indexOf("/");
  const ns = i < 0 ? gatewayNamespace : name.slice(0, i);
  const n = i < 0 ? name : name.slice(i + 1);
  return expiry.find((e) => e.namespace === ns && e.name === n);
}

// The date alone (YYYY-MM-DD); the API's text when it does not parse.
export function dateOf(iso: string | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : dateOnly(d);
}

// Days left as words. The API rounds toward zero, so an expired one may say 0.
export function daysText(days: number | undefined, state: CertificateState, t: T): string {
  if (days === undefined) return "—";
  if (state === "expired" || days < 0) return days < 0 ? t(`已过期 ${-days} 天`, `Expired ${-days} days ago`) : t("已过期", "Expired");
  if (days === 0) return t("不到 1 天", "Under a day");
  return t(`${days} 天`, `${days} days`);
}
