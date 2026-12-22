import type { HostConfigWritten } from "../../api/types.ts";

type T = (zh: string, en: string) => string;

// What a save or a restore tells the operator: "in effect" only once the gateways said so.
export function writtenNote(w: HostConfigWritten, t: T, restored = false): { level: "success" | "warning" | "info"; text: string } {
  const done = restored ? t("已回退", "Restored") : t("已保存", "Saved");
  if (w.applyError) {
    return {
      level: "warning",
      text: restored
        ? t(`已写回文件，但还没有下发到网关（${w.applyError}）；控制面下次轮询时重试。`, `Written back, but not yet delivered to the gateway (${w.applyError}); the control plane tries again at its next poll.`)
        : t(`已写入文件，但还没有下发到网关（${w.applyError}）；控制面下次轮询时重试。`, `Written, but not yet delivered to the gateway (${w.applyError}); the control plane tries again at its next poll.`),
    };
  }
  switch (w.proxies) {
    case "accepted":
      return { level: "success", text: restored ? t("已回退并生效", "Restored and in effect") : t("已保存并生效", "Saved and in effect") };
    case "refused":
      return { level: "warning", text: t(`${done}，但网关没接受，仍在用之前的配置（原因见控制面日志）`, `${done}, but the gateway refused it and keeps the configuration it had (the reason is in the control plane's log)`) };
    case "unconfirmed":
      return { level: "info", text: t(`${done}，网关还没确认`, `${done}; the gateway has not confirmed yet`) };
    case "unknown":
      return { level: "warning", text: t(`${done}，网关未连接`, `${done}; no gateway is connected`) };
    default:
      return { level: "success", text: t(`${done}，网关配置没有变化`, `${done}; nothing changed for the gateway`) };
  }
}
