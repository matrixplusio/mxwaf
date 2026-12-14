// Attack protection: payload-carrying requests either reach the server or are caught in the engine's scan.
import { useLang } from "../../lib/i18n.tsx";
import { Arch, crossing, IsoCompare, Packet, Stage } from "./iso.tsx";

export function AttackArt() {
  const { t } = useLang();
  const green = crossing([
    { lane: "b", tone: "ok", delay: 1, rest: 5.9, okay: true },
    { lane: "b", tone: "ok", delay: 4, rest: 1.5 },
  ]);
  return (
    <IsoCompare
      label={t(
        "对比示意：没有攻击防护时，带攻击载荷的请求直达服务器；有攻击防护时，WAF 引擎逐层检测，把攻击请求拦下，正常请求通过。",
        "Comparison: without attack protection, requests carrying payloads reach the server; with it, the WAF engine inspects each request, stops the attacks and lets normal ones through.",
      )}
      off={{
        title: t("无攻击防护", "Without attack protection"),
        caption: t("注入载荷直达服务器", "Payloads reach the server"),
        scene: (
          <Stage
            strained
            gate={null}
            a={{ tone: "bad", to: "server", source: { tone: "bad", h: 1.15 } }}
            b={{ tone: "ok", to: "server", source: { tone: "ok", h: 0.9 } }}
            front={
              <>
                <Packet lane="b" tone="ok" run="pass" delay={4} rest={2.6} />
                {[1.2, 3.2, 5.2].map((rest, i) => <Packet key={rest} lane="a" tone="bad" mark={i === 1 ? "quote" : "code"} run="pass" delay={i * 2} rest={rest} />)}
              </>
            }
          />
        ),
      }}
      on={{
        title: t("有攻击防护", "With attack protection"),
        caption: t("引擎检测出攻击并拦下", "The engine catches the attack"),
        scene: (
          <Stage
            strained={false}
            gate={<Arch mark="shield" />}
            a={{ tone: "bad", to: "gate", source: { tone: "bad", h: 1.15 } }}
            b={{ tone: "ok", to: "server", source: { tone: "ok", h: 0.9 } }}
            back={green.back}
            front={
              <>
                {[1.3, 2.3, 3.25].map((rest, i) => <Packet key={rest} lane="a" tone="bad" mark={i === 1 ? "quote" : "code"} run="stop" delay={i * 2} rest={rest} burst />)}
                {green.front}
              </>
            }
          />
        ),
      }}
    />
  );
}
