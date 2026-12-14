// Allow and deny lists: a listed source either walks in or is turned away at the gate.
import { useLang } from "../../lib/i18n.tsx";
import { crossing, Gateway, IsoCompare, Packet, Stage, type LaneSpec } from "./iso.tsx";

export function AclArt() {
  const { t } = useLang();
  const denied = (to: LaneSpec["to"]): LaneSpec => ({ tone: "bad", to, source: { tone: "bad", h: 1.1, tag: "x", tagTone: "bad" } });
  const partner: LaneSpec = { tone: "ok", to: "server", source: { tone: "ok", h: 0.9, tag: "check", tagTone: "ok" } };
  const green = crossing([
    { lane: "b", tone: "ok", delay: 1, rest: 5.9, okay: true },
    { lane: "b", tone: "ok", delay: 4, rest: 1.5 },
  ]);
  return (
    <IsoCompare
      label={t(
        "对比示意：没有黑白名单时，名单上的恶意来源也能直达服务器；有黑白名单时，拒绝名单里的来源在网关被挡回，放行名单里的合作方照常通过。",
        "Comparison: without lists, a known bad source reaches the server; with lists, the denied source is turned away at the gateway and the allowed partner's traffic flows.",
      )}
      off={{
        title: t("无黑白名单", "Without lists"),
        caption: t("已知的恶意来源照样进来", "Known bad sources still get in"),
        scene: (
          <Stage
            strained
            gate={null}
            a={denied("server")}
            b={partner}
            front={
              <>
                <Packet lane="b" tone="ok" run="pass" delay={4} rest={2.6} />
                {[1.2, 3.2, 5.2].map((rest, i) => <Packet key={rest} lane="a" tone="bad" run="pass" delay={i * 2} rest={rest} />)}
              </>
            }
          />
        ),
      }}
      on={{
        title: t("有黑白名单", "With lists"),
        caption: t("拒绝的来源在网关被挡回", "Denied sources are turned away"),
        scene: (
          <Stage
            strained={false}
            gate={<Gateway mark="list" port="b" />}
            a={denied("gate")}
            b={partner}
            back={green.back}
            front={
              <>
                {[1.6, 3.25].map((rest, i) => <Packet key={rest} lane="a" tone="bad" run="stop" delay={i * 3} rest={rest} burst />)}
                {green.front}
              </>
            }
          />
        ),
      }}
    />
  );
}
