// Human checks: bots stop at the check, people pass it and get a tick.
import { useLang } from "../../lib/i18n.tsx";
import { crossing, Gateway, IsoCompare, Packet, Stage, type LaneSpec } from "./iso.tsx";

export function CaptchaArt() {
  const { t } = useLang();
  const bots = (to: LaneSpec["to"]): LaneSpec => ({ tone: "bad", to, source: { tone: "bad", h: 1.15, tag: "bot", tagTone: "bad" } });
  const people: LaneSpec = { tone: "ok", to: "server", source: { tone: "ok", h: 0.9, tag: "user", tagTone: "ok" } };
  const humans = crossing([
    { lane: "b", tone: "ok", mark: "user", delay: 1, rest: 5.9, okay: true },
    { lane: "b", tone: "ok", mark: "user", delay: 3 },
    { lane: "b", tone: "ok", mark: "user", delay: 5, rest: 1.6 },
  ]);
  return (
    <IsoCompare
      label={t(
        "对比示意：没有人机验证时，自动程序和真人一起直达服务器；有人机验证时，自动程序停在验证关口，真人通过验证后继续访问。",
        "Comparison: without human checks, bots reach the server along with people; with them, bots stop at the checkpoint and people pass after a quick check.",
      )}
      off={{
        title: t("无人机验证", "Without human checks"),
        caption: t("自动程序混在真人里直达", "Bots ride in with people"),
        scene: (
          <Stage
            strained
            gate={null}
            a={bots("server")}
            b={people}
            front={
              <>
                <Packet lane="b" tone="ok" mark="user" run="pass" delay={3} rest={3.4} />
                {[0.6, 1.9, 3.2, 4.5, 5.8].map((rest, i) => <Packet key={rest} lane="a" tone="bad" mark="bot" run="flood" delay={i} rest={rest} />)}
              </>
            }
          />
        ),
      }}
      on={{
        title: t("有人机验证", "With human checks"),
        caption: t("真人验证后通过，程序被拦下", "People pass the check, bots stop"),
        scene: (
          <Stage
            strained={false}
            gate={<Gateway mark="check" port="b" />}
            a={bots("gate")}
            b={people}
            back={humans.back}
            front={
              <>
                {[1.3, 2.3, 3.25].map((rest, i) => <Packet key={rest} lane="a" tone="bad" mark="bot" run="stop" delay={i * 2} rest={rest} burst />)}
                {humans.front}
              </>
            }
          />
        ),
      }}
    />
  );
}
