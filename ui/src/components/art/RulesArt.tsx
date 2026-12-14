// Rule library: one rule catches one kind of payload; the layered set catches the rest.
import { useLang } from "../../lib/i18n.tsx";
import { crossing, IsoCompare, LayerStack, Packet, Stage, type LaneSpec } from "./iso.tsx";

export function RulesArt() {
  const { t } = useLang();
  const code: LaneSpec = { tone: "bad", to: "gate", source: { tone: "bad", h: 1.15 } };
  const quote = (to: LaneSpec["to"]): LaneSpec => ({ tone: "bad", to, source: { tone: "bad", h: 0.9 } });
  const missed = crossing([
    { lane: "b", tone: "bad", mark: "quote", delay: 1, rest: 5.4 },
    { lane: "b", tone: "bad", mark: "quote", delay: 4, rest: 1.5 },
  ]);
  const codes = [1.6, 3.25].map((rest, i) => <Packet key={rest} lane="a" tone="bad" mark="code" run="stop" delay={i * 3} rest={rest} burst />);
  return (
    <IsoCompare
      label={t(
        "对比示意：零散的单条规则只认得一种攻击，另一种照样到达服务器；成套的规则库层层检查，两种攻击都被拦下。",
        "Comparison: a lone rule knows one kind of attack and the other still reaches the server; a layered rule library checks request after request against many rules and stops both.",
      )}
      off={{
        title: t("零散规则", "A few loose rules"),
        caption: t("只认得一种写法", "Knows only one way to attack"),
        scene: <Stage strained gate={<LayerStack layers={1} h={0.8} mark="code" />} a={code} b={quote("server")} back={missed.back} front={<>{codes}{missed.front}</>} />,
      }}
      on={{
        title: t("规则库", "Rule library"),
        caption: t("核心规则集逐层打分拦截", "The core rule set scores layer by layer"),
        scene: (
          <Stage
            strained={false}
            gate={<LayerStack mark="layers" />}
            a={code}
            b={quote("gate")}
            front={
              <>
                {codes}
                {[1.5, 3.25].map((rest, i) => <Packet key={rest} lane="b" tone="bad" mark="quote" run="stop" delay={1 + i * 3} rest={rest} burst />)}
              </>
            }
          />
        ),
      }}
    />
  );
}
