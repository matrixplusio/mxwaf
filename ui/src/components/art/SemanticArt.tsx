// Semantic analysis: a rewritten payload that looks harmless slips past a
// pattern filter, and is unwrapped and stopped by the analyser.
import { useLang } from "../../lib/i18n.tsx";
import { Arch, crossing, Gateway, IsoCompare, Packet, Stage, type LaneSpec } from "./iso.tsx";

export function SemanticArt() {
  const { t } = useLang();
  const plain: LaneSpec = { tone: "bad", to: "gate", source: { tone: "bad", h: 1.15 } };
  const mixed: LaneSpec = { tone: "ok", to: "server", source: { tone: "ok", h: 0.9 } };
  const slipped = crossing([
    { lane: "b", tone: "ok", disguise: "keep", delay: 2, rest: 6.2 },
    { lane: "b", tone: "ok", delay: 5, rest: 1.4 },
  ]);
  const green = crossing([{ lane: "b", tone: "ok", delay: 5, rest: 5.6, okay: true }]);
  const reds = [1.6, 3.25].map((rest, i) => <Packet key={rest} lane="a" tone="bad" mark="code" run="stop" delay={i * 3} rest={rest} burst />);
  return (
    <IsoCompare
      label={t(
        "对比示意：只靠规则时，明显的攻击被特征过滤挡下，改写伪装过的载荷却混了过去；加上语义分析后，伪装的载荷被拆开识别并拦下，正常请求照常通过。",
        "Comparison: with rules alone, plain attacks are stopped by the pattern filter but a rewritten, disguised payload slips through; with semantic analysis, the disguise is unwrapped and the payload stopped, while normal requests pass.",
      )}
      off={{
        title: t("只靠规则", "Rules alone"),
        caption: t("改写后的载荷混了过去", "A rewritten payload slips through"),
        scene: <Stage strained gate={<Gateway mark="comb" tone="m" port="b" />} a={plain} b={mixed} back={slipped.back} front={<>{reds}{slipped.front}</>} />,
      }}
      on={{
        title: t("加上语义分析", "With semantic analysis"),
        caption: t("拆开伪装，按语法认出攻击", "Unwrapped and caught by its syntax"),
        scene: (
          <Stage
            strained={false}
            gate={<Arch mark="lens" />}
            a={plain}
            b={mixed}
            back={green.back}
            front={
              <>
                {reds}
                <Packet lane="b" tone="ok" disguise="unwrap" run="stop" delay={2} rest={3.25} burst />
                {green.front}
              </>
            }
          />
        ),
      }}
    />
  );
}
