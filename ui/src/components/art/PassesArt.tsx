// Pass and collect: a request the engine cannot judge is either refused, turning
// a real user away, or let through with a copy kept for review.
import { useLang } from "../../lib/i18n.tsx";
import { crossing, Gateway, IsoBadge, IsoCompare, Packet, Stage, Tray, type LaneSpec } from "./iso.tsx";

const TRAY = { x: 5.1, y: 7.3, w: 1.3, d: 1.3 };

export function PassesArt() {
  const { t } = useLang();
  const user = (to: LaneSpec["to"], happy: boolean): LaneSpec => ({ tone: "warn", to, source: { tone: "ok", h: 1, tag: happy ? "check" : "x", tagTone: happy ? "ok" : "bad" } });
  const green = crossing([{ lane: "b", tone: "ok", delay: 2, rest: 1.4 }]);
  // Odd delays: the tray's card lands as each of these crosses (art.css).
  const unsure = crossing([
    { lane: "a", tone: "warn", mark: "ask", delay: 1, rest: 5.4, okay: true },
    { lane: "a", tone: "warn", mark: "ask", delay: 3, rest: 1.5 },
    { lane: "a", tone: "warn", mark: "ask", delay: 5 },
  ]);
  return (
    <IsoCompare
      label={t(
        "对比示意：判断不了就拦时，真实用户的请求也被挡下；判断不了就放行并采集时，请求照常到达，同时留下一份记录供复查。",
        "Comparison: refusing what cannot be judged turns real users away; letting it through and collecting it keeps them served and leaves a record to review.",
      )}
      off={{
        title: t("判断不了就拦", "Refuse when unsure"),
        caption: t("真实用户也被挡在门外", "Real users get turned away"),
        scene: (
          <Stage
            strained={false}
            gate={<Gateway port="b" />}
            a={user("gate", false)}
            b={{ tone: "ok", to: "server", source: { tone: "ok", h: 0.9 } }}
            back={green.back}
            front={
              <>
                {[1.6, 3.25].map((rest, i) => <Packet key={rest} lane="a" tone="warn" mark="ask" run="stop" delay={i * 3} rest={rest} burst />)}
                {green.front}
              </>
            }
          />
        ),
      }}
      on={{
        title: t("判断不了就放行并采集", "Pass and collect when unsure"),
        caption: t("照常放行，留一份记录复查", "Served, with a record kept to review"),
        scene: (
          <Stage
            strained={false}
            gate={<Gateway port="a" />}
            a={user("server", true)}
            b={{ tone: "ok", to: "server", source: { tone: "ok", h: 0.9 } }}
            back={<>{unsure.back}{green.back}</>}
            front={
              <>
                <Tray {...TRAY} />
                <IsoBadge x={TRAY.x + TRAY.w / 2} y={TRAY.y + TRAY.d / 2} z={1.5} foot={0.62} mark="list" tone="warn" />
                {unsure.front}
                {green.front}
              </>
            }
          />
        ),
      }}
    />
  );
}
