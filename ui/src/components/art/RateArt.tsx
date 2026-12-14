// Rate limits, before and after: the same floor, sources and server, with and
// without the gateway counting per source.
import { useLang } from "../../lib/i18n.tsx";
import { crossing, Gateway, IsoCompare, Packet, Stage } from "./iso.tsx";

export function RateArt() {
  const { t } = useLang();
  // `rest` is where each packet parks when motion is reduced.
  const flood = [0.6, 1.9, 3.2, 4.5, 5.8];
  const green = crossing([
    { lane: "b", tone: "ok", delay: 1, rest: 5.9, okay: true },
    { lane: "b", tone: "ok", delay: 3 },
    { lane: "b", tone: "ok", delay: 5, rest: 1.6 },
  ]);
  return (
    <IsoCompare
      label={t(
        "对比示意：无频率限制时，大量请求直达服务器，服务器过载；有频率限制时，超限的请求在网关被挡下，正常请求照常通过。",
        "Comparison: without rate limits, a flood of requests reaches the server and overloads it; with rate limits, requests over the limit are stopped at the gateway while normal ones pass.",
      )}
      off={{
        title: t("无频率限制", "Without rate limits"),
        caption: t("高频请求直达服务器", "Bursts hit the server directly"),
        scene: (
          <Stage
            strained
            gate={null}
            a={{ tone: "bad", to: "server", source: { tone: "bad", h: 1.15 } }}
            b={{ tone: "ok", to: "server", source: { tone: "ok", h: 0.9 } }}
            front={
              <>
                <Packet lane="b" tone="ok" run="pass" delay={3} rest={3.4} />
                {flood.map((rest, i) => <Packet key={rest} lane="a" tone="bad" run="flood" delay={i} rest={rest} />)}
              </>
            }
          />
        ),
      }}
      on={{
        title: t("有频率限制", "With rate limits"),
        caption: t("超限的请求被挡在网关", "Over-limit requests stop at the gateway"),
        scene: (
          <Stage
            strained={false}
            gate={<Gateway port="b" />}
            a={{ tone: "bad", to: "gate", source: { tone: "bad", h: 1.15 } }}
            b={{ tone: "ok", to: "server", source: { tone: "ok", h: 0.9 } }}
            back={green.back}
            front={
              <>
                {[1.3, 2.3, 3.25].map((rest, i) => <Packet key={rest} lane="a" tone="bad" run="stop" delay={i * 2} rest={rest} burst />)}
                {green.front}
              </>
            }
          />
        ),
      }}
    />
  );
}
