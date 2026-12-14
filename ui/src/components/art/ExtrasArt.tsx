// Scenes for features that are not built yet (Extras.tsx). One scene per side;
// the page around them says plainly that nothing here is switched on.
import { crossing, Gateway, Packet, Stage } from "./iso.tsx";

type Side = "without" | "with";

/** Identity authentication: anyone walks in, or only those carrying a sign-in pass the lock. */
export function AuthArt({ side }: { side: Side }) {
  if (side === "without") {
    return (
      <Stage
        strained
        gate={null}
        a={{ tone: "bad", to: "server", source: { tone: "bad", h: 1.1, tag: "ask", tagTone: "bad" } }}
        b={{ tone: "ok", to: "server", source: { tone: "ok", h: 0.9 } }}
        front={
          <>
            <Packet lane="b" tone="ok" mark="user" run="pass" delay={4} rest={2.6} />
            {[1.2, 3.2, 5.2].map((rest, i) => <Packet key={rest} lane="a" tone="bad" mark="user" run="pass" delay={i * 2} rest={rest} />)}
          </>
        }
      />
    );
  }
  const signedIn = crossing([
    { lane: "b", tone: "ok", mark: "key", delay: 1, rest: 5.9, okay: true },
    { lane: "b", tone: "ok", mark: "key", delay: 4, rest: 1.5 },
  ]);
  return (
    <Stage
      strained={false}
      gate={<Gateway mark="lock" port="b" />}
      a={{ tone: "bad", to: "gate", source: { tone: "bad", h: 1.1, tag: "ask", tagTone: "bad" } }}
      b={{ tone: "ok", to: "server", source: { tone: "ok", h: 0.9, tag: "key", tagTone: "ok" } }}
      back={signedIn.back}
      front={
        <>
          {[1.6, 3.25].map((rest, i) => <Packet key={rest} lane="a" tone="bad" mark="user" run="stop" delay={i * 3} rest={rest} burst />)}
          {signedIn.front}
        </>
      }
    />
  );
}

/** Waiting room: the peak floods the server, or visitors queue and are let in in order. */
export function RoomArt({ side }: { side: Side }) {
  if (side === "without") {
    return (
      <Stage
        strained
        gate={null}
        a={{ tone: "gate", to: "server", source: { tone: "gate", h: 1.1 } }}
        b={{ tone: "gate", to: "server", source: { tone: "gate", h: 0.9 } }}
        front={
          <>
            {[0, 1, 2, 3, 4, 5].map((i) => <Packet key={i} lane="b" tone="gate" mark="user" run="pass" delay={i} rest={i % 2 ? undefined : 1 + i * 0.9} />)}
            {[0.6, 1.9, 3.2, 4.5, 5.8].map((rest, i) => <Packet key={rest} lane="a" tone="gate" mark="user" run="flood" delay={i} rest={rest} />)}
          </>
        }
      />
    );
  }
  const admitted = crossing([
    { lane: "b", tone: "gate", mark: "user", delay: 1, rest: 5.9, okay: true },
    { lane: "b", tone: "gate", mark: "user", delay: 3 },
    { lane: "b", tone: "gate", mark: "user", delay: 5, rest: 1.6 },
  ]);
  return (
    <Stage
      strained={false}
      gate={<Gateway mark="clock" port="b" />}
      a={{ tone: "gate", to: "gate", source: { tone: "gate", h: 1.1, tag: "clock", tagTone: "gate" } }}
      b={{ tone: "ok", to: "server", source: { tone: "gate", h: 0.9 } }}
      back={admitted.back}
      front={
        <>
          {[3.25, 2.3, 1.35].map((rest) => <Packet key={rest} lane="a" tone="gate" mark="user" run="hold" rest={rest} />)}
          {admitted.front}
        </>
      }
    />
  );
}
