import { ApiError } from "./backend.ts";

// Solves a sign-in challenge off the page's thread, with the same worker the visitors' challenge
// page runs (controlplane/challenge/page/worker.js, copied here and kept equal by a test). The
// worker is a file of this origin: the page's policy allows no other.
const TIMEOUT_MS = 120_000;

export function solveInWorker(challenge: string, difficulty: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("../login-pow.worker.js", import.meta.url));
    const timer = setTimeout(() => {
      worker.terminate();
      reject(new ApiError(0, "the challenge took too long"));
    }, TIMEOUT_MS);
    const done = () => {
      clearTimeout(timer);
      worker.terminate();
    };
    worker.onmessage = (e: MessageEvent<{ nonce?: string; error?: string }>) => {
      done();
      if (typeof e.data?.nonce === "string") resolve(e.data.nonce);
      else reject(new ApiError(0, "the challenge could not be solved"));
    };
    worker.onerror = () => {
      done();
      reject(new ApiError(0, "the challenge could not be solved"));
    };
    worker.postMessage({ challenge, difficulty });
  });
}
