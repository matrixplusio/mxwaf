import assert from "node:assert/strict";
import { test } from "node:test";
import { CITIES, COUNTRY_POINT } from "./places.ts";

test("every city and country point lies on the globe, each city once", () => {
  for (const p of [...CITIES, ...Object.values(COUNTRY_POINT)]) {
    assert.ok(p.lat >= -90 && p.lat <= 90 && p.lon >= -180 && p.lon <= 180);
  }
  assert.equal(new Set(CITIES.map((c) => `${c.lat},${c.lon}`)).size, CITIES.length);
  for (const c of CITIES) assert.match(c.country, /^[A-Z]{2}$/);
});
