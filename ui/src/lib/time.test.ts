import assert from "node:assert/strict";
import { test } from "node:test";
import { dateOnly, dateTime, timeOnly } from "./time.ts";

test("dates and times are shown as YYYY-MM-DD HH:mm:ss in local time", () => {
  const d = new Date(2027, 0, 8, 7, 5, 3);
  assert.equal(dateTime(d), "2027-01-08 07:05:03");
  assert.equal(dateOnly(d.toISOString()), "2027-01-08");
  assert.equal(timeOnly(d.getTime()), "07:05:03");
});

test("a value that is not a date is shown as given", () => {
  assert.equal(dateTime("soon"), "soon");
  assert.equal(dateOnly(""), "");
});
