import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";
import signature from "./signature.js";

const {defaults, limits, plan} = signature;
const sizes = [
  ["ML-DSA-44", 2, 2420], ["ML-DSA-65", 3, 3309], ["ML-DSA-87", 5, 4627],
  ["SLH-DSA-128s", 1, 7856], ["SLH-DSA-128f", 1, 17088],
  ["SLH-DSA-192s", 3, 16224], ["SLH-DSA-192f", 3, 35664],
  ["SLH-DSA-256s", 5, 29792], ["SLH-DSA-256f", 5, 49856]
];

test("all FIPS 204 and 205 signature profiles match actual serialization lengths", () => {
  for (const encoding of ["raw", "base64", "json"]) {
    const {rows} = plan({...defaults, encoding, overhead:17});
    assert.deepEqual(rows.map(r => [r.name, r.category, r.rawBytes]), sizes);
    for (const r of rows) {
      const raw = Buffer.alloc(r.rawBytes, 255);
      const value = raw.toString("base64");
      const actual = {raw, base64:value, json:JSON.stringify({value})}[encoding];
      assert.equal(r.encodedBytes, Buffer.byteLength(actual));
      assert.equal(r.totalBytes, r.encodedBytes + 17);
      assert.equal(r.headroom, defaults.budget - r.totalBytes);
    }
  }
});

test("encoding can rule out all choices without lowering the minimum category", () => {
  const binary = plan({...defaults, encoding:"raw"});
  assert.deepEqual(binary.eligible, ["ML-DSA-65"]);
  const padded = plan();
  assert.equal(padded.rows[0].fits, true);
  assert.equal(padded.rows[0].meetsCategory, false);
  assert.equal(padded.rows[1].headroom, -316);
  assert.deepEqual(padded.eligible, []);
  assert.match(padded.assumptions, /192 bits.*category 2.*category 1/);
  assert.equal(plan({...defaults, encoding:"json"}).rows[1].headroom, -328);
});

test("exact fits, one byte over and overhead larger than the full budget", () => {
  for (const encoding of ["raw", "base64", "json"]) {
    const rows = plan({...defaults, encoding, overhead:73}).rows;
    for (const r of rows) {
      const setting = {encoding, minimum:r.category, budget:r.totalBytes, overhead:73};
      const equal = plan(setting).rows.find(x => x.name === r.name);
      assert.equal(equal.eligible, true);
      assert.equal(equal.headroom, 0);
      assert.ok(!plan({...setting, budget:setting.budget-1}).eligible.includes(r.name));
    }
  }
  assert.deepEqual(plan({...defaults, budget:1, overhead:limits.overhead}).eligible, []);
});

test("each category floor filters independently even with a generous budget", () => {
  for (let minimum=1; minimum<=5; minimum++) {
    const expected = sizes.filter(([,cat]) => cat>=minimum).map(([name]) => name);
    assert.deepEqual(plan({...defaults, budget:limits.budget, minimum}).eligible, expected);
  }
});

test("partial, out-of-range, and unrecognized signature settings are rejected", () => {
  for (const invalid of [null, 0, [], "raw", {}, {encoding:"base64"}]) {
    assert.throws(() => plan(invalid), RangeError);
  }
  for (const [key, values] of Object.entries({
    encoding:["", "toString", ["raw"], "hex"],
    minimum:[0,6,2.5,"2",null],
    budget:[0,limits.budget+1,NaN,Infinity,1.2,"4096"],
    overhead:[-1,limits.overhead+1,NaN,Infinity,2.2,false]
  })) {
    for (const value of values) assert.throws(() => plan({...defaults,[key]:value}), RangeError);
  }
});

test("offline script matches CommonJS and excludes unknown input from reports", () => {
  const context = {window:{}};
  const source = readFileSync(new URL("./signature.js", import.meta.url), "utf8");
  runInNewContext(source, context);
  const input = Object.freeze({...defaults, extra:"unlisted-field"});
  assert.deepEqual(JSON.parse(JSON.stringify(context.window.QorientaSignature.plan(input))), plan());
  assert.deepEqual(plan(input), plan());
  const result = plan();
  result.rows[0].rawBytes = 0;
  assert.equal(plan().rows[0].rawBytes, 2420);
});
