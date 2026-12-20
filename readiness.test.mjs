import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import readiness from "./readiness.js";

const { blank, checks, example, plan, options } = readiness;
const text = filename => readFileSync(new URL(filename, import.meta.url), "utf8");
const runStandalone = context => runInNewContext(text("readiness.js"), context, {
  filename: fileURLToPath(new URL("./readiness.js", import.meta.url))
});
const documented = () => Object.fromEntries(checks.map(check => [check.id, "documented"]));

test("all 12 checks default to missing evidence, never a hidden example", () => {
  const result = plan();
  assert.equal(result.schema, "qorienta.readiness.v1");
  assert.deepEqual(result, plan(blank()));
  assert.deepEqual(result.counts, { documented: 0, gap: 0, unknown: 12 });
  assert.equal(result.first, "owner");
  assert.equal(new Set(checks.map(check => check.id)).size, 12);
  assert.deepEqual(result.phases.map(phase => phase.actions.length), [4, 4, 4]);
  assert.ok(result.items.every(item => item.evidence && item.next && item.owner));
  assert.deepEqual(result.phases.flatMap(phase => phase.actions), Object.keys(blank()));
  assert.ok(result.review.includes("independent reviewer"));
});

test("a complete set of self-reported records still requires an independent decision", () => {
  const result = plan(documented());
  assert.equal(result.first, null);
  assert.equal(result.counts.documented, 12);
  assert.equal(result.items.filter(item => item.next !== null).length, 0);
  assert.ok(result.phases.every(phase => !phase.actions.length));
  assert.match(result.decision, /review/i);
  assert.match(result.scope, /no security certification/i);
  for (const key of ["approved", "passed", "score", "certified", "readinessPercentage"]) {
    assert.equal(Object.hasOwn(result, key), false);
  }
});

test("the example separates confirmed gaps from unknowns and prioritizes scope", () => {
  const answers = Object.freeze(example());
  const report = plan(answers);
  assert.deepEqual(report.counts, { documented: 6, gap: 3, unknown: 3 });
  assert.deepEqual(report.phases.map(phase => phase.actions), [
    ["dependencies"], ["edgeAuth", "originExchange", "originAuth"], ["rollback", "bytes"]
  ]);
  assert.equal(report.first, "dependencies");
  assert.equal(plan({ ...answers, dependencies: "documented" }).first, "edgeAuth");
  assert.equal(plan({ ...answers, dependencies: "unknown" }).first, "dependencies");
  assert.equal(plan({ ...answers, owner: "unknown" }).first, "dependencies");
  assert.equal(plan({ ...answers, owner: "gap" }).first, "owner");
  assert.equal(report.items.find(item => item.id === "edgeAuth").selection, "Different signature");
  assert.equal(report.items.find(item => item.id === "edgeExchange").selection, "X25519MLKEM768");
  assert.ok(report.items.find(item => item.id === "rollback").next.includes("rollback"));
  assert.deepEqual(answers, example());
});

test("all 81 answer combinations in each phase preserve both gaps and unknown evidence", () => {
  const values = ["documented", "unknown", "gap"];
  let cases = 0;
  for (let stage = 0; stage < 3; stage++) {
    const ids = checks.filter(check => check.stage === stage).map(check => check.id);
    assert.equal(ids.length, 4);
    for (let n = 0; n < 81; n++) {
      const answers = documented();
      ids.forEach((id, index) => { answers[id] = values[Math.floor(n / 3 ** index) % 3]; });
      const result = plan(answers);
      const gaps = ids.filter(id => answers[id] === "gap");
      const unknown = ids.filter(id => answers[id] === "unknown");
      const sequence = [...gaps, ...unknown];
      assert.equal(result.counts.gap, gaps.length);
      assert.equal(result.counts.unknown, unknown.length);
      assert.equal(result.counts.documented, 12 - gaps.length - unknown.length);
      assert.deepEqual(result.phases.flatMap(phase => phase.actions), sequence);
      assert.deepEqual(result.phases[stage].actions, sequence);
      assert.equal(result.first, sequence[0] ?? null);
      for (const item of result.items) assert.equal(item.status, answers[item.id]);
      cases++;
    }
  }
  assert.equal(cases, 243);
});

test("invalid inputs cannot become recorded evidence or leak into report errors", () => {
  for (const input of [null, true, 0, ["documented"], "documented"]) assert.throws(() => plan(input), TypeError);
  for (const check of checks) {
    assert.deepEqual(Object.keys(options[check.type]), ["unknown", "gap", "documented"]);
    for (const invalid of ["", "DOCUMENTED", "constructor", "__proto__", "private-value", undefined, [], {}, 1, NaN, null]) {
      assert.throws(() => plan({ [check.id]: invalid }), error => error instanceof RangeError && !error.message.includes("private-value"));
    }
  }
  const injected = Object.create({ rollback: "documented" });
  injected.company = "sensitive field";
  injected.host = "sensitive field";
  injected.toJSON = () => { throw new Error("Unlisted input was serialized"); };
  assert.deepEqual(plan(injected), plan());
  assert.doesNotMatch(JSON.stringify(plan(injected)), /sensitive field/);
});

test("plans and presets are independent, deterministic and immutable at their source", () => {
  const answers = example();
  const first = plan(answers);
  first.items[0].status = "gap";
  first.phases[0].actions.pop();
  const second = plan(answers);
  assert.deepEqual(second, plan(example()));
  assert.deepEqual(second, JSON.parse(JSON.stringify(second)));
  assert.notEqual(blank(), blank());
  assert.notEqual(example(), example());
  assert.throws(() => { checks[0].id = "sensitive field"; }, TypeError);
  assert.throws(() => { options.exchange.gap = "sensitive field"; }, TypeError);
});

test("standalone bundle exposes the same core without a document or network", () => {
  const context = {};
  runStandalone(context);
  const api = context.QorientaReadiness;
  assert.equal(JSON.stringify(api.plan(api.example())), JSON.stringify(plan(example())));
});

// Exercise event handlers without a browser, network connection or package install.
test("the interactive worksheet exports its own answers and confirms before replacing them", async () => {
  let focused, download, printed = 0;
  class Element {
    children = [];
    classList = { toggle() {} };
    append(...nodes) { this.children.push(...nodes); }
    replaceChildren(...nodes) { this.children = nodes; }
    focus() { focused = this; }
    click() { this.onclick?.(); }
    remove() {}
    addEventListener(event, handler) { this["on" + event] = handler; }
    setAttribute(name, value) { this[name] = value; }
    removeAttribute(name) { delete this[name]; }
  }
  const nodes = Object.fromEntries([...text("readiness.html").matchAll(/ id="(.*?)"/g)].map(([, id]) => [id, new Element()]));
  const document = Object.assign(new Element(), {
    createElement: () => new Element(),
    createTextNode: value => ({ textContent: value }),
    getElementById: id => nodes[id],
    body: new Element(),
    defaultView: { URL: {
      createObjectURL(blob) { download = blob; return "blob:local"; },
      revokeObjectURL() {}
    } }
  });
  const context = {
    document, Blob, location: { protocol: "file:" },
    setTimeout: fn => fn(),
    print() { printed++; },
    addEventListener(event, handler) { context["on" + event] = handler; }
  };
  context.window = context.self = context.top = context;
  runStandalone(context);
  const choices = () => nodes.controls.children.map(row => row.children.at(-1));
  assert.equal(choices().length, 4);
  assert.ok(choices().every(select => select.value === "unknown"));
  nodes.example.click();
  assert.equal(choices()[3].value, "gap");
  nodes.preview.click();
  assert.equal(nodes.report.hidden, false);
  assert.equal(focused, nodes["plan-title"]);
  nodes.download.click();
  const original = JSON.parse(await download.text());
  assert.equal(original.source, "Example");
  assert.deepEqual(original.counts, { documented: 6, gap: 3, unknown: 3 });
  assert.deepEqual(original, JSON.parse(nodes.raw.textContent));
  nodes.edit.click();
  assert.equal(nodes.raw.textContent, "");
  nodes.next.click();
  assert.equal(nodes.target.hidden, false);
  const exchange = choices()[2];
  assert.equal(exchange.id, "choice-originExchange");
  exchange.value = "documented";
  exchange.onchange();
  nodes.next.click();
  assert.equal(nodes.preview.hidden, true);
  nodes.back.click();
  assert.equal(choices()[2].value, "documented");
  nodes.steps.children[3].click();
  nodes.download.click();
  const changed = JSON.parse(await download.text());
  assert.equal(changed.source, "Edited example");
  assert.deepEqual(changed.counts, { documented: 7, gap: 3, unknown: 2 });
  nodes.print.click();
  assert.equal(printed, 1);
  nodes.reset.click();
  assert.equal(focused, nodes.cancel);
  document.onkeydown({ key: "Escape" });
  assert.equal(focused, nodes.reset);
  assert.equal(nodes.confirm.hidden, true);
  assert.equal(nodes.report.hidden, false);
  nodes.example.click();
  nodes.replace.click();
  assert.equal(nodes.mode.textContent, "Example");
  nodes.reset.click();
  nodes.replace.click();
  assert.equal(nodes.raw.textContent, "");
  assert.equal(nodes.results.children.length, 0);
  assert.ok(choices().every(select => select.value === "unknown"));
  context.onbeforeprint();
  assert.ok(nodes.results.children.length > 0);
});

test("the local page uses fixed choices and has no transport or storage channel", () => {
  const html = text("readiness.html");
  const script = text("readiness.js");
  const css = text("readiness.css");
  assert.match(html, /connect-src 'none'; form-action 'none'; base-uri 'none'/);
  assert.match(html, /name="referrer" content="no-referrer"/);
  assert.deepEqual([...html.matchAll(/(?:src|href)="(.*?)"/g)].map(match => match[1]), [
    "./readiness.css", "./readiness.js", "https://qorienta.com/partnerships?project=readiness#proposal", "./index.html"
  ]);
  assert.doesNotMatch(html, /<(form|textarea|input)\b|contenteditable|<script(?! defer)/i);
  assert.doesNotMatch(script, /\b(fetch|XMLHttpRequest|WebSocket|sendBeacon|postMessage|localStorage|sessionStorage|indexedDB|cookie|innerHTML|eval)\b|\.location\.(hash|search)/i);
  assert.doesNotMatch(css, /url\(|@import/);
  assert.match(script, /el\("select"\)/);
  assert.match(script, /application\/json/);
  assert.match(script, /window\.print\(\)/);
  assert.match(css, /@media print/);
  const ids = [...html.matchAll(/ id="(.*?)"/g)].map(match => match[1]);
  assert.equal(ids.length, new Set(ids).size);
  for (const [, id] of script.matchAll(/\$\("([^"]+)"\)/g)) assert.ok(ids.includes(id), id);
  for (const [, id] of html.matchAll(/aria-labelledby="([^"]+)"/g)) assert.ok(ids.includes(id), id);
});

test("hosted and offline navigation stays distinct and pilot links are fixed", () => {
  const toolkit = text("index.html");
  assert.equal((toolkit.match(/data-readiness href="\.\/readiness.html"/g) || []).length, 2);
  assert.match(text("toolkit.js"), /if \(embedded && window.location.protocol !== "file:"\)/);
  const destinations = [...text("toolkit.js").matchAll(/link\.href\s*=\s*"([^"]+)"/g)].map(match => match[1]);
  assert.deepEqual(destinations, ["https://qorienta.com/assessment"]);
  assert.equal((toolkit.match(/https:\/\/qorienta.com\/partnerships\?project=toolkit#proposal" target="_top" rel="noreferrer"/g) || []).length, 2);
  const anchors = [...text("readiness.html").matchAll(/<a\b[^>]*href="([^"]+)" target="_top" rel="noreferrer"/g)].map(match => match[1]);
  assert.deepEqual(anchors, ["https://qorienta.com/partnerships?project=readiness#proposal", "./index.html"]);
  assert.doesNotMatch(text("readiness.js") + text("toolkit.js"), /partnerships\?|#proposal/);
});
