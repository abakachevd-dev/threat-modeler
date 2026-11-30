const test = require("node:test");
const assert = require("node:assert");
const TM = require("./engine.js");

const el = o => ({ id: "e1", name: "App", type: "process", internetFacing: false, sensitive: false, ...o });
const model = (elements, flows = []) => ({ name: "t", elements, flows });
const flow = o => ({ id: "f1", from: "e1", to: "e2", label: "x", encrypted: true, authenticated: true, crossesBoundary: false, sensitive: false, ...o });
const two = [el(), el({ id: "e2", name: "DB", type: "store" })];

test("a process gets all six STRIDE categories", () => {
  const letters = new Set(TM.generate(model([el()])).map(t => t.stride));
  assert.deepStrictEqual([...letters].sort(), ["D", "E", "I", "R", "S", "T"]);
});

test("internet-facing raises likelihood and never exceeds 5", () => {
  const base = TM.generate(model([el()])), open = TM.generate(model([el({ internetFacing: true })]));
  open.forEach((t, i) => { assert.ok(t.likelihood >= base[i].likelihood && t.likelihood <= 5); });
  assert.ok(open.some((t, i) => t.likelihood > base[i].likelihood));
});

test("sensitive data raises impact", () => {
  const base = TM.generate(model([el()])), s = TM.generate(model([el({ sensitive: true })]));
  assert.ok(s.some((t, i) => t.impact > base[i].impact));
});

test("unencrypted and unauthenticated flows add specific threats", () => {
  const titles = fl => TM.generate(model(two, [fl])).map(t => t.title);
  assert.ok(titles(flow({ encrypted: false })).includes("Sensitive data sent in cleartext"));
  assert.ok(titles(flow({ authenticated: false })).includes("Unauthenticated sender"));
  const clean = titles(flow());
  assert.ok(!clean.includes("Sensitive data sent in cleartext") && !clean.includes("Unauthenticated sender"));
});

test("crossing a trust boundary raises flow likelihood", () => {
  const a = TM.generate(model(two, [flow()])), b = TM.generate(model(two, [flow({ crossesBoundary: true })]));
  assert.ok(b.some((t, i) => t.likelihood > a[i].likelihood));
});

test("risk levels match the score thresholds", () => {
  assert.strictEqual(TM.rate(5, 5).level, "Critical");
  assert.strictEqual(TM.rate(3, 4).level, "High");
  assert.strictEqual(TM.rate(2, 3).level, "Medium");
  assert.strictEqual(TM.rate(1, 1).level, "Low");
});

test("matrix counts add up to the number of threats", () => {
  const ts = TM.generate(TM.EXAMPLE);
  assert.strictEqual(TM.matrix(ts).flat().reduce((a, b) => a + b, 0), ts.length);
});

test("CSV export escapes quotes and commas", () => {
  const csv = TM.toCSV([{ id: "T-001", element: "A", stride: "S", title: 'Say "hi", ok', description: "d", mitigation: "m", likelihood: 1, impact: 1, score: 1, level: "Low" }]);
  assert.ok(csv.includes('"Say ""hi"", ok"'));
});

test("example model has unique keys and serious risks", () => {
  const ts = TM.generate(TM.EXAMPLE);
  assert.strictEqual(new Set(ts.map(t => t.key)).size, ts.length);
  assert.ok(ts.some(t => t.level === "Critical" || t.level === "High"));
  assert.ok(ts.some(t => t.title === "Sensitive data sent in cleartext"));
});
