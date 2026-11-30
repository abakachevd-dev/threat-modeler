/* Threat Modeler engine: STRIDE-per-element threat generation, risk scoring, exports.
   Runs in the browser (global ThreatModel) and in Node (require). */
(function (root) {
  "use strict";
  const clamp = n => Math.max(1, Math.min(5, n));
  const STRIDE = { S: "Spoofing", T: "Tampering", R: "Repudiation", I: "Information disclosure",
                   D: "Denial of service", E: "Elevation of privilege" };
  // Each entry: [STRIDE letter, title, description, mitigation, base likelihood 1-5, base impact 1-5]
  const LIB = {
    external: [
      ["S", "Identity spoofing", "An attacker pretends to be {n} to gain access or trust.", "Strong authentication (MFA), signed tokens, out-of-band verification.", 3, 3],
      ["R", "Repudiation of actions", "{n} denies an action and nothing proves otherwise.", "Tamper-resistant audit logs recording who, what, and when.", 2, 2]],
    process: [
      ["S", "Spoofed caller or stolen credentials", "An attacker calls {n} as someone else.", "Authenticate every request, enforce MFA, use short-lived tokens.", 3, 4],
      ["T", "Input tampering and injection", "Malicious input changes how {n} behaves (SQL injection, XSS, command injection).", "Validate and encode input, use parameterized queries, add a WAF.", 4, 4],
      ["R", "Insufficient audit logging", "Security-relevant actions in {n} are not recorded.", "Centralized, append-only logging of security events.", 3, 2],
      ["I", "Information leakage via errors or logs", "{n} reveals secrets or internals in error messages or logs.", "Generic error messages, scrub secrets from logs.", 3, 3],
      ["D", "Resource exhaustion", "Floods of requests make {n} slow or unavailable.", "Rate limiting, request size limits, autoscaling.", 3, 3],
      ["E", "Privilege escalation", "Broken access control lets a user do more than intended in {n}.", "Server-side authorization checks, least privilege.", 3, 5]],
    store: [
      ["T", "Unauthorized data modification", "An attacker alters records in {n}.", "Least-privilege accounts, integrity checks, backups.", 2, 4],
      ["R", "Untracked data changes", "Changes to {n} cannot be traced to a person or service.", "Database audit logging.", 2, 3],
      ["I", "Data breach from storage", "Data in {n} is stolen through weak access or unencrypted storage.", "Encrypt at rest, restrict network access, manage keys properly.", 3, 5],
      ["D", "Data loss or unavailability", "{n} is deleted, corrupted, or encrypted by ransomware.", "Tested backups, replication, restricted delete rights.", 2, 4]],
    flow: [
      ["T", "Tampering in transit", "Data moving from {n} is altered on the way.", "TLS with certificate validation, message signing.", 3, 4],
      ["I", "Eavesdropping on the data flow", "Data moving from {n} is read by a third party.", "TLS, minimize sensitive data in transit.", 3, 4],
      ["D", "Flow disruption", "The connection from {n} is blocked or overloaded.", "Timeouts, retries, redundancy.", 2, 3]],
  };
  const CLEARTEXT = ["I", "Sensitive data sent in cleartext", "Data moving from {n} is sent without encryption.", "Enable TLS (or an equivalent) on this flow.", 4, 4];
  const NOAUTH = ["S", "Unauthenticated sender", "The receiving side of {n} cannot tell who is sending.", "Require mutual authentication or signed requests.", 4, 3];

  const rate = (l, i) => {
    const score = l * i;
    return { score, level: score >= 20 ? "Critical" : score >= 12 ? "High" : score >= 6 ? "Medium" : "Low" };
  };

  function generate(model) {
    const byId = Object.fromEntries(model.elements.map(e => [e.id, e]));
    const out = [];
    const add = (id, name, kind, lib, L, I) => out.push({
      key: `${id}|${lib[1]}`, element: name, kind, stride: lib[0], title: lib[1],
      description: lib[2].replace("{n}", name), mitigation: lib[3], likelihood: clamp(L), impact: clamp(I) });
    for (const e of model.elements)
      for (const lib of LIB[e.type] || [])
        add(e.id, e.name, e.type, lib, lib[4] + (e.internetFacing ? 1 : 0), lib[5] + (e.sensitive ? 1 : 0));
    for (const f of model.flows) {
      const a = byId[f.from], b = byId[f.to];
      if (!a || !b) continue;
      const libs = [...LIB.flow];
      if (!f.encrypted) libs.push(CLEARTEXT);
      if (!f.authenticated) libs.push(NOAUTH);
      for (const lib of libs)
        add(f.id, `${a.name} to ${b.name}`, "flow", lib,
          lib[4] + (f.crossesBoundary ? 1 : 0) + (!f.encrypted && "TI".includes(lib[0]) ? 1 : 0),
          lib[5] + (f.sensitive ? 1 : 0));
    }
    return out.map((t, i) => ({ id: "T-" + String(i + 1).padStart(3, "0"), ...rate(t.likelihood, t.impact), ...t }));
  }

  const matrix = ts => {
    const m = Array.from({ length: 5 }, () => Array(5).fill(0));
    ts.forEach(t => m[t.likelihood - 1][t.impact - 1]++);
    return m;
  };
  const q = v => `"${String(v).replace(/"/g, '""')}"`;
  const toCSV = ts => ["ID,Element,STRIDE,Threat,Description,Mitigation,Likelihood,Impact,Score,Level,Status"]
    .concat(ts.map(t => [t.id, t.element, STRIDE[t.stride], t.title, t.description, t.mitigation,
      t.likelihood, t.impact, t.score, t.level, t.status || "Open"].map(q).join(","))).join("\n");
  const toMarkdown = (model, ts) => {
    const cnt = l => ts.filter(t => t.level === l).length, cell = s => String(s).replace(/\|/g, "\\|");
    return [`# Risk register: ${model.name}`, "",
      `${ts.length} threats: ${cnt("Critical")} critical, ${cnt("High")} high, ${cnt("Medium")} medium, ${cnt("Low")} low.`, "",
      "| ID | Level | Score | Element | STRIDE | Threat | Mitigation | Status |", "|---|---|---|---|---|---|---|---|"]
      .concat([...ts].sort((a, b) => b.score - a.score).map(t =>
        `| ${t.id} | ${t.level} | ${t.score} | ${cell(t.element)} | ${STRIDE[t.stride]} | ${cell(t.title)} | ${cell(t.mitigation)} | ${t.status || "Open"} |`)).join("\n") + "\n";
  };

  const EXAMPLE = { name: "Online shop", elements: [
    { id: "e1", name: "Customer", type: "external", internetFacing: true, sensitive: false },
    { id: "e2", name: "Web App", type: "process", internetFacing: true, sensitive: true },
    { id: "e3", name: "Orders DB", type: "store", internetFacing: false, sensitive: true },
    { id: "e4", name: "Payment Provider", type: "external", internetFacing: true, sensitive: true },
    { id: "e5", name: "Admin", type: "external", internetFacing: false, sensitive: false }],
    flows: [
      { id: "f1", from: "e1", to: "e2", label: "Login and orders", encrypted: true, authenticated: true, crossesBoundary: true, sensitive: true },
      { id: "f2", from: "e2", to: "e3", label: "Order queries", encrypted: false, authenticated: true, crossesBoundary: false, sensitive: true },
      { id: "f3", from: "e2", to: "e4", label: "Card payments", encrypted: true, authenticated: true, crossesBoundary: true, sensitive: true },
      { id: "f4", from: "e5", to: "e2", label: "Admin panel", encrypted: true, authenticated: false, crossesBoundary: false, sensitive: false }] };

  const api = { STRIDE, LIB, rate, generate, matrix, toCSV, toMarkdown, EXAMPLE };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.ThreatModel = api;
})(this);
