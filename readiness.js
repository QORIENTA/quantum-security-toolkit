// Fixed vocabulary only. No names, endpoint identifiers or external evidence enter the plan.
(function (root, create) {
  "use strict";
  const api = create();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.QorientaReadiness = api;
})(globalThis, function () {
  "use strict";
  const scope = "Planning exercise for a fictional service. Selections are self-reported. No infrastructure is inspected. This plan provides no security certification or deployment approval.";
  const target = "This example targets X25519MLKEM768 for key exchange and an ML-DSA server handshake signature on each TLS 1.3 connection. Certificate chain validation and client authentication require separate review.";
  const stages = [
    { label: "Scope", name: "Define the service boundary", team: "Service owners",
      prompt: "Use a fictional service with an edge gateway and an origin. Mark an item as documented only if the example includes supporting evidence." },
    { label: "TLS path", name: "Check both connections", team: "Network engineering",
      prompt: "Treat each connection independently. Use the negotiated result of a full handshake. Leave an unobserved result as unknown." },
    { label: "Operations", name: "Prepare a controlled change", team: "Platform operations",
      prompt: "Consider the complete encoded message, the full life of a key and the steps needed to reverse a change in a test environment." }
  ];
  const options = {
    record: { unknown: "Unknown", gap: "Confirmed gap", documented: "Documented" },
    exchange: { unknown: "Unknown", gap: "Different group", documented: "X25519MLKEM768" },
    auth: { unknown: "Unknown", gap: "Different signature", documented: "ML-DSA" }
  };
  const checks = [];
  function check(stage, id, label, detail, owner, evidence, action, type = "record") {
    checks.push({ stage, id, label, detail, owner, evidence, action, type });
  }
  check(0, "owner", "Decision owner",
    "Is someone accountable for the service, change approval and stopping the pilot?",
    "Service lead", "Responsibility list with an approver, operator and alternate.",
    "Assign decision rights and a backup owner before scoping a change.");
  check(0, "inventory", "Cryptographic inventory",
    "Does the inventory cover encryption, key exchange, signatures, certificates and where keys are held?",
    "Security architecture", "Service map linking each cryptographic use to an algorithm, key store and dependency.",
    "Trace the service boundary and add missing uses, including backup and signing paths.");
  check(0, "horizon", "Protection horizon",
    "Have you recorded confidentiality periods and how long signed records must remain verifiable?",
    "Data owner", "Retention and verification periods paired with service retirement dates.",
    "Identify the longest protection periods and prioritize the affected records for review.");
  check(0, "dependencies", "Vendor dependencies",
    "Are library versions, gateway support, device limits and supplier upgrade paths documented?",
    "Platform lead", "Compatibility matrix for clients, proxies, providers, key stores and origin software.",
    "Resolve unsupported dependencies with suppliers or narrow the proposed pilot scope.");
  for (const [hop, path, owner] of [["edge", "Client → edge", "Edge team"], ["origin", "Edge → origin", "Origin team"]]) {
    check(1, hop + "Exchange", path + " · Key exchange",
      "Which group was negotiated on this connection?",
      owner, "Negotiated group in a full TLS handshake record for " + path.toLowerCase() + ".",
      "Check group support at both ends of this hop and repeat the exchange in isolation.", "exchange");
    check(1, hop + "Auth", path + " · Server authentication",
      "Which signature did the server use for CertificateVerify?",
      owner, "Server handshake signature in a full TLS record for " + path.toLowerCase() + ".",
      "Review signing support on both endpoints and test the intended authentication profile separately.", "auth");
  }
  check(2, "bytes", "Encoded size limits",
    "Do complete messages fit every gateway, protocol and storage limit after encoding?",
    "Integration team", "Boundary checks for final encoded keys, signatures, chains and enclosing fields.",
    "Resolve the tightest limit and repeat exact-fit and one-byte-over tests with synthetic payloads.");
  check(2, "lifecycle", "Key lifecycle",
    "Are issuance, renewal, expiry, revocation, recovery and retirement rehearsed?",
    "Key management", "Test record covering rotation, failed renewal, revocation and retirement of prior keys.",
    "Rehearse rotation and recovery with disposable keys and verify the retirement procedure.");
  check(2, "monitoring", "Monitoring and stop criteria",
    "Are errors, latency and unintended fallback observable against agreed stop criteria?",
    "Reliability team", "Baseline, alert thresholds and an escalation path for each hop.",
    "Set stop criteria and test that alerts reach the designated operator without exposing secrets.");
  check(2, "rollback", "Rollback rehearsal",
    "Can the team restore an approved configuration without silently weakening policy?",
    "Change manager", "Dated recovery rehearsal with policy checks and a recorded restoration time.",
    "Rehearse rollback in isolation, confirm the restored policy and document who can stop the pilot.");

  for (const record of [...stages, ...checks, ...Object.values(options)]) Object.freeze(record);
  Object.freeze(options);
  Object.freeze(stages);
  Object.freeze(checks);

  const blank = () => Object.fromEntries(checks.map(({ id }) => [id, "unknown"]));
  const example = () => ({
    owner: "documented", inventory: "documented", horizon: "documented", dependencies: "gap",
    edgeExchange: "documented", edgeAuth: "gap", originExchange: "unknown", originAuth: "unknown",
    bytes: "unknown", lifecycle: "documented", monitoring: "documented", rollback: "gap"
  });

  function plan(answers = {}) {
    if (!answers || typeof answers !== "object" || Array.isArray(answers)) throw new TypeError("Expected an answer map.");
    const counts = { documented: 0, gap: 0, unknown: 0 };
    const items = checks.map(check => {
      const { id, stage, label, type, owner, evidence, action } = check;
      const status = Object.hasOwn(answers, id) ? answers[id] : "unknown";
      if (typeof status !== "string" || !Object.hasOwn(options[type], status)) {
        throw new RangeError("Choose a listed option for " + id + ".");
      }
      counts[status]++;
      return { id, stage, label, status, selection: options[type][status], owner, evidence,
        next: status === "gap" ? action : status === "unknown" ? "Collect the evidence and review it against the stated target." : null };
    });
    // Preserve dependency order across phases. Within one phase address known gaps first.
    const phases = stages.map(({ name, team }, stage) => {
      const subset = items.filter(item => item.stage === stage);
      const actions = ["gap", "unknown"].flatMap(status => subset.filter(item => item.status === status).map(item => item.id));
      return { name, team, actions };
    });
    const first = phases.flatMap(phase => phase.actions)[0] ?? null;
    const decision = first === null ? "Review evidence with the decision owner" : "Start with " + items.find(item => item.id === first).label.toLowerCase();
    const review = "Ask an independent reviewer to check the evidence, agree on a limited test scope and document a separate go or stop decision before any pilot.";
    return { schema: "qorienta.readiness.v1", scope, target, counts, decision, first, items, phases, review };
  }

  return Object.freeze({ scope, target, stages, checks, options, blank, example, plan });
});

if (typeof document !== "undefined" && typeof window !== "undefined" && window.QorientaReadiness) {
  (function (api) {
    "use strict";
    const $ = id => document.getElementById(id);
    const embedded = window.self !== window.top;
    document.body.classList.toggle("embedded", embedded);
    if (embedded && window.location.protocol !== "file:") $("toolkit").href = "https://qorienta.com/toolkit";
    const labels = { documented: "Documented", gap: "Known gap", unknown: "Missing evidence" };
    const final = api.stages.length;
    const sections = [...api.stages.map(stage => stage.label), "Migration plan"];
    const steps = [];
    let answers = api.blank();
    let current = 0;
    let source = "Worksheet";
    let replacing = null;

    function el(tag, text = "", css = "") {
      const node = document.createElement(tag);
      if (text) node.textContent = text;
      if (css) node.className = css;
      return node;
    }

    function status(value) {
      return el("span", labels[value], "badge " + value);
    }

    function closeConfirm() {
      $("confirm").hidden = true;
      replacing = null;
    }

    function updateProgress() {
      const { counts } = api.plan(answers);
      $("mode").textContent = source;
      $("progress").textContent = (counts.documented + counts.gap) + " of " + api.checks.length + " known · " + counts.unknown + " unknown";
      for (const [i, step] of steps.entries()) {
        if (i === current) step.setAttribute("aria-current", "step");
        else step.removeAttribute("aria-current");
      }
    }

    function control(check, index) {
      const row = el("div", "", "check");
      const copy = el("div");
      const label = el("label", check.label);
      label.htmlFor = "choice-" + check.id;
      const detail = el("p", check.detail);
      detail.id = "detail-" + check.id;
      copy.append(label, detail);
      const select = el("select");
      select.id = label.htmlFor;
      select.setAttribute("aria-describedby", detail.id);
      select.setAttribute("autocomplete", "off");
      for (const [value, text] of Object.entries(api.options[check.type])) {
        const option = el("option", text);
        option.value = value;
        select.append(option);
      }
      select.value = answers[check.id];
      select.addEventListener("change", () => {
        closeConfirm();
        answers[check.id] = select.value;
        source = source === "Example" || source === "Edited example" ? "Edited example" : "Worksheet";
        updateProgress();
      });
      const number = el("span", String(index + 1).padStart(2, "0"), "number");
      number.setAttribute("aria-hidden", "true");
      row.append(number, copy, select);
      return row;
    }

    function show(index, focus = true) {
      closeConfirm();
      current = index;
      updateProgress();
      $("stage").hidden = current === final;
      $("report").hidden = current !== final;
      $("json").hidden = true;
      $("json").open = false;
      $("raw").textContent = "";
      $("controls").replaceChildren();
      $("results").replaceChildren();
      if (index === final) {
        render();
        if (focus) $("plan-title").focus();
        return;
      }
      const stage = api.stages[index];
      $("title").textContent = stage.name;
      $("prompt").textContent = stage.prompt;
      $("target").hidden = index !== 1;
      $("target").textContent = api.target;
      api.checks.forEach((check, i) => {
        if (check.stage === index) $("controls").append(control(check, i));
      });
      $("back").hidden = index === 0;
      $("preview").hidden = index === final - 1;
      $("next").textContent = index === final - 1 ? "View plan" : "Next · " + sections[index + 1];
      if (focus) $("title").focus();
    }

    function snapshot() {
      return { ...api.plan(answers), source };
    }

    function render() {
      const data = snapshot();
      $("report-mode").textContent = "QORIENTA / Enterprise PQC readiness · " + data.source;
      const summary = el("div", "", "summary");
      summary.append(el("h3", data.decision));
      const metrics = el("div", "", "metrics");
      for (const [key, count] of Object.entries(data.counts)) {
        const metric = el("div", "", key);
        const label = key === "gap" && count !== 1 ? "Known gaps" : labels[key];
        metric.append(el("strong", String(count)), el("span", label));
        metrics.append(metric);
      }
      summary.append(metrics);
      const phases = el("div", "", "phases");
      phases.append(el("p", "Work through each phase in order. Resolve known gaps and collect missing evidence before moving on. Owners are suggested roles."));
      for (const [index, phase] of data.phases.entries()) {
        const block = el("article");
        const head = el("div", "", "phase-heading");
        head.append(el("h3", "0" + (index + 1) + " / " + phase.name));
        const change = el("button", "Edit " + sections[index].toLowerCase(), "screen");
        change.type = "button";
        change.onclick = () => show(index);
        head.append(change);
        block.append(head);
        if (!phase.actions.length) block.append(el("p", "All four items are marked documented. Confirm the records during review."));
        for (const id of phase.actions) {
          const item = data.items.find(entry => entry.id === id);
          const detail = el("div", "", "action");
          const heading = el("div", "", "action-heading");
          heading.append(el("h4", item.label), status(item.status));
          detail.append(heading, el("p", item.owner + " · " + item.selection, "meta"));
          if (item.status === "gap") detail.append(el("p", item.next));
          const evidence = el("p");
          evidence.append(el("strong", item.status === "gap" ? "Verify · " : "Collect · "), document.createTextNode(item.evidence));
          detail.append(evidence);
          block.append(detail);
        }
        phases.append(block);
      }
      const review = el("article");
      review.append(el("h3", "04 / Decision review"), el("p", data.review));
      phases.append(review);
      const record = el("div", "", "record");
      record.append(el("h3", "Evidence record"), el("p", data.target));
      const list = el("dl");
      for (const item of data.items) {
        const pair = el("div");
        pair.append(el("dt", item.label), el("dd", item.selection), el("dd", labels[item.status]));
        list.append(pair);
      }
      record.append(list, el("p", data.scope));
      $("results").replaceChildren(summary, phases, record);
    }

    for (const [i, name] of sections.entries()) {
      const button = el("button");
      button.type = "button";
      button.append(el("span", "0" + (i + 1)), document.createTextNode(name));
      button.addEventListener("click", () => show(i));
      $("steps").append(button);
      steps.push(button);
    }

    function restore(which) {
      const example = which === "example";
      answers = example ? api.example() : api.blank();
      source = example ? "Example" : "Worksheet";
      show(0);
      $("announce").textContent = example ? "Example loaded." : "Answers cleared.";
    }

    for (const which of ["reset", "example"]) {
      $(which).onclick = () => {
        if (source === "Worksheet" && Object.values(answers).every(value => value === "unknown")) {
          restore(which);
          return;
        }
        replacing = which;
        $("question").textContent = which === "reset" ? "Clear all answers?" : "Replace all answers with the fictional example?";
        $("replace").textContent = which === "reset" ? "Clear answers" : "Replace answers";
        $("confirm").hidden = false;
        $("cancel").focus();
      };
    }
    $("cancel").onclick = () => {
      if (replacing) $(replacing).focus();
      closeConfirm();
    };
    $("replace").onclick = () => { if (replacing) restore(replacing); };
    document.addEventListener("keydown", event => {
      if (event.key === "Escape" && replacing) $("cancel").click();
    });
    $("back").onclick = () => show(current - 1);
    $("next").onclick = () => show(current + 1);
    $("preview").onclick = () => show(final);
    $("edit").onclick = () => show(0);
    $("print").onclick = () => window.print();
    window.addEventListener("beforeprint", render);
    $("download").onclick = () => {
      const text = JSON.stringify(snapshot(), null, 2);
      $("raw").textContent = text;
      $("json").hidden = false;
      const host = window.frameElement?.ownerDocument;
      const doc = host && host.location.pathname === "/assessment" ? host : document;
      const link = doc.createElement("a");
      const url = doc.defaultView.URL.createObjectURL(new Blob([text], { type: "application/json" }));
      link.download = "qorienta-readiness-plan.json";
      link.href = url;
      doc.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => doc.defaultView.URL.revokeObjectURL(url), 30000);
      $("announce").textContent = "JSON prepared. Check your downloads or open the report preview.";
    };
    show(0, false);
  })(window.QorientaReadiness);
}
