(() => {
  "use strict";

  const api = window.QorientaToolkit;
  const tls = window.QorientaNegotiation;
  const $ = id => document.getElementById(id);
  const buttons = [...document.querySelectorAll('[role="tab"]')];
  const fmt = n => n.toLocaleString("en-US");
  const itemName = index => "Item " + String(index + 1).padStart(2, "0");
  const remaining = n => n === 0 ? "Exact fit" : fmt(Math.abs(n)) + (n < 0 ? " B over" : " B free");
  let state = api.example(), selected = 0;
  const embedded = window.self !== window.top;
  document.body.classList.toggle("embedded", embedded);

  // Text nodes only. The model accepts numbers and a fixed vocabulary.
  function element(tag, text = "", className = "") {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    if (className) node.className = className;
    return node;
  }
  function label(row) {
    return element("span",row.priority,"badge priority"+row.rank);
  }
  function list(values) {
    return values.map(value => element("li", value));
  }
  function metric(title,value) {
    const node = element("div","","metric");
    node.append(element("span",title),element("strong",value));
    return node;
  }
  function pair(...children) {
    const wrap = element("div","","pair");
    wrap.append(...children);
    return wrap;
  }
  function reading(fn) {
    try {return {value:fn()};}
    catch (error) {
      if (!(error instanceof RangeError)) throw error;
      return {error:error.message};
    }
  }
  function issue(target, message) {
    const panel = $(target);
    panel.replaceChildren(element("h3","Check your inputs"),element("p",message));
  }
  function markField(input) {
    const missing = input.validity.badInput || (input.required && input.value === "");
    const malformed = input.value && !/^[0-9]+$/.test(input.value);
    const bad = missing || malformed || !input.validity.valid;
    input.setAttribute("aria-invalid", String(Boolean(bad)));
    if (bad) return NaN;
    return input.value === "" ? null : Number(input.value);
  }
  function methods(entry) {
    $("algorithm").replaceChildren(...api.uses[entry.use].options.map(id => new Option(api.families[id],id)));
    $("algorithm").value = entry.algorithm;
    $("retention-label").firstElementChild.textContent = entry.use==="signature" ?
      "Verification after issue (years)" : "Retention after issue (years)";
  }

  function showItem(index) {
    selected = index;
    const entry = state.inventory[index];
    $("editing").textContent=itemName(index);
    $("use").value = entry.use;
    methods(entry);
    $("importance").value = entry.critical ? "critical" : "routine";
    for (const field of ["lifetime","retention"]) {
      const input = $(field);
      input.value = Number.isFinite(entry[field]) ? String(entry[field]) : "";
      markField(input);
    }
    updateInventory();
    const list=$("list"), current=list.children[index];
    if (list.scrollWidth>list.clientWidth) list.scrollLeft=current.offsetLeft-list.offsetLeft;
    if (list.scrollHeight>list.clientHeight) list.scrollTop=current.offsetTop-list.offsetTop;
  }
  function updateInventory() {
    const entries=state.inventory;
    const rows=entries.map(entry => reading(()=>api.assess(entry,state.cutoff)));
    $("total").textContent = entries.length + " / 20";
    $("add").disabled = entries.length >= 20;
    $("remove").disabled = entries.length <= 1;
    // Keep list order and focus stable while editing. Only the report reorders items.
    const panel=$("list");
    while (panel.children.length > rows.length) panel.lastChild.remove();
    rows.forEach((row,i) => {
      let button=panel.children[i];
      if (!button) {
        button=element("button");
        button.onclick=()=>showItem(i);
        panel.append(button);
      }
      button.setAttribute("aria-pressed", String(i===selected));
      const title=element("span","","item-label");
      title.append(element("span",itemName(i)),row.error ? element("span","Check data","badge priority1") : label(row.value));
      button.replaceChildren(title,element("b",api.uses[entries[i].use].name),element("span",api.families[entries[i].algorithm]));
    });
    const {value:row,error}=rows[selected];
    if (error) return issue("finding",error);
    const summary = element("div","","recommendation");
    summary.append(label(row),element("strong",row.horizonYears + "-year horizon"));
    $("finding").replaceChildren(summary,element("p",row.reason),element("b","Next step"),element("p",row.next));
  }

  function comparison(result) {
    const table=element("table");
    const caption=element("caption","Raw sizes · bytes");
    const head=table.createTHead().insertRow();
    for(const title of ["ML-KEM","Public key","Ciphertext","Pair","Budget"]) {
      const th=element("th",title);
      th.scope="col";
      head.append(th);
    }
    table.prepend(caption);
    const body=table.createTBody();
    for(const row of result.variants) {
      const tr=body.insertRow();
      const key=element("th",String(row.variant));
      key.scope="row";
      tr.append(key);
      if (row.variant===result.variant) tr.className="active";
      for(const n of [row.publicKeyBytes,row.ciphertextBytes,row.pairBytes]) tr.insertCell().textContent=fmt(n);
      tr.insertCell().textContent=remaining(row.remainingBytes);
      for (let i=1;i<tr.cells.length;i++) tr.cells[i].dataset.title=head.cells[i].textContent;
    }
    return table;
  }
  function updateSizes() {
    const {value:result,error}=reading(()=>api.sizeCheck(state.sizing));
    $("compare").replaceChildren();
    if (error) return issue("size-result",error);
    const current=result.variants.find(row=>row.variant===result.variant);
    const bar=element("progress");
    bar.max=current.pairBytes;
    bar.value=current.publicKeyBytes;
    bar.setAttribute("aria-label","Public key share of the raw pair");
    const output=$("size-result");
    output.replaceChildren(element("h3","ML-KEM-"+current.variant),
      pair(metric("Public key",fmt(current.publicKeyBytes)+" B"),metric("Ciphertext",fmt(current.ciphertextBytes)+" B")),
      bar,element("strong",fmt(current.pairBytes)+" B combined · "+remaining(current.remainingBytes),"highlight"));
    if (result.certificate) {
      output.append(element("p","Separate certificate · "+remaining(result.certificate.remainingBytes)));
    }
    $("compare").append(comparison(result));
  }
  function exchangeSummary(result) {
    const steps = element("dl","","exchange");
    for (const [title,value] of [
      ["01 · Advertised groups",result.advertised.join(", ")],
      ["02 · Shares in first ClientHello",result.shares.join(", ")],
      ["03 · Selected group",result.selected ?? "No common group"]
    ]) {
      const row = element("div");
      row.append(element("dt",title),element("dd",value));
      steps.append(row);
    }
    const outcome = !result.selected ? "Incompatible" :
      result.selected === "X25519" ? "Classical exchange" : "Hybrid exchange";
    const retry = !result.selected ? "N/A" : result.retry ? "Yes" : "No";
    return [
      element("h3",outcome),steps,
      pair(metric("Initial share entries",fmt(result.entryBytes)+" B"),metric("Key share retry",retry)),
      element("p",result.explanation)
    ];
  }
  function updateExchange() {
    const {clientId,policyId} = state.negotiation;
    const {value:result,error} = reading(()=>tls.negotiate(clientId,policyId));
    $("tls-rule").textContent = result?.rule ?? "";
    if (error) return issue("tls-result",error);
    $("tls-result").replaceChildren(...exchangeSummary(result));
  }
  function policySummary(p) {
    const notes=element("ul");
    notes.append(...list(p.notes));
    return [element("h3",p.outcome),pair(metric("Available / required",p.available+" / "+p.required),
      metric("Time margin",fmt(p.marginSeconds)+" s")),notes];
  }
  function updatePolicy() {
    const {value:result,error}=reading(()=>api.policyCheck(state.policy));
    if (error) return issue("policy-result",error);
    $("policy-result").replaceChildren(...policySummary(result));
  }

  function prepareReport() {
    const wrap = $("report-body");
    $("report-preview").hidden=true;
    $("report-preview").open=false;
    $("report-json").textContent="";
    const errors=[];
    for (const [section, test] of [
      ...state.inventory.map((entry,i)=>["Migration · "+itemName(i),()=>api.assess(entry,state.cutoff)]),
      ["ML-KEM sizes",()=>api.sizeCheck(state.sizing)],
      ["Hybrid TLS",()=>tls.negotiate(state.negotiation.clientId,state.negotiation.policyId)],
      ["Approval policy",()=>api.policyCheck(state.policy)]
    ]) {
      const result=reading(test);
      if (result.error) errors.push(section+" · "+result.error);
    }
    $("save").disabled=$("print").disabled=Boolean(errors.length);
    if (errors.length) {
      const notes=element("ul");
      notes.append(...list(errors));
      wrap.replaceChildren(element("h3","Resolve these items before exporting"),notes);
      return null;
    }

    const result=api.report(state);
    const {migration,sizing,policy}=result;
    const rows=migration.items;
    const counts=element("div","","totals");
    api.priorityNames.forEach((priority,i)=>counts.append(metric(priority,String(rows.filter(r=>r.rank===i+1).length))));
    wrap.replaceChildren(element("p",result.scope),counts,
      element("h3","Migration priorities · "+migration.cutoffYears+"-year cutoff"));
    for (const row of rows) {
      const entry=element("article");
      entry.append(label(row),element("h4",itemName(row.item-1)+" · "+row.use+" · "+row.method),
        element("p",row.importance+" · "+row.lifetimeYears+" years of use + "+row.retentionYears+
          " years of protection = "+row.horizonYears+" years","muted"),
        element("p",row.reason),element("p",row.next));
      wrap.append(entry);
    }
    const method=element("ol");
    method.append(...list(migration.rules));
    const sizingBlock=element("article");
    sizingBlock.append(element("h3","ML-KEM-"+sizing.variant+" · "+fmt(sizing.budgetBytes)+" B pair budget"),
      comparison(sizing));
    const c=sizing.certificate;
    sizingBlock.append(element("p",c ?
      "Certificate · "+fmt(c.sizeBytes)+" B of "+fmt(c.budgetBytes)+" B · "+remaining(c.remainingBytes) :
      "No certificate size supplied."),element("p",sizing.scope));
    const exchange=element("article");
    const n=result.negotiation;
    exchange.append(element("h3","TLS 1.3 group selection"),
      element("p",n.client+" · "+n.policy),element("p",n.rule),...exchangeSummary(n),
      element("p",n.byteScope),element("p",n.scope));
    const policyBlock=element("article");
    policyBlock.append(element("h3","Approval policy"),
      element("p",policy.required+" of "+policy.nodes+" approvals · "+policy.unavailable+" unavailable · "+
      policy.approvalSeconds+" s to quorum + "+policy.operationSeconds+" s for the operation · "+policy.deadlineSeconds+" s deadline"),
      ...policySummary(policy),element("p",policy.scope));
    wrap.append(sizingBlock,exchange,policyBlock,element("h3","Planning rules"),method,
      element("p","References · NIST FIPS 203, Table 3 · NIST FIPS 204 · NIST NCCoE migration FAQ · RFC 9846 §4.3.8 · RFC 10024 §4.1","muted"));
    return result;
  }

  function switchTab(button) {
    buttons.forEach(tab=>{
      const active = tab===button;
      tab.setAttribute("aria-selected",String(active));
      tab.tabIndex=active ? 0 : -1;
      $(tab.getAttribute("aria-controls")).hidden=!active;
    });
    if(button.id==="report-tab") prepareReport();
    $("announce").textContent="";
  }
  buttons.forEach((button,index)=>{
    button.onclick=()=>switchTab(button);
    button.onkeydown=event=>{
      const target={ArrowLeft:index-1,ArrowRight:index+1,Home:0,End:buttons.length-1}[event.key];
      if (target===undefined) return;
      event.preventDefault();
      const next=buttons[(target+buttons.length)%buttons.length];
      next.focus();
      switchTab(next);
    };
  });

  $("use").replaceChildren(...Object.entries(api.uses).map(([value,entry])=>new Option(entry.name,value)));
  $("use").onchange=()=>{
    const entry=state.inventory[selected];
    entry.use=$("use").value;
    if(!api.uses[entry.use].options.includes(entry.algorithm)) entry.algorithm="unknown";
    methods(entry);
    updateInventory();
  };
  $("algorithm").onchange=()=>{
    state.inventory[selected].algorithm=$("algorithm").value;
    updateInventory();
  };
  $("importance").onchange=()=>{
    state.inventory[selected].critical=$("importance").value==="critical";
    updateInventory();
  };
  $("cutoff").onchange=()=>{state.cutoff=Number($("cutoff").value);updateInventory();};
  for (const field of ["lifetime","retention"]) {
    $(field).oninput=()=>{state.inventory[selected][field]=markField($(field));updateInventory();};
  }
  $("add").onclick=()=>{
    if (state.inventory.length>=20) return;
    state.inventory.push({use:"session",algorithm:"unknown",lifetime:1,retention:1,critical:false});
    showItem(state.inventory.length-1);
    $("use").focus();
  };
  $("remove").onclick=()=>{
    if (state.inventory.length <= 1) return;
    state.inventory.splice(selected,1);
    showItem(Math.min(selected,state.inventory.length-1));
    $("use").focus();
  };

  for(const group of ["sizing","policy"]) {
    for(const field of Object.keys(state[group])) {
      const input=$(field);
      input.oninput=()=>{
        state[group][field]=field==="variant" ? Number(input.value) : markField(input);
        if(group==="sizing") updateSizes();
        else updatePolicy();
      };
    }
  }

  for (const [control,key,choices] of [
    ["tls-client","clientId",tls.clients],["tls-policy","policyId",tls.policies]
  ]) {
    const select = $(control);
    select.replaceChildren(...choices.map(({label,id})=>new Option(label,id)));
    select.onchange=()=>{
      state.negotiation[key]=select.value;
      updateExchange();
    };
  }
  $("save").onclick=()=>{
    const result=prepareReport();
    if (!result) return;
    // Initiate the download in the containing page only for the same-origin
    // QORIENTA worksheet. Cross-origin embeds and offline copies stay local.
    const host=window.frameElement?.ownerDocument;
    const doc=host && host.location.pathname==="/toolkit" ? host : document;
    const data=JSON.stringify(result,null,2);
    const blob=new Blob([data],{type:"application/json"});
    const link=doc.createElement("a");
    const url=doc.defaultView.URL.createObjectURL(blob);
    link.download="qorienta-planning-report.json";
    link.href=url;
    doc.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(()=>doc.defaultView.URL.revokeObjectURL(url),30000);
    $("announce").textContent="JSON prepared. Check your browser’s downloads or open the JSON preview.";
    $("report-json").textContent=data;
    $("report-preview").hidden=false;
  };
  $("print").onclick=()=>{if(prepareReport()) window.print();};
  window.addEventListener("beforeprint",prepareReport);
  function loadExamples() {
    state=api.example();
    $("cutoff").value=String(state.cutoff);
    for(const [field,value] of Object.entries({...state.sizing,...state.policy})) {
      $(field).value=value===null ? "" : String(value);
      $(field).removeAttribute("aria-invalid");
    }
    showItem(0);
    updateSizes();
    $("tls-client").value=state.negotiation.clientId;
    $("tls-policy").value=state.negotiation.policyId;
    updateExchange();
    updatePolicy();
    switchTab(buttons[0]);
  }

  const resetChoice=$("reset-choice");
  function toggleReset(open,returnFocus=true) {
    resetChoice.hidden=!open;
    $("reset").setAttribute("aria-expanded",String(open));
    if (open) $("keep").focus();
    else if (returnFocus) $("reset").focus();
  }
  $("reset").onclick=()=>toggleReset(resetChoice.hidden);
  $("keep").onclick=()=>toggleReset(false);
  resetChoice.onkeydown=event=>{
    if(event.key==="Escape"){event.preventDefault();toggleReset(false);}
  };
  document.addEventListener("focusin",event=>{
    if (!resetChoice.hidden && event.target!==$("reset") && !resetChoice.contains(event.target)) toggleReset(false,false);
  });
  $("restore").onclick=()=>{
    if (resetChoice.hidden) return;
    toggleReset(false,false);
    loadExamples();
    buttons[0].focus();
    $("announce").textContent="Example settings restored.";
  };
  $("scope").textContent=api.scope;
  $("rules").append(...list(api.rules));
  $("policy-scope").textContent=api.policyScope;
  $("sizing-scope").textContent=api.sizingScope;
  $("tls-scope").textContent=tls.scope;
  $("tls-bytes").textContent=tls.byteScope;
  loadExamples();
  function openLinkedExercise() {
    if (window.location.hash==="#hybrid-negotiation") switchTab($("tls-tab"));
  }
  window.addEventListener("hashchange",openLinkedExercise);
  openLinkedExercise();
})();
