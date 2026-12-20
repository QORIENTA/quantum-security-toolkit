import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import toolkit from "./assessment.js";
import tls from "./negotiation.js";

const {example, assess, rankInventory, sizeCheck, policyCheck, report} = toolkit;
const text = path => readFileSync(new URL(path,import.meta.url),"utf8");

test("all three example priorities have a reason and a next step",()=>{
  const results=report(example());
  assert.deepEqual(results.migration.items.map(r=>r.rank),[1,2,3]);
  assert.deepEqual(results.migration.items.map(r=>r.horizonYears),[10,3,12]);
  for(const row of results.migration.items) assert.ok(row.reason && row.next);
  const signature=results.migration.items[1];
  assert.match(signature.next,/ML-DSA/);
  assert.doesNotMatch(signature.next,/ML-KEM/);
});

test("the cutoff is inclusive and importance overrides a short horizon",()=>{
  const signature=example().inventory[1];
  assert.equal(assess(signature,3).rank,1);
  assert.equal(assess(signature,5).rank,2);
  assert.equal(assess({...signature,critical:true},5).rank,1);
  assert.equal(assess({...signature,algorithm:"unknown"},5).rank,1);
  assert.equal(assess({...signature,algorithm:"mldsa"},5).rank,3);
  assert.equal(assess({...signature,algorithm:"slhdsa",critical:true},5).rank,2);
  assert.equal(assess({...signature,lifetime:0,retention:10},10).rank,1);
  assert.equal(assess({...example().inventory[0],algorithm:"hybrid"},5).rank,2);
  assert.equal(assess({...example().inventory[2],algorithm:"aes"},5).rank,2);
});

test("ranked output preserves stable references and excludes unrecognized fields",()=>{
  const state=example();
  const row=state.inventory[0];
  state.inventory=[{...row,lifetime:2,extra:"unlisted-field"},row,row];
  const result=report(state);
  assert.deepEqual(result.migration.items.map(r=>r.item),[2,3,1]);
  assert.ok(!JSON.stringify(result).includes("unlisted-field"));
  assert.equal(state.inventory[0].lifetime,2);
});

test("unsupported methods and out-of-range or partial inputs are rejected",()=>{
  const {inventory,sizing,policy}=example();
  for(const change of [{algorithm:"mldsa"},{use:"invalid"},{retention:-1},{lifetime:NaN},{critical:"yes"}]) {
    assert.throws(()=>assess({...inventory[0],...change},5),RangeError);
  }
  assert.throws(()=>rankInventory([],5),RangeError);
  assert.throws(()=>rankInventory(Array(21).fill(inventory[0]),5),RangeError);
  for(const change of [{variant:"768"},{budget:1.1},{budget:0},{budget:1_000_000_001},
    {certificateBytes:1000},{certificateBudget:500},{certificateBytes:0,certificateBudget:200}]) {
    assert.throws(()=>sizeCheck({...sizing,...change}),RangeError);
  }
  for(const change of [{nodes:0},{required:0},{unavailable:6},{required:6},{deadline:0},{approvals:86401},{operation:-1}]) {
    assert.throws(()=>policyCheck({...policy,...change}),RangeError);
  }
});

test("FIPS 203 raw byte counts and exact fit across all three parameter sets",()=>{
  const fields=[[512,800,768,1568],[768,1184,1088,2272],[1024,1568,1568,3136]];
  for (const [variant,key,cipher,pair] of fields) {
    const check=sizeCheck({variant,budget:pair});
    const row=check.variants.find(r=>r.variant===variant);
    assert.deepEqual(row,{variant,publicKeyBytes:key,ciphertextBytes:cipher,pairBytes:pair,remainingBytes:0,fits:true});
    assert.equal(check.certificate,null);
  }
});

test("a separate certificate can exceed its own budget without altering the raw pair",()=>{
  const {sizing}=example();
  const a=sizeCheck(sizing);
  const b=sizeCheck({...sizing,certificateBytes:4097,certificateBudget:4096});
  assert.deepEqual(a.variants,b.variants);
  assert.equal(b.certificate.remainingBytes,-1);
  assert.equal(b.certificate.fits,false);
  assert.equal(b.variants[1].remainingBytes,800);
  assert.equal(b.variants[2].remainingBytes,-64);
});

test("approval reachability is independent of time and quorum overlap",()=>{
  const {policy}=example();
  const initial=policyCheck(policy);
  assert.equal(initial.outcome,"Feasible in this model");
  assert.equal(initial.marginSeconds,8);
  assert.equal(initial.spareNodes,1);
  assert.equal(policyCheck({...policy,unavailable:2}).outcome,"Review policy");
  assert.equal(policyCheck({...policy,unavailable:3}).outcome,"Blocked");
  assert.equal(policyCheck({...policy,unavailable:5}).available,0);
  assert.equal(policyCheck({...policy,required:2}).overlap,false);
  assert.equal(policyCheck({...policy,nodes:6}).outcome,"Review policy");
  for(const [deadline,expected] of [[21,false],[22,false],[23,true]]) {
    const result=policyCheck({...policy,deadline});
    assert.equal(result.inTime,expected);
    assert.equal(result.enough,true);
    assert.equal(result.marginSeconds,deadline-22);
  }
});

test("TLS client entries include only key exchange bytes, group and length",()=>{
  const x="X25519", h="X25519MLKEM768";
  for (const [id,advertised,shares,bytes] of [
    ["classical-first",[h,x],[x],36],
    ["hybrid-first",[h,x],[h],1220],
    ["both",[h,x],[h,x],1256],
    ["classical-only",[x],[x],36]
  ]) {
    for (const policy of tls.policies) {
      const n=tls.negotiate(id,policy.id);
      assert.deepEqual(n.advertised,advertised);
      assert.deepEqual(n.shares,shares);
      assert.equal(n.entryBytes,bytes);
    }
  }
});

test("all 16 TLS profile pairs select the expected group or stop without a common group",()=>{
  const x="X25519", h="X25519MLKEM768";
  const cases=[
    ["classical-first", [x, false], [h, true], [h, true], [x, false]],
    ["hybrid-first", [h, false], [h, false], [h, false], [x, true]],
    ["both", [h, false], [h, false], [h, false], [x, false]],
    ["classical-only", [x, false], [x, false], [null, false], [x, false]]
  ];
  const policies=["available","prefer-hybrid","require-hybrid","classical-only"];
  assert.deepEqual(tls.clients.map(c=>c.id),cases.map(([id])=>id));
  assert.deepEqual(tls.policies.map(p=>p.id),policies);
  for (const [profile,...outcomes] of cases) {
    for (const [index,policy] of policies.entries()) {
      const n=tls.negotiate(profile,policy);
      assert.deepEqual([n.selected,n.retry],outcomes[index],profile+" / "+policy);
      if (n.selected) assert.ok(n.advertised.includes(n.selected));
      if (n.retry) assert.ok(!n.shares.includes(n.selected));
      assert.ok(n.explanation && n.rule && n.scope && n.byteScope);
    }
  }
});

test("TLS report preserves the chosen scenario and excludes unknown fields",()=>{
  const state=example();
  const first=report(state).negotiation;
  assert.equal(first.selected,"X25519");
  state.negotiation.policyId="prefer-hybrid";
  state.negotiation.secret="unlisted-field";
  const result=report(state);
  assert.deepEqual(result.negotiation,tls.negotiate("classical-first","prefer-hybrid"));
  assert.ok(!JSON.stringify(result).includes("unlisted-field"));
  assert.equal(result.negotiation.retry,true);
  assert.deepEqual(example().negotiation,{clientId:"classical-first",policyId:"available"});
  delete state.negotiation;
  assert.ok(!Object.hasOwn(report(state),"negotiation"));
});

test("unrecognized TLS inputs are rejected rather than downgraded",()=>{
  for (const invalid of [undefined,null,3,"","constructor","__proto__",["classical-only"]]) {
    assert.throws(()=>tls.negotiate(invalid,"available"),RangeError);
    assert.throws(()=>tls.negotiate("both",invalid),RangeError);
  }
});

test("offline page uses local scripts, restrictive controls and explicit reporting actions",()=>{
  const page=text("index.html");
  const code=text("toolkit.js");
  assert.match(page,/connect-src 'none'/);
  assert.match(page,/form-action 'none'/);
  const ids=[...page.matchAll(/ id="([^"]+)"/g)].map(m=>m[1]);
  assert.equal(ids.length,new Set(ids).size);
  for(const [,id] of code.matchAll(/\$\("([^"]+)"\)/g)) assert.ok(ids.includes(id),id);
  for(const input of page.matchAll(/<input [^>]+>/g)) assert.match(input[0],/type="number"/);
  assert.doesNotMatch(page,/<textarea|contenteditable|<form\b/i);
  assert.deepEqual([...page.matchAll(/<script defer src="([^"]+)"/g)].map(m=>m[1]),
    ["./negotiation.js","./assessment.js","./toolkit.js"]);
  assert.match(page,/aria-controls="tls"/);
  assert.match(code,/#hybrid-negotiation/);
  assert.doesNotMatch(code+text("assessment.js")+text("negotiation.js"),/fetch\s*\(|XMLHttpRequest|sendBeacon|localStorage|sessionStorage|innerHTML/);
  assert.match(code,/window\.print\(\)/);
  assert.match(code,/application\/json/);
});
