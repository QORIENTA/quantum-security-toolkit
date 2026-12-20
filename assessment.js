// Pure planning calculations. No DOM, network, random input or local storage.
(function () {
  "use strict";

  const tls = typeof module !== "undefined" && module.exports ?
    require("./negotiation.js") : window.QorientaNegotiation;
  const signatures = typeof module !== "undefined" && module.exports ?
    require("./signature.js") : window.QorientaSignature;

  const families = {
    rsa: "RSA key transport", ecdh: "ECDH / X25519", dh: "Finite-field DH",
    rsaSign: "RSA signatures", ecdsa: "ECDSA", eddsa: "EdDSA",
    mlkem: "ML-KEM", hybrid: "Hybrid key establishment",
    mldsa: "ML-DSA", slhdsa: "SLH-DSA", aes: "AES key wrapping",
    unknown: "Unknown"
  };

  const uses = {
    session: {name: "Session key establishment", options: ["ecdh","dh","rsa","mlkem","hybrid","unknown"]},
    archive: {name: "Stored key protection", options: ["rsa","ecdh","mlkem","hybrid","aes","unknown"]},
    signature: {name: "Digital signatures", options: ["rsaSign","ecdsa","eddsa","mldsa","slhdsa","unknown"]}
  };
  const priorityNames = ["Review first", "Plan next", "Track"];
  const sources = {
    migration: "https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/FAQ/",
    sizes: "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=48",
    signatures: "https://csrc.nist.gov/pubs/fips/204/final",
    hashSignatures: "https://csrc.nist.gov/pubs/fips/205/final",
    keyShares: "https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.8",
    hybridShare: "https://www.rfc-editor.org/rfc/rfc10024.html#section-4.1"
  };
  const scope = "Synthetic metadata only. This planning exercise does not inspect systems, verify a deployment or certify security.";
  const rules = [
    "Horizon equals years of continued use plus years of required protection for the final record.",
    "Review unknown methods first. For RSA, DH and elliptic-curve methods, review critical uses and horizons at or above the selected cutoff first. Plan the others next.",
    "Plan hybrid combinations, symmetric key wrapping and critical post-quantum uses next. Track other declared post-quantum uses.",
    "These are adjustable QORIENTA planning priorities. The cutoff is not a forecast or a standards deadline."
  ];
  const sizes = {
    512: {publicKeyBytes:800, ciphertextBytes:768},
    768: {publicKeyBytes:1184, ciphertextBytes:1088},
    1024: {publicKeyBytes:1568, ciphertextBytes:1568}
  };
  const sizingScope = "A raw pair is one encapsulation key and one ciphertext in a hypothetical container. Encoding, transport and framing are excluded. The certificate is a separate size comparison.";
  const policyScope = "The model uses one parallel approval window followed by the operation. It assumes reachable nodes vote in time. It cannot establish independence, reliability or resistance to faulty participants.";

  function requireInt(number, low, high, field) {
    if (!Number.isSafeInteger(number) || number < low || number > high) {
      throw new RangeError(field + " must be a whole number from " + low + " to " + high + ".");
    }
  }
  function example() {
    return {
      cutoff: 5,
      inventory: [
        {use:"session", algorithm:"ecdh", lifetime:3, retention:7, critical:true},
        {use:"signature", algorithm:"ecdsa", lifetime:2, retention:1, critical:false},
        {use:"archive", algorithm:"mlkem", lifetime:4, retention:8, critical:false}
      ],
      sizing: {variant:768, budget:3072, certificateBytes:null, certificateBudget:null},
      negotiation: {clientId:"classical-first", policyId:"available"},
      route: {requirement:"both", hops:[
        {group:"hybrid", auth:"classical"},
        {group:"unknown", auth:"mldsa"}
      ]},
      signature: {...signatures.defaults},
      policy: {nodes:5, required:3, unavailable:1, deadline:30, approvals:18, operation:4}
    };
  }
  function assess({use, algorithm, lifetime, retention, critical}, cutoff) {
    requireInt(cutoff,1,100,"Review cutoff");
    requireInt(lifetime,0,100,"Remaining lifetime");
    requireInt(retention,0,100,"Protection period");
    if (!Object.hasOwn(uses,use) || !uses[use].options.includes(algorithm) || typeof critical!=="boolean") {
      throw new RangeError("Choose a compatible method and use.");
    }
    const horizon = lifetime + retention;
    let rank, reason, next;
    const role = use === "signature" ? "verification" : "confidentiality";
    const long = horizon >= cutoff;
    const traditional = ["rsa","rsaSign","dh","ecdh","ecdsa","eddsa"].includes(algorithm);
    if (algorithm === "unknown") {
      rank = 1;
      reason = "The method is unknown. Verify it before making a migration decision.";
      next = "Assign an owner to document the algorithm, protocol and implementation.";
    } else if (traditional) {
      rank = critical || long ? 1 : 2;
      reason = "This method needs a transition plan. " + (critical ? "This use is critical. " : "This use is routine. ") +
        "The " + horizon + "-year " + role + " horizon is " + (long ? "at or above " : "below ") + "the " + cutoff + "-year cutoff.";
      next = use === "signature" ?
        "Check verifier compatibility and how archived signatures will be validated. Evaluate a post-quantum signature option such as ML-DSA." :
        use === "archive" ?
        "Map the key hierarchy and plan how to protect retained records when changing the wrapping method." :
        "Review protocol support at both endpoints. Test post-quantum key establishment and measure message sizes.";
    } else if (algorithm === "hybrid") {
      rank = 2;
      reason = "A hybrid label alone leaves the combination and fallback rules unresolved.";
      next = "Document both components and verify the negotiated mode with each supported client.";
    } else if (algorithm === "aes") {
      rank = 2;
      reason = "This is a symmetric wrapping step. Its upstream key distribution is outside the entry.";
      next = "Identify how the wrapping key is generated, distributed and replaced. Model its upstream public-key use separately.";
    } else {
      rank = critical ? 2 : 3;
      reason = "A post-quantum method is declared. " + (critical ?
        "The critical role calls for a separate deployment review." : "Record evidence for this routine use and review changes.");
      next = use === "signature" ?
        "Check signing and verification support, certificate profiles and long-term validation." :
        "Confirm protocol support, parameter selection and compatibility with peers and storage limits.";
    }
    // Include only the approved metadata in exported records.
    return {
      use:uses[use].name, method:families[algorithm], importance:critical ? "Critical" : "Routine",
      lifetimeYears:lifetime, retentionYears:retention, horizonYears:horizon,
      rank, priority:priorityNames[rank-1], reason, next
    };
  }

  function rankInventory(inventory, cutoff) {
    if (!Array.isArray(inventory) || inventory.length < 1 || inventory.length > 20) {
      throw new RangeError("Use 1 to 20 items.");
    }
    return inventory.map((entry,i)=>({item:i+1, ...assess(entry,cutoff)}))
      .sort((a,b)=>a.rank-b.rank || b.horizonYears-a.horizonYears || a.item-b.item);
  }

  function sizeCheck({variant,budget,certificateBytes=null,certificateBudget=null}) {
    if (![512,768,1024].includes(variant)) throw new RangeError("Select an ML-KEM variant.");
    requireInt(budget,1,1_000_000_000,"Raw pair budget");
    const variants=[512,768,1024].map(parameter=>{
      const lengths=sizes[parameter];
      const pairBytes=lengths.publicKeyBytes + lengths.ciphertextBytes;
      return {variant:parameter,...lengths,pairBytes,remainingBytes:budget-pairBytes,fits:pairBytes<=budget};
    });
    let certificate = null;
    if (certificateBytes!==null || certificateBudget!==null) {
      requireInt(certificateBytes,1,1_000_000_000,"Certificate size");
      requireInt(certificateBudget,1,1_000_000_000,"Certificate budget");
      certificate={sizeBytes:certificateBytes,budgetBytes:certificateBudget,
        remainingBytes:certificateBudget-certificateBytes,fits:certificateBytes<=certificateBudget};
    }
    return {variant,budgetBytes:budget,variants,certificate,scope:sizingScope};
  }

  function policyCheck({nodes, required, unavailable, deadline, approvals, operation}) {
    requireInt(nodes,1,100,"Node count");
    requireInt(required,1,nodes,"Required approvals");
    requireInt(unavailable,0,nodes,"Unavailable nodes");
    requireInt(deadline,1,86400,"Deadline");
    requireInt(approvals,0,86400,"Approval time");
    requireInt(operation,0,86400,"Operation time");
    const available=nodes-unavailable;
    const spareNodes=available-required;
    const elapsed=approvals+operation;
    const margin=deadline-elapsed;
    const enough=spareNodes>=0;
    const inTime=margin>0;
    const overlap=2*required>nodes;
    const notes=[
      enough ? (spareNodes ? "The stated threshold is reachable with " + spareNodes + " extra available." :
        "Every available node must approve. One more unavailable node would block the request.") :
        "Too few nodes can respond. Restore availability before relying on this threshold.",
      inTime ? "The operation finishes before expiry in this scenario." :
        "The operation finishes at or after expiry. Review the time budget and check the deadline at use.",
      overlap ? "Any two qualifying groups share at least one node." :
        "Two separate groups could each meet the threshold without sharing a node. Review the approval rule."
    ];
    return {nodes,required,unavailable,available,spareNodes,deadlineSeconds:deadline,
      approvalSeconds:approvals,operationSeconds:operation,elapsedSeconds:elapsed,marginSeconds:margin,
      enough,inTime,overlap,outcome:!enough || !inTime ? "Blocked" :
        !overlap || !spareNodes ? "Review policy" : "Feasible in this model",notes,scope:policyScope};
  }

  const paths = ["Browser to edge", "Edge to origin"];
  const groupNames = {hybrid:"X25519MLKEM768", classical:"X25519", unknown:"Unknown"};
  const authNames = {mldsa:"ML-DSA", classical:"Classical", unknown:"Unverified"};
  const routeScope = "Each hop is a separate fictional TLS 1.3 connection. Authentication means the server’s handshake signature. The certificate chain and identity checks are outside this exercise. No live connection is inspected.";
  function checkRoute(input) {
    const {requirement,hops} = input ?? {};
    if (!["exchange","both"].includes(requirement) || !Array.isArray(hops) || hops.length!==paths.length) {
      throw new RangeError("Select a policy and supply both TLS hops.");
    }
    const both = requirement==="both";
    const entries = paths.map((path,index)=>{
      const {group,auth}=hops[index] ?? {};
      if (typeof group!=="string" || typeof auth!=="string" ||
          !Object.hasOwn(groupNames,group) || !Object.hasOwn(authNames,auth)) {
        throw new RangeError("Choose a negotiated group and signature status for both hops.");
      }
      const gaps=[], missing=[];
      if (group==="classical") gaps.push("The negotiated group is classical.");
      if (group==="unknown") missing.push("Confirm the final key exchange group.");
      if (both && auth==="classical") gaps.push("The server used a classical signature.");
      if (both && auth==="unknown") missing.push("Confirm the server’s handshake signature.");
      const status = gaps.length ? "gap" : missing.length ? "unknown" : "match";
      return {path, group:groupNames[group], authentication:authNames[auth], status, gaps, missing};
    });
    const gaps=entries.filter(h=>h.gaps.length).length;
    const unknown=entries.filter(h=>h.missing.length).length;
    return {requirement, policy:both ? "Hybrid exchange and ML-DSA" : "Hybrid exchange only",
      status:gaps ? "gap" : unknown ? "unknown" : "match",
      matchingHops:entries.filter(h=>h.status==="match").length,
      hopsWithGaps:gaps,hopsMissingEvidence:unknown,hops:entries,scope:routeScope};
  }

  function report({inventory,cutoff,sizing,policy,negotiation,route,signature}) {
    return {
      title:"QORIENTA Quantum Security Toolkit", version:1, scope,
      migration:{cutoffYears:cutoff, rules:[...rules], items:rankInventory(inventory,cutoff)},
      sizing:sizeCheck(sizing),policy:policyCheck(policy),sources:{...sources},
      ...(negotiation === undefined ? {} : {negotiation:tls.negotiate(negotiation.clientId,negotiation.policyId)}),
      ...(route === undefined ? {} : {route:checkRoute(route)}),
      ...(signature === undefined ? {} : {signature:signatures.plan(signature)})
    };
  }
  const api={uses,families,priorityNames,sources,scope,rules,sizingScope,policyScope,example,
    assess,rankInventory,sizeCheck,policyCheck,report,checkRoute,routeScope,paths,groupNames,authNames};
  if (typeof module!=="undefined" && module.exports) module.exports=api;
  else window.QorientaToolkit=api;
})();
