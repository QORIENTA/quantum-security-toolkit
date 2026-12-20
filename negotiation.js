// Synthetic TLS 1.3 group selection. No network, key material or handshake.
(function () {
  "use strict";

  const classical = "X25519";
  const hybrid = "X25519MLKEM768";
  const clients = [
    {id:"classical-first", label:"Both supported · send classical"},
    {id:"hybrid-first", label:"Both supported · send hybrid"},
    {id:"both", label:"Both supported · send both"},
    {id:"classical-only", label:"Classical support only"}
  ];
  const policies = [
    {id:"available", label:"Use a sent share",
      rule:"The server accepts either share in the first message and chooses hybrid if both arrive."},
    {id:"prefer-hybrid", label:"Prefer hybrid, allow a retry",
      rule:"The server requests a hybrid share when the client supports it. It accepts classical exchange otherwise."},
    {id:"require-hybrid", label:"Require hybrid",
      rule:"The server accepts only the hybrid group. A client without hybrid support cannot proceed."},
    {id:"classical-only", label:"Classical only",
      rule:"The server accepts only X25519 and requests its share if the first message omits it."}
  ];
  const scope = "Synthetic TLS 1.3 group selection only. A requested share is assumed to arrive. This model cannot verify a deployment, authentication or network performance.";
  const byteScope = "Only the first ClientHello key share entries count. Each includes a 2-byte group ID and 2-byte length. The list length, extension header, other fields and any retry traffic are excluded.";

  function negotiate(clientId, policyId) {
    const client = clients.find(option => option.id === clientId);
    const policy = policies.find(option => option.id === policyId);
    if (!client || !policy) throw new RangeError("Choose a listed client profile and server policy.");

    const advertised = clientId === "classical-only" ? [classical] : [hybrid, classical];
    const shares = clientId === "both" ? [hybrid, classical] :
      clientId === "hybrid-first" ? [hybrid] : [classical];

    let selected;
    switch (policyId) {
      case "available": selected = shares.includes(hybrid) ? hybrid : classical; break;
      case "prefer-hybrid": selected = advertised.includes(hybrid) ? hybrid : classical; break;
      case "require-hybrid": selected = advertised.includes(hybrid) ? hybrid : null; break;
      case "classical-only": selected = classical; break;
    }
    const retry = selected !== null && !shares.includes(selected);
    // RFC 9846 §4.3.8 and RFC 10024 §4.1 specify these client-side fields.
    const entryBytes = shares.reduce((total, group) => total + 4 + (group === hybrid ? 1216 : 32), 0);
    const explanation = selected === null ?
      "The server requires hybrid support. The client has no compatible group to offer, even on a retry." :
      retry ? "The server sends a HelloRetryRequest for " + selected + ". The second ClientHello supplies just that share." :
      policyId === "available" && clientId === "classical-first" ?
        "The client advertises hybrid support, but sends only X25519. This server accepts that classical share immediately." :
      policyId === "prefer-hybrid" && clientId === "classical-only" ?
        "This client supports only X25519. The server allows classical exchange when hybrid support is absent." :
        "The first ClientHello already contains the share selected by the server.";
    return {
      clientId, policyId, client:client.label, policy:policy.label, rule:policy.rule, advertised, shares,
      selected, retry, entryBytes, explanation, byteScope, scope
    };
  }

  const api = {clients, policies, negotiate, byteScope, scope};
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else window.QorientaNegotiation = api;
})();
