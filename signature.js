// Public signature lengths only. No cryptographic operations, keys or measured results.
(function () {
  "use strict";

  // Name, claimed NIST security category, raw signature length in bytes.
  // FIPS 204, section 3.6.1 and table 2, and FIPS 205, table 2.
  // https://csrc.nist.gov/pubs/fips/204/final
  // https://csrc.nist.gov/pubs/fips/205/final
  const profiles = [
    ["ML-DSA-44", 2, 2420],
    ["ML-DSA-65", 3, 3309],
    ["ML-DSA-87", 5, 4627],
    ["SLH-DSA-128s", 1, 7856],
    ["SLH-DSA-128f", 1, 17088],
    ["SLH-DSA-192s", 3, 16224],
    ["SLH-DSA-192f", 3, 35664],
    ["SLH-DSA-256s", 5, 29792],
    ["SLH-DSA-256f", 5, 49856]
  ];
  const defaults = Object.freeze({encoding:"base64", budget:4096, overhead:0, minimum:3});
  const limits = Object.freeze({budget:10000000, overhead:10000000, minimum:5});
  const scope = "One signature plus any extra bytes you enter. JSON wraps padded Base64 in a single value field with no spaces. Eligibility checks size and category only.";
  const assumptions = "SLH-DSA sizes apply to both SHA2 and SHAKE. ML-DSA-44 assumes an approved random bit generator with at least 192 bits of security for key generation at category 2. With 128 to 191 bits it qualifies only for category 1.";

  // RFC 4648 section 4. The compact JSON wrapper and padded Base64 use ASCII only.
  const jsonBytes = JSON.stringify({value:""}).length;
  function plan(input = defaults) {
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      throw new RangeError("Supply signature budget settings.");
    }
    const {encoding, budget, overhead, minimum} = input;
    if (!["raw", "base64", "json"].includes(encoding)) {
      throw new RangeError("Choose raw, base64 or json.");
    }
    if (!Number.isInteger(budget) || budget < 1 || budget > limits.budget) {
      throw new RangeError("Use a whole byte budget from 1 to 10,000,000.");
    }
    if (!Number.isInteger(overhead) || overhead < 0 || overhead > limits.overhead) {
      throw new RangeError("Use a whole number of extra bytes from 0 to 10,000,000.");
    }
    if (!Number.isInteger(minimum) || minimum < 1 || minimum > limits.minimum) {
      throw new RangeError("Choose a minimum NIST category from 1 to 5.");
    }
    const rows = profiles.map(([name, category, rawBytes]) => {
      const base64Bytes = 4 * Math.ceil(rawBytes / 3);
      const encodedBytes = encoding === "raw" ? rawBytes : base64Bytes + (encoding === "json" ? jsonBytes : 0);
      const totalBytes = encodedBytes + overhead;
      const headroom = budget - totalBytes;
      const fits = headroom >= 0;
      const meetsCategory = category >= minimum;
      return {name, category, rawBytes, encodedBytes, totalBytes, headroom, fits, meetsCategory,
        eligible:fits && meetsCategory};
    });
    const eligible = rows.filter(row => row.eligible).map(row => row.name);
    return {encoding, budget, overhead, minimum, rows, eligible, scope, assumptions};
  }

  const api = {defaults, limits, plan};
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else window.QorientaSignature = api;
})();
