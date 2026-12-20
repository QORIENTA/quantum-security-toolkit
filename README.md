# QORIENTA Quantum Security Toolkit

A local worksheet for exploring post-quantum migration priorities, TLS 1.3 decisions across a connection path, signature and ML-KEM byte limits, and time-bound approvals with synthetic examples.

[Open the toolkit](https://qorienta.com/toolkit) · [Enterprise assessment](https://qorienta.com/assessment) · [Changelog](./CHANGELOG.md)

## Run offline

Download the repository as a ZIP, extract it and open **index.html** in a modern browser with JavaScript enabled. Keep the files in the same directory. All six exercises and the report work without an account, network connection, package installation or web server.

Use invented metadata only. The worksheet accepts fixed choices and numbers. It does not inspect infrastructure, receive keys, parse certificates, upload files or save changes between visits. Reference links lead to public websites. Save your report before following the research link in the same tab. Choose a local destination in the print dialog to keep the report on your device.

## Enterprise readiness assessment

Open **[readiness.html](./readiness.html)** offline, or choose **Start assessment** from the toolkit. Plan one fictional service across two TLS connections. Selecting **Load example** and then **View plan** gives you six documented checks, three known gaps and three checks with missing evidence.

1. **Scope** covers decision ownership, cryptographic inventory, the protection horizon and supplier dependencies.
2. **TLS path** compares the negotiated group and server handshake signature independently for client to edge and edge to origin. This exercise uses a hypothetical target of X25519MLKEM768 and ML-DSA on each hop. It assumes full TLS 1.3 handshakes. Leave unobserved results unknown.
3. **Operations** covers final encoded sizes, key lifecycle, monitoring and rollback.
4. **Migration plan** lists proposed owners, next actions and the evidence to collect. Scope comes first, then both TLS connections, then operations. A confirmed gap precedes an unknown in the same phase. A final decision requires a separate human review.

An unknown means the evidence is missing. A gap means the example explicitly differs from the selected target or has a known shortfall. Documented means the user selected a matching result or recorded evidence. No score, certificate, deployment approval or inspection is provided.

The worksheet only accepts fixed choices and keeps them in page memory. A report contains the selections, so keep exports local. **Reset** clears the worksheet after confirmation and leaves downloaded files untouched. The optional **Request a pilot** link opens a separate page with a fixed project label. The link includes no answers or report data. Export before navigating away.

### Local API

```js
const readiness = require("./readiness.js");
const answers = readiness.example(); // Or readiness.blank() for all unknowns
answers.originExchange = "documented";
const report = readiness.plan(answers);
console.log(report.counts, report.first, report.phases);
```

Each entry in `readiness.checks` defines an ID and an option type. Pass an object keyed by those IDs with values `"unknown"`, `"gap"` or `"documented"`. Unset checks default to unknown. Invalid choices raise a range error. Extra properties are omitted. The browser exposes the same functions on `window.QorientaReadiness`. Browser exports add a source label for blank, example and edited example scenarios. The existing toolkit report is independent of this assessment.

## Try the examples

1. **Migration** — Select the example digital signature entry. Its two remaining years and one year of verification add up to a three-year horizon. Change the review cutoff from five years to three to see why it moves from *Plan next* to *Review first*.
2. **ML-KEM sizes** — ML-KEM-768 uses a 1,184-byte encapsulation key and 1,088-byte ciphertext. The two raw fields occupy 2,272 bytes together. Set the pair budget to 2,272 to see an exact fit. Optionally compare the size of a synthetic certificate with its own separate limit.
3. **Hybrid TLS** — Start with the default client. Change the server policy to *Prefer hybrid, allow a retry*. Then change the client to *Both supported · send both*. Compare the selected group, the key share retry and the initial entry size after each change.
4. **[TLS path](https://qorienta.com/toolkit#migration-check)** — The first hop has a classical signature. The origin hop has an unknown key exchange. Select X25519MLKEM768 on the second hop and compare the two requirements. Only the exchange requirement is now satisfied. Under the combined policy, select ML-DSA on the first hop to resolve the remaining gap.
5. **[Signatures](https://qorienta.com/toolkit#signature-budget)** — Keep the minimum at category 3 and the limit at 4,096 bytes. Change Base64 to binary to see ML-DSA-65 fit. Add 787 bytes of other fields for an exact fit. Add one more byte to exceed the limit.
6. **Approval policy** — Model three approvals from five nodes. If three nodes are unavailable, only two can respond. Restore availability and set the deadline to 22 seconds. With 18 seconds to quorum and four seconds for the operation, completion coincides with expiry and the request is blocked.
7. **Report** — Review the sorted inventory, byte comparisons, TLS path, eligibility filters and approval outcome. Use **Download JSON** or **Print / Save PDF**. The available print destinations depend on your browser and operating system.

## Interpret the results

**Migration.** Each of up to 20 items represents one cryptographic use. The horizon assumes that a final record is issued at the end of the remaining lifetime and requires protection for the stated retention or verification period.

- **Review first** covers unknown methods and critical or long-horizon uses of RSA, finite-field DH or classical elliptic-curve methods. A horizon equal to the cutoff is included.
- **Plan next** covers other uses of those methods, hybrid arrangements, symmetric key wrapping and declared post-quantum methods in critical roles.
- **Track** covers routine declared post-quantum uses. Implementation evidence still matters.

The cutoff is a planning assumption chosen by the operator. These rules are QORIENTA examples. They do not predict a quantum timeline or establish compliance. Items with the same priority are sorted by descending horizon and then by item number.

**Sizes.** A raw pair is a hypothetical storage container. It excludes serialization, protocol framing, headers and any certificate. The optional certificate check uses only the byte size you supply. It makes no prediction about the size of a future certificate. For Base64 and JSON comparisons, see the [developer tools](https://qorienta.com/developers).

**Approvals.** Available nodes equal the total minus the unavailable count. The model requires enough available approvals and a positive time margin after a single parallel approval interval and the operation. It flags thresholds that allow two disjoint groups or leave no spare nodes. This simplified calculation cannot establish consensus, trust or resilience. Explore a worked session in the [SatoshiQuantum simulator](https://qorienta.com/lab/simulator).

## How a hybrid offer becomes a group selection

The [QORIENTA research summary](https://qorienta.com/research/hybrid-negotiation) explains why a client capability alone cannot tell you which group the peers selected. In this independent teaching example, all three clients below advertise both X25519MLKEM768 and X25519.

| First client shares | Server policy | Selected group | Key share retry | Initial entries |
| --- | --- | --- | --- | ---: |
| X25519 | Use a sent share | X25519 | No | 36 B |
| X25519 | Prefer hybrid, allow a retry | X25519MLKEM768 | Yes | 36 B |
| Both | Prefer hybrid, allow a retry | X25519MLKEM768 | No | 1,256 B |

**Server choices.** *Use a sent share* picks hybrid when both shares arrive. *Prefer hybrid* requests the missing hybrid share if the client advertises support and accepts X25519 otherwise. *Require hybrid* rejects a classical-only client. *Classical only* can also prompt a retry when the first message carries only the hybrid share.

**Counting bytes.** The first ClientHello contains one or two key share entries in this model. Each entry adds a two-byte group identifier and a two-byte length to a 32-byte classical or 1,216-byte hybrid client share. Counts exclude the enclosing list length, extension header, other handshake fields and any retry traffic.

**Scope.** These policies illustrate possible server choices. The model assumes a requested share arrives. It does not run TLS, check authentication, measure network performance or establish how an actual service is configured. The JSON report records the exercise under `negotiation`. A null `selected` indicates incompatible groups.

## Two separate checks on each connection

The [migration check summary](https://qorienta.com/research/migration-check) explains why a single support flag can miss differences between connections. The worksheet models a browser talking to an edge server and the edge opening a second TLS connection to an origin. On each hop, select a fictional negotiated group and the server’s handshake signature. These are separate from the hypothetical offer in the Hybrid TLS exercise.

The **Hybrid exchange only** requirement checks both negotiated groups. The **Hybrid exchange and ML-DSA** requirement also checks both server signatures. A known mismatch takes precedence over unknown evidence, but a hop can have both. The JSON report keeps both lists under `route.hops`. A match applies only to the selected requirement and inputs. The exercise cannot validate a certificate chain, inspect session logs or certify a deployment.

## Which signatures fit?

The [signature budget summary](https://qorienta.com/research/signature-budget) covers the role of encoding. The worksheet compares three ML-DSA and six SLH-DSA size profiles. SHA2 and SHAKE versions of each SLH-DSA profile share a length. The JSON option counts a single compact UTF-8 object with one `value` field holding padded Base64. Other fields count separately as final encoded bytes.

The report records the selected format and the complete comparison under `signature`. Eligibility requires both a byte fit and a category at or above the chosen minimum. A fit does not predict signing speed or application support. A size limit alone is insufficient grounds for reducing a security requirement.

## References

- [NIST FIPS 203, Table 3, raw ML-KEM sizes](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=48)
- [NIST FIPS 204, ML-DSA signatures](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205, SLH-DSA signatures](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST IR 8547, transition to post-quantum standards](https://csrc.nist.gov/pubs/ir/8547/final)
- [RFC 4648 §4, Base64 encoding](https://www.rfc-editor.org/rfc/rfc4648.html#section-4)
- [NIST NCCoE migration FAQ](https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/FAQ/)
- [RFC 9846 §4.3.8, TLS 1.3 key shares and retry rules](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.3.8)
- [RFC 10024 §4.1, hybrid client share lengths](https://www.rfc-editor.org/rfc/rfc10024.html#section-4.1)

## Tests

With Node.js 22 or 24, run `node --test` from this directory. The tests use the built-in test runner, synthetic examples and local source files. They cover all 162 path and policy combinations, signature encoding lengths, category and byte boundaries, and compatibility with reports created from the earlier input format. Assessment tests also check all 81 combinations per phase, report privacy, ordering and reset behavior.

## License

See [LICENSE](./LICENSE) for terms.
