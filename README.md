# QORIENTA Quantum Security Toolkit

A local worksheet for exploring post-quantum migration priorities, ML-KEM storage limits and time-bound approval rules with synthetic examples.

[Open the toolkit on QORIENTA](https://qorienta.com/toolkit)

## Run offline

Download the repository as a ZIP, extract it and open **index.html** in a modern browser with JavaScript enabled. Keep the files in the same directory. The three exercises and the report work without an account, network connection, package installation or web server.

Use invented metadata only. The worksheet accepts fixed choices and numbers. It does not inspect infrastructure, receive keys, parse certificates, upload files or save changes between visits. Following a reference link opens its public destination in a new tab. Keep the report local if that is your intent and choose a local destination in the print dialog.

## Try the examples

1. **Migration** — Select the example digital signature entry. Its two remaining years and one year of verification add up to a three-year horizon. Change the review cutoff from five years to three to see why it moves from *Plan next* to *Review first*.
2. **ML-KEM sizes** — ML-KEM-768 uses a 1,184-byte encapsulation key and 1,088-byte ciphertext. The two raw fields occupy 2,272 bytes together. Set the pair budget to 2,272 to see an exact fit. Optionally compare the size of a synthetic certificate with its own separate limit.
3. **Approval policy** — Model three approvals from five nodes. If three nodes are unavailable, only two can respond. Restore availability and set the deadline to 22 seconds. With 18 seconds to quorum and four seconds for the operation, completion coincides with expiry and the request is blocked.
4. **Report** — Review the sorted inventory, byte comparisons, assumptions and policy outcome. Use **Download JSON** or **Print / Save PDF**. The available print destinations depend on your browser and operating system.

## Interpret the results

**Migration.** Each of up to 20 items represents one cryptographic use. The horizon assumes that a final record is issued at the end of the remaining lifetime and requires protection for the stated retention or verification period.

- **Review first** covers unknown methods and critical or long-horizon uses of RSA, finite-field DH or classical elliptic-curve methods. A horizon equal to the cutoff is included.
- **Plan next** covers other uses of those methods, hybrid arrangements, symmetric key wrapping and declared post-quantum methods in critical roles.
- **Track** covers routine declared post-quantum uses. Implementation evidence still matters.

The cutoff is a planning assumption chosen by the operator. These rules are QORIENTA examples. They do not predict a quantum timeline or establish compliance. Items with the same priority are sorted by descending horizon and then by item number.

**Sizes.** A raw pair is a hypothetical storage container. It excludes serialization, protocol framing, headers and any certificate. The optional certificate check uses only the byte size you supply. It makes no prediction about the size of a future certificate. For Base64 and JSON comparisons, see the [developer tools](https://qorienta.com/developers).

**Approvals.** Available nodes equal the total minus the unavailable count. The model requires enough available approvals and a positive time margin after a single parallel approval interval and the operation. It flags thresholds that allow two disjoint groups or leave no spare nodes. This simplified calculation cannot establish consensus, trust or resilience. Explore a worked session in the [SatoshiQuantum simulator](https://qorienta.com/lab/simulator).

## References

- [NIST FIPS 203, Table 3, raw ML-KEM sizes](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=48)
- [NIST FIPS 204, ML-DSA signatures](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST NCCoE migration FAQ](https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/FAQ/)

## Tests

With Node.js 22 or 24, run `node --test` from this directory. The tests use the built-in test runner, synthetic examples and local source files.

## License

See [LICENSE](./LICENSE) for terms.
