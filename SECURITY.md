# Security policy

## Report a vulnerability

Do not open a public issue. On the
[Security tab](https://github.com/linouxis9/oxirush-security/security) of this repository,
choose **Report a vulnerability**. Include:

- the version or the commit, the features, the Rust version and the target;
- the function and the input, if possible as a short program;
- what happens, and what you expected;
- the clause of the specification, if there is one.

You get the answer in the report. A fix is released as a new version with an advisory,
which credits you unless you ask otherwise. There is no bug bounty.

## Supported versions

Only the latest release gets fixes.

## What was checked

The crate has not had a security audit.

| Subject | What was checked |
|---------|------------------|
| Memory | [`leftovers/`](leftovers/README.md) looks for keys on the stack, in the registers and in freed heap after each operation, on x86-64 |
| Timing | The conditional jumps of the NAS algorithms, of MILENAGE and of their batches were read, in one release build for x86-64 (Rust 1.98.1). None depends on a secret. No timing was measured |

These points on timing are open:

- The key derivations and SUCI were not read. They use the crates `sha2`, `x25519-dalek`
  and `p256`.
- The code without vector instructions shifts and multiplies secret values. This takes
  constant time on current x86-64 and AArch64 processors, but maybe not on a small one.
- Another compiler or another target can add a jump that the read build did not have.

Reports about these points are welcome.
