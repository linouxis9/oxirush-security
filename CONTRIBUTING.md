# Contributing to oxirush-security

## Tests

```sh
cargo test --all-features
python3 -I tests/five_g_aka_chain.py
python3 -I tests/interworking_keys.py
```

The two Python programs compute the 5G AKA keys, and the keys of a move between 4G and 5G,
a second time. They fail if the crate has other values.

The repository has three more test programs:

| Directory | What it checks |
|-----------|----------------|
| [`differential/`](differential/README.md) | MILENAGE gives the same values as three other implementations |
| [`leftovers/`](leftovers/README.md) | No key stays on the stack, in a register or in freed heap after a call, on x86-64 |
| [`emulated-aarch64/`](emulated-aarch64/README.md) | The AArch64 code gives the right values and leaves no key |

Before a push, also run `leftovers/` on x86-64 Linux:

```sh
(cd leftovers && cargo run --release)
```

It fails if a key stays in memory, and if a new public function has no case.

## Examples

`examples/` has five programs. For example:

```sh
cargo run --example suci_conceal --features suci
```

## Fuzzing

```sh
cargo +nightly fuzz run algorithms -- -max_total_time=60
```

This needs [cargo-fuzz](https://crates.io/crates/cargo-fuzz). `cargo +nightly fuzz list`
prints the six targets.

## Benchmarks

See [`benches/README.md`](benches/README.md).

## Pull requests

- Add a test for what you change.
- Sign off your commits with `git commit -s`. This means that you agree to the
  [Developer Certificate of Origin](https://developercertificate.org/).
- Report a vulnerability in private. See [SECURITY.md](SECURITY.md).
