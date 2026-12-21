# The AArch64 code on an emulated processor

This tests the AArch64 vector code without an AArch64 machine, with
[Unicorn](https://www.unicorn-engine.org).

## Run

```sh
rustup target add aarch64-unknown-none
./run.sh
```

The build of Unicorn needs cmake, a C compiler and libclang.

## Values

Each case runs three times: in the vector code and in the scalar code of the emulated
processor, and in the code of your own processor. The results must be the same.

| Case | Code |
|------|------|
| 3GPP test data | The six algorithms and MILENAGE |
| Keystream of 200 keys | SNOW 3G and ZUC |
| Ciphering and MAC at 170 lengths, in octets and in bits | The six algorithms, from a key and with a context |
| Batches of 1 to 9 messages | Generators and MAC chains side by side |
| 100 subscribers, and batches of 1 to 9 | MILENAGE |

## Leftovers

The program then checks what 26 operations leave on the stack and in the registers X0 to
X17 and V0 to V31, as [`leftovers/`](../leftovers/README.md) does on x86-64:

```text
operation                                                          form  depth  cleared  areas
nas_cipher 128-NEA2, 64 octets                              vector code   1088     2304      1   nothing left (8 without the clearing)
batch::mac of 128-EIA2, 8 x 300 octets, from contexts       vector code   8304    18432      1   nothing left
```

SUCI is not checked, because it needs an allocator.

CI also runs the tests of the crate on a real AArch64 machine. This program is not
published. Unicorn is under the GNU GPL, version 2.
