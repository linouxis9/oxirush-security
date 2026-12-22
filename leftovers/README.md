# What stays in memory after an operation

This program calls each public operation that computes with a key, on x86-64 Linux. It
then looks for the key, and for values computed from it, on the stack, in the registers
and in the heap that the operation frees.

It fails if a public function of the crate has no case and is not in its list
of functions without a key (`WITHOUT_A_KEY` in `src/cases.rs`). The conversion of a key
into another type also needs a case.

## Run

```sh
cargo run --release
```

```text
processor: AMD Ryzen 7 5800X3D 8-Core Processor, with AES, VAES, AVX2, SHA, without AVX-512F
the aes crate runs on the AES instructions, a block after the other
oxirush-security runs: Vector256 (vector and AES instructions of 128 bits, eight generators side by side in a batch on AVX2)
operation                                                                    form  depth  cleared  areas
nea_cipher 128-EEA2, 64 octets                                        vector code    576     2304      1   nothing left (12 without the clearing)
CipheringContext::cipher 128-EEA2, 64 octets                          vector code    176     1792      1   nothing left (6 without the clearing)
batch::mac of 128-EIA2, 16 x 61 octets, from contexts                 vector code   7944    18432      1   nothing left
nas_5gs::derive_kamf                                                  vector code   1048     4096      1   nothing left (4 without the clearing)
deconceal, Profile B                                                  vector code   4496    12288      1   nothing left (1 without the clearing)
...
3206 leftovers are seen when nothing is cleared after an operation
the deepest work for each number of octets that is cleared:
    1536    216  14 %   Zuc::next_word, scalar code
    1792    368  20 %   CipheringContext::cipher 128-EEA2, 1500 octets, vector code
    2304   1049  45 %   Milenage::answer_challenge, accepted, vector code
    4096   1368  33 %   eap_aka_prime::Keys::derive, vector code
    8192   2216  27 %   IntegrityContext::new 128-EIA2, vector code
   12288   4496  36 %   deconceal, Profile B, vector code
   18432   7944  43 %   batch::mac of 128-EIA2, 16 x 61 octets, from contexts, vector code
what stays when a program moves a key:
let response = check_autn(..)?                                 the second half of CK on the stack, IK on the stack, RES on the stack
let result = check_autn(..); match &result                     nothing
keys.push(key), of a vector that grows                         KNASint in freed heap, KNASint in ymm1
wiped(|| check_autn(..).map(Box::new))                         nothing
...
```

| Column | Meaning |
|--------|---------|
| form | The code that ran: vectors of 256 bits, vectors of 128 bits, or no vectors |
| depth | The octets of stack that the work used |
| cleared | The octets of stack that the crate clears after the work |
| areas | How many areas were cleared |
| in brackets | The secrets that are found when the clearing is turned off. This shows that the search works |

## When it fails

- A key, a round key, a generator state, keystream or an HMAC value is on the stack, in a
  register or in freed heap.
- A cleared area or a vector register is not zero.
- The work used more than three quarters of what is cleared.
- A key that a program reads by reference, or moves inside `wiped`, leaves a copy.

An optimized build must also not leave a returned value on the stack. An unoptimized build
does, for example for a word of `Snow3G::next_word`.

The other lines of the last part show what your own moves can leave. They depend on the
compiler, and fail nothing. The crate cannot clear these copies.

## Depths

The crate clears a fixed number of octets, at least twice the deepest use that was
measured:

| Work | Cleared | Deepest on x86-64 | Deepest on emulated AArch64 |
|------|--------:|------------------:|----------------------------:|
| AES on its instructions, one message with a keyed context | 1792 | 864 | 688 |
| AES on its instructions, from a key, and MILENAGE on them | 2304 | 1081 | 1088 |
| One message of SNOW 3G or ZUC, a new generator | 4096 | 1872 | 1928 |
| A derivation | 4096 | 1700 | 1336 |
| What goes through the `aes` crate: AES without its instructions, a new keyed context, the messages of a batch one after the other, MILENAGE without the AES instructions | 8192 on x86, 6144 elsewhere | 2992, and 3968 by the frames of the code for AVX-512F | 1760 |
| Words of a generator, a comparison, a key that becomes another type | 1536 | 736 | 400 |
| SUCI | 12288 | 5761 | not in the program |
| Several messages side by side, the MILENAGE of several subscribers side by side | 18432 | 8000 | 8304 |

The x86-64 figures are the largest of 29 builds with several optimization settings. The
processors were an AMD Ryzen 7 5700G and an AMD Ryzen 7 5800X3D, and the compilers Rust
1.88, 1.98, 1.99 and 1.100. For the MILENAGE operations, the figures include six CI
builds. The AArch64 figures come from [`emulated-aarch64/`](../emulated-aarch64/README.md).

The 3,968 octets of the `aes` crate were computed from its AVX-512F code in the binary,
not measured.

A build with debug assertions clears 49,152 octets. The deepest use there was 22,088.

## Processors

The depth depends on the instructions of the processor, because some code chooses at run
time:

| Code | Choices | How each one is tested |
|------|---------|------------------------|
| This crate | 256-bit vectors, 128-bit vectors, none | Each operation runs in all three |
| `sha2` | With or without SHA instructions | A build with `sha2_backend="soft"` |
| `aes` | Without AES, with AES, with AVX-512F | A build with `aes_backend="soft"`. AVX-512F only on CI machines that have it |

## What it does not show

- Other targets, compilers and settings. The depths are measured, not proven.
- ZMM16 to ZMM31 and the mask registers. The vector code of the crate does not use them.
- A secret in a form that the program does not know, in a general register.
- A block of the heap that is not freed.

CI runs the program in six builds, for each change and each week. It is not published.
