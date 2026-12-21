# Benchmarks

The time of one call. Measured on 2026-11-15 at 39b3491 on one core of an Intel Xeon E5-2680
v4 (2.4 GHz, a KVM guest) with Linux 7.0 and Rust 1.100.0. Each figure is the median of ten
runs, unless a section says otherwise.

## Run

```sh
cargo bench --bench algorithms                # one message
cargo bench --bench algorithms -- 128-EEA2    # one algorithm
cargo bench --bench batch -- 16x64            # 16 messages of 64 octets
cargo bench --bench milenage                  # MILENAGE
cargo bench --bench version_0_2               # version 0.2.0 of this crate

# Profile one benchmark for ten seconds
cargo bench --bench algorithms -- --profile-time 10 cipher/128-EEA1/1500
go tool pprof -top target/criterion/cipher/128-EEA1/1500/profile/profile.pb
```

With `PROFILE=flamegraph`, the profile is `flamegraph.svg` in the same directory.

## One message

| | 64 octets | 1,500 octets | scalar code, 64 | scalar code, 1,500 | 0.2.0, 64 | 0.2.0, 1,500 |
|---|---|---|---|---|---|---|
| 128-EEA1, 128-NEA1 (SNOW 3G) | 0.81 µs | 5.3 µs | 3.6 µs | 28.9 µs | 1.0 µs | 9.7 µs |
| 128-EEA2, 128-NEA2 (AES-CTR) | 0.18 µs | 0.66 µs | 0.45 µs | 1.3 µs | 0.28 µs | 4.3 µs |
| 128-EEA3, 128-NEA3 (ZUC) | 0.89 µs | 6.1 µs | 2.6 µs | 20.3 µs | 1.0 µs | 9.8 µs |
| 128-EIA1, 128-NIA1 (SNOW 3G) | 0.70 µs | 0.88 µs | 3.1 µs | 7.8 µs | 1.4 µs | 15.1 µs |
| 128-EIA2, 128-NIA2 (AES-CMAC) | 0.34 µs | 2.6 µs | 0.52 µs | 3.2 µs | 0.40 µs | 3.6 µs |
| 128-EIA3, 128-NIA3 (ZUC) | 0.97 µs | 6.6 µs | 2.9 µs | 24.7 µs | 2.0 µs | 70.2 µs |

"Scalar code" is what a processor without the vector instructions of this crate runs. The
`aes` crate still finds the AES instructions here. Measure it with:

```sh
RUSTFLAGS="--cfg oxirush_security_hooks" FORM=scalar cargo bench --bench algorithms
```

Other operations:

| Operation | Time |
|-----------|-----:|
| A key derivation | 1.7 µs |
| Conceal a SUCI, Profile A | 100 µs |
| Conceal a SUCI, Profile B | 682 µs |
| Read a SUCI, Profile A | 76 µs |
| Read a SUCI, Profile B | 356 µs |

## With a context

A context keeps what AES computes from the key. In nanoseconds:

| | 64 octets, from a key | 64 octets, with a context | 1,500 octets, from a key | 1,500 octets, with a context |
|---|---|---|---|---|
| 128-EEA2 | 184 | 132 | 661 | 604 |
| 128-EIA2 | 341 | 250 | 2,602 | 2,510 |

SNOW 3G and ZUC compute nothing ahead, so a context saves no time.

## The clearing of the stack and the registers

Each call clears what it used. This costs about 0.1 µs, whatever the length of the message.
A batch pays 0.1 to 0.4 µs for each algorithm in it. For 64 octets, in nanoseconds:

| | Without | With |
|---|---|---|
| 128-EEA2 with a keyed context | 38.6 | 132 |
| 128-EEA2 from a key | 87.9 | 184 |
| 128-EIA2 with a keyed context | 162 | 250 |
| 128-EIA2 from a key | 235 | 341 |
| 128-EEA1 | 700 | 808 |
| 128-EEA3 | 787 | 890 |
| 128-EIA1 | 581 | 704 |
| 128-EIA3 | 856 | 968 |

For 16 messages of 64 octets in one batch, in nanoseconds:

| | Without | With |
|---|---|---|
| 128-EEA1 | 4,497 | 4,791 |
| 128-EEA2 from keys | 1,497 | 1,598 |
| 128-EEA2 with keyed contexts | 722 | 807 |
| 128-EEA3 | 4,500 | 4,794 |
| 128-EIA1 | 4,895 | 5,250 |
| 128-EIA2 from keys | 1,951 | 2,237 |
| 128-EIA2 with keyed contexts | 1,476 | 1,820 |
| 128-EIA3 | 5,636 | 5,919 |

A key derivation takes 1.6 µs without the clearing and 1.7 µs with it. To measure without
the clearing:

```sh
RUSTFLAGS="--cfg oxirush_security_unwiped" cargo bench --bench algorithms
```

## Batches

"One by one" is a call for each message, and "a batch" is one call for all. Each message has
its own key. The time is for all the messages.

64 octets:

| | 4, one by one | 4, a batch | 8, one by one | 8, a batch | 16, one by one | 16, a batch |
|---|---|---|---|---|---|---|
| 128-EEA1 | 3.2 µs | 2.0 µs | 6.4 µs | 2.7 µs | 12.8 µs | 4.8 µs |
| 128-EEA2 | 0.74 µs | 0.48 µs | 1.5 µs | 0.85 µs | 3.0 µs | 1.6 µs |
| 128-EEA3 | 3.5 µs | 1.9 µs | 7.0 µs | 2.7 µs | 14.1 µs | 4.8 µs |
| 128-EIA1 | 2.8 µs | 1.9 µs | 5.6 µs | 2.9 µs | 11.2 µs | 5.2 µs |
| 128-EIA2 | 1.4 µs | 0.82 µs | 2.7 µs | 1.2 µs | 5.5 µs | 2.2 µs |
| 128-EIA3 | 3.9 µs | 2.1 µs | 7.7 µs | 3.2 µs | 15.5 µs | 5.9 µs |

1,500 octets:

| | 4, one by one | 4, a batch | 8, one by one | 8, a batch | 16, one by one | 16, a batch |
|---|---|---|---|---|---|---|
| 128-EEA1 | 21.0 µs | 12.4 µs | 42.1 µs | 15.0 µs | 83.9 µs | 29.3 µs |
| 128-EEA2 | 2.6 µs | 2.4 µs | 5.3 µs | 4.6 µs | 10.5 µs | 9.2 µs |
| 128-EEA3 | 24.5 µs | 11.4 µs | 48.8 µs | 15.8 µs | 97.9 µs | 30.6 µs |
| 128-EIA1 | 3.5 µs | 2.7 µs | 7.0 µs | 4.4 µs | 14.0 µs | 8.2 µs |
| 128-EIA2 | 10.4 µs | 3.2 µs | 20.9 µs | 4.7 µs | 41.8 µs | 9.3 µs |
| 128-EIA3 | 26.4 µs | 13.3 µs | 52.9 µs | 20.3 µs | 105.7 µs | 39.8 µs |

SNOW 3G, ZUC and 128-EIA2 run several messages side by side. 128-EEA2 does not: its batch
only saves the clearing.

## MILENAGE

One subscriber, in nanoseconds:

| | This crate | Without the clearing | `milenage` 0.1.6 | This crate, `aes` crate | This crate, bitsliced AES | `milenage` 0.1.6, bitsliced AES |
|---|---:|---:|---:|---:|---:|---:|
| OPc from OP | 203 | 121 | 117 | 403 | 1,348 | 1,085 |
| f1 | 245 | 130 | 210 | 457 | 2,012 | 2,127 |
| f2345 | 282 | 195 | 456 | 502 | 2,062 | 4,330 |
| An authentication vector | 288 | 203 | 663 | 519 | 2,088 | 6,399 |
| The check of an AUTN | 340 | 253 |  | 569 | 2,755 |  |
| An AUTS | 258 | 171 | 416 | 479 | 2,036 | 4,274 |
| The reading of an AUTS | 299 | 221 |  | 516 | 2,677 |  |

- The first three columns use the AES instructions.
- "`aes` crate" is what a processor without the vector instructions of this crate runs. The
  `aes` crate still finds the AES instructions here.
- "Bitsliced AES" is what a processor without AES instructions runs.
- The `milenage` crate has no function for a vector or an AUTS. The benchmark builds them
  from its other functions.

The `milenage` crate is faster for OPc and f1, because it does not clear the stack and the
registers.

Many subscribers, in microseconds for all of them:

| | 1 | 4 | 8 | 64 | 1,024 |
|---|---:|---:|---:|---:|---:|
| Vectors, a call for each | 0.268 | 1.08 | 2.14 | 17.0 | 276 |
| Vectors, one batch | 0.581 | 0.844 | 1.34 | 8.94 | 144 |
| Checks of an AUTN, a call for each | 0.327 | 1.30 | 2.58 | 20.7 | 333 |
| Checks of an AUTN, one batch | 0.602 | 0.936 | 1.53 | 10.4 | 166 |

A batch is slower for one subscriber and faster from four.

## Other implementations

The same inputs for each, one call for each operation, with Go 1.27.4 and GCC 15.2. "About
the same" means that the medians are within 10 % or that the ranges overlap.

| Operation | Implementation | ns | Lowest and highest | Cycles | Instructions | Allocations | Octets allocated | Peak memory | Against this crate |
|---|---|---|---|---|---|---|---|---|---|
| MILENAGE, an authentication vector | oxirush-security | 294.4 | 292.3 to 333.1 | 846 | 1,012 | 0 | 0 | 2.5 MiB | |
| | milenage 0.3.1 | 1,294 | 1,287 to 1,356 | 3,691 | 4,833 | 0 | 0 | 2.5 MiB | 4.4× slower |
| | milenage 0.1.6 | 592.1 | 581.9 to 665.4 | 1,689 | 2,988 | 0 | 0 | 2.5 MiB | 2.0× slower |
| | Open5GS v2.8.0 | 730.9 | 728 to 771.5 | 2,096 | 6,115 | 0 | 0 | 1.9 MiB | 2.5× slower |
| | free5GC util v1.3.2 | 1,311 | 1,298 to 1,410 | 3,644 | 8,666 | 19 | 1,248 | 7.1 MiB | 4.5× slower |
| 128-NEA1 (SNOW 3G), 1,500 octets | oxirush-security | 5,390 | 5,345 to 5,457 | 15,365 | 32,967 | 0 | 0 | 2.5 MiB | |
| | cryptography-rs 0.8.0, Snow3g | 6,605 | 6,552 to 6,826 | 18,922 | 65,347 | 0 | 0 | 2.5 MiB | 1.2× slower |
| | cryptography-rs 0.8.0, Snow3gCt | 99,892 | 99,112 to 103,296 | 285,560 | 908,615 | 0 | 0 | 2.5 MiB | 19× slower |
| | Open5GS v2.8.0 | 4,855 | 4,840 to 5,013 | 13,932 | 42,136 | 0 | 0 | 1.9 MiB | about the same |
| | free5GC nas v1.2.3 | 1,085,151 | 1,073,897 to 1,122,608 | 3,078,550 | 5,358,262 | 3 | 3,152 | 3.1 MiB | 200× slower |
| 128-NEA2 (AES-CTR), 1,500 octets | oxirush-security | 659.6 | 652 to 680.1 | 1,900 | 2,437 | 0 | 0 | 2.5 MiB | |
| | aes 0.8.4, ctr 0.9.2 | 635.7 | 625.4 to 670.5 | 1,829 | 2,991 | 0 | 0 | 2.5 MiB | about the same |
| | Open5GS v2.8.0 | 7,207 | 7,180 to 7,433 | 20,620 | 69,722 | 0 | 0 | 1.9 MiB | 11× slower |
| | free5GC nas v1.2.3 | 1,254 | 1,234 to 1,274 | 3,432 | 6,446 | 4 | 2,576 | 7.1 MiB | 1.9× slower |
| 128-NEA3 (ZUC), 1,500 octets | oxirush-security | 6,072 | 6,016 to 6,796 | 17,570 | 50,744 | 0 | 0 | 2.5 MiB | |
| | zuc 0.4.1 | 5,654 | 5,532 to 5,702 | 15,968 | 55,064 | 0 | 0 | 2.5 MiB | about the same |
| | cryptography-rs 0.8.0, Zuc128 | 5,590 | 5,547 to 5,675 | 16,000 | 59,126 | 0 | 0 | 2.5 MiB | about the same |
| | cryptography-rs 0.8.0, Zuc128Ct | 94,937 | 94,706 to 95,591 | 273,402 | 852,167 | 0 | 0 | 2.5 MiB | 16× slower |
| | Open5GS v2.8.0 | 13,477 | 13,442 to 13,650 | 38,680 | 126,029 | 1 | 1,596 | 1.9 MiB | 2.2× slower |
| | free5GC nas v1.2.3 | 21,753 | 21,699 to 22,183 | 61,409 | 203,253 | 2 | 3,072 | 7.1 MiB | 3.6× slower |
| 128-NIA1 (SNOW 3G), 1,500 octets | oxirush-security | 876.2 | 868.6 to 895.6 | 2,508 | 4,950 | 0 | 0 | 2.5 MiB | |
| | Open5GS v2.8.0 | 1,032,588 | 1,027,753 to 1,037,478 | 2,963,547 | 5,514,519 | 0 | 0 | 1.9 MiB | 1,200× slower |
| | free5GC nas v1.2.3 | 937,362 | 935,783 to 1,096,312 | 2,676,038 | 4,688,215 | 3 | 108 | 2.7 MiB | 1,100× slower |
| 128-NIA2 (AES-CMAC), 1,500 octets | oxirush-security | 2,618 | 2,613 to 2,652 | 7,502 | 2,706 | 0 | 0 | 2.5 MiB | |
| | aes 0.8.4, cmac 0.7.2 | 2,544 | 2,532 to 2,573 | 7,268 | 2,634 | 0 | 0 | 2.5 MiB | about the same |
| | Open5GS v2.8.0 | 6,716 | 6,688 to 6,760 | 19,271 | 60,224 | 0 | 0 | 1.9 MiB | 2.6× slower |
| | free5GC nas v1.2.3 | 4,280 | 4,255 to 4,447 | 11,998 | 21,032 | 8 | 2,240 | 7.1 MiB | 1.6× slower |
| 128-NIA3 (ZUC), 1,500 octets | oxirush-security | 6,470 | 6,440 to 6,579 | 18,467 | 55,212 | 0 | 0 | 2.5 MiB | |
| | zuc 0.4.1 | 10,861 | 10,673 to 11,269 | 31,132 | 114,561 | 0 | 0 | 2.5 MiB | 1.7× slower |
| | Open5GS v2.8.0 | 61,797 | 60,919 to 69,105 | 177,022 | 443,082 | 1 | 1,604 | 1.9 MiB | 9.6× slower |
| | free5GC nas v1.2.3 | 59,181 | 58,995 to 60,591 | 167,991 | 602,373 | 2 | 1,540 | 6.9 MiB | 9.2× slower |

- "Cycles" and "Instructions" are for one operation. "Peak memory" is for the whole program.
- The `Ct` types of cryptography-rs read no table at a secret index, like this crate. The
  other types of cryptography-rs do.
- Open5GS is called through `ogs_nas_encrypt` and `ogs_nas_mac_calculate`, as its AMF does.

To run it on core 3:

```sh
benches/compare/compare.sh 3
```

The script downloads and builds the other implementations. `ROUNDS` sets the number of rounds
(10 by default). If `perf` needs root, set `PERF="sudo -n perf"`.
