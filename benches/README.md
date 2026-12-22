# Benchmarks

The time of one call. Measured with 0.6.0 (6008255) on 2026-12-22, on one core of an Intel
Xeon E5-2680 v4 (2.4 GHz, a KVM guest) with Linux 7.0 and Rust 1.100.1. Each figure is the
median of five runs, unless a section says otherwise.

## Run

```sh
cargo bench --bench algorithms                # one message
cargo bench --bench algorithms -- 128-EEA2    # one algorithm
cargo bench --bench batch -- 16x64            # 16 messages of 64 octets
cargo bench --bench milenage                  # MILENAGE

# Profile one benchmark for ten seconds
cargo bench --bench algorithms -- --profile-time 10 cipher/128-EEA1/1500
go tool pprof -top target/criterion/cipher/128-EEA1/1500/profile/profile.pb
```

With `PROFILE=flamegraph`, the profile is `flamegraph.svg` in the same directory.

## One message

| | 64 octets | 1,500 octets | scalar code, 64 | scalar code, 1,500 |
|---|---|---|---|---|
| 128-EEA1, 128-NEA1 (SNOW 3G) | 0.74 µs | 5.2 µs | 3.6 µs | 29.1 µs |
| 128-EEA2, 128-NEA2 (AES-CTR) | 0.12 µs | 0.59 µs | 0.23 µs | 1.0 µs |
| 128-EEA3, 128-NEA3 (ZUC) | 0.83 µs | 6.0 µs | 2.5 µs | 20.6 µs |
| 128-EIA1, 128-NIA1 (SNOW 3G) | 0.64 µs | 0.82 µs | 3.0 µs | 7.7 µs |
| 128-EIA2, 128-NIA2 (AES-CMAC) | 0.27 µs | 2.5 µs | 0.34 µs | 3.0 µs |
| 128-EIA3, 128-NIA3 (ZUC) | 0.91 µs | 6.5 µs | 2.8 µs | 24.7 µs |

"Scalar code" is what a processor without the vector instructions of this crate runs. The
`aes` crate still finds the AES instructions here. Measure it with:

```sh
RUSTFLAGS="--cfg oxirush_security_hooks" FORM=scalar cargo bench --bench algorithms
```

Other operations:

| Operation | Time |
|-----------|-----:|
| A key derivation | 1.7 µs |
| Conceal a SUCI, Profile A | 98 µs |
| Conceal a SUCI, Profile B | 657 µs |
| Read a SUCI, Profile A | 74 µs |
| Read a SUCI, Profile B | 347 µs |

## With a context

A context keeps what AES computes from the key. In nanoseconds:

| | 64 octets, from a key | 64 octets, with a context | 1,500 octets, from a key | 1,500 octets, with a context |
|---|---|---|---|---|
| 128-EEA2 | 118 | 67.8 | 585 | 545 |
| 128-EIA2 | 269 | 183 | 2,529 | 2,452 |

SNOW 3G and ZUC compute nothing ahead, so a context saves no time.

## The clearing of the stack and the registers

Each call clears what it used. This costs 20 to 70 ns, whatever the length of the message. A
batch pays up to 0.3 µs for each algorithm in it. For 64 octets, in nanoseconds:

| | Without | With |
|---|---|---|
| 128-EEA2 with a keyed context | 38.1 | 67.8 |
| 128-EEA2 from a key | 89.9 | 118 |
| 128-EIA2 with a keyed context | 162 | 183 |
| 128-EIA2 from a key | 235 | 269 |
| 128-EEA1 | 686 | 742 |
| 128-EEA3 | 778 | 832 |
| 128-EIA1 | 583 | 639 |
| 128-EIA3 | 854 | 913 |

For 16 messages of 64 octets in one batch, in nanoseconds:

| | Without | With |
|---|---|---|
| 128-EEA1 | 4,469 | 4,684 |
| 128-EEA2 from keys | 1,507 | 1,515 |
| 128-EEA2 with keyed contexts | 718 | 742 |
| 128-EEA3 | 4,608 | 4,798 |
| 128-EIA1 | 4,935 | 5,151 |
| 128-EIA2 from keys | 1,954 | 2,157 |
| 128-EIA2 with keyed contexts | 1,474 | 1,735 |
| 128-EIA3 | 5,639 | 5,621 |

The differences for 128-EEA2 from keys, 128-EEA3 and 128-EIA3 are within the noise.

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
| 128-EEA1 | 3.0 µs | 1.9 µs | 6.0 µs | 2.6 µs | 11.8 µs | 4.7 µs |
| 128-EEA2 | 0.47 µs | 0.40 µs | 0.95 µs | 0.78 µs | 1.9 µs | 1.5 µs |
| 128-EEA3 | 3.4 µs | 1.8 µs | 6.7 µs | 2.7 µs | 13.3 µs | 4.8 µs |
| 128-EIA1 | 2.5 µs | 1.9 µs | 5.1 µs | 2.8 µs | 10.2 µs | 5.2 µs |
| 128-EIA2 | 1.1 µs | 0.76 µs | 2.1 µs | 1.2 µs | 4.3 µs | 2.2 µs |
| 128-EIA3 | 3.7 µs | 2.0 µs | 7.3 µs | 3.1 µs | 14.6 µs | 5.6 µs |

1,500 octets:

| | 4, one by one | 4, a batch | 8, one by one | 8, a batch | 16, one by one | 16, a batch |
|---|---|---|---|---|---|---|
| 128-EEA1 | 20.9 µs | 12.4 µs | 41.7 µs | 14.9 µs | 82.6 µs | 29.1 µs |
| 128-EEA2 | 2.3 µs | 2.3 µs | 4.7 µs | 4.5 µs | 9.4 µs | 9.1 µs |
| 128-EEA3 | 24.5 µs | 11.3 µs | 48.3 µs | 15.9 µs | 96.9 µs | 31.1 µs |
| 128-EIA1 | 3.3 µs | 2.6 µs | 6.5 µs | 4.4 µs | 13.0 µs | 8.1 µs |
| 128-EIA2 | 10.1 µs | 3.1 µs | 20.2 µs | 4.6 µs | 40.5 µs | 8.9 µs |
| 128-EIA3 | 26.2 µs | 13.2 µs | 52.4 µs | 20.0 µs | 104.8 µs | 37.7 µs |

SNOW 3G, ZUC and 128-EIA2 run several messages side by side. 128-EEA2 does not: its batch
only saves the clearing.

## MILENAGE

One subscriber, in nanoseconds:

| | This crate | Without the clearing | `milenage` 0.3.1 | This crate, `aes` crate | This crate, bitsliced AES | `milenage` 0.3.1, bitsliced AES |
|---|---:|---:|---:|---:|---:|---:|
| OPc from OP | 151 | 123 | 89.9 | 230 | 1,316 | 863 |
| f1 | 213 | 128 | 163 | 307 | 2,011 | 1,708 |
| f2345 | 249 | 198 | 348 | 360 | 2,057 | 3,469 |
| An authentication vector | 240 | 186 | 513 | 368 | 2,083 | 5,196 |
| The check of an AUTN | 295 | 242 |  | 417 | 2,726 |  |
| An AUTS | 226 | 175 | 321 | 329 | 2,032 | 3,416 |
| The reading of an AUTS | 254 | 204 |  | 361 | 2,658 |  |

- The first three columns use the AES instructions.
- "`aes` crate" is what a processor without the vector instructions of this crate runs. The
  `aes` crate still finds the AES instructions here.
- "Bitsliced AES" is what a processor without AES instructions runs.
- The `milenage` crate has no function for a vector or an AUTS. The benchmark builds them
  from its other functions.

The `milenage` crate is faster for OPc and f1. It does not clear the stack and the registers.
Without the clearing, this crate is faster for f1, but not for OPc.

The benchmark makes the `Milenage` of the subscriber in each call. That clears too, so all
rows but the first pay for two clearings, 50 to 85 ns together. A program that keeps the
`Milenage` pays for one, as in the next table.

Many subscribers, in microseconds for all of them:

| | 1 | 4 | 8 | 64 | 1,024 |
|---|---:|---:|---:|---:|---:|
| Vectors, a call for each | 0.201 | 0.806 | 1.61 | 12.9 | 209 |
| Vectors, one batch | 0.522 | 0.778 | 1.28 | 8.92 | 144 |
| Checks of an AUTN, a call for each | 0.256 | 1.02 | 2.05 | 16.4 | 266 |
| Checks of an AUTN, one batch | 0.552 | 0.887 | 1.47 | 10.4 | 165 |

A batch is slower for one subscriber and a little faster for four. From 64, vectors take 0.7
times as long as one by one, and checks 0.6 times.

## Other implementations

The same inputs for each, one call for each operation, with Go 1.27.5 and GCC 15.2. Each
figure is the median of ten runs. "About the same" means that the medians are within 10 %.

| Operation | Implementation | ns | Lowest and highest | Cycles | Instructions | Allocations | Octets allocated | Peak memory | Against this crate |
|---|---|---|---|---|---|---|---|---|---|
| MILENAGE, an authentication vector | oxirush-security | 252.8 | 251.2 to 280.1 | 725 | 1,224 | 0 | 0 | 2.5 MiB | |
| | milenage 0.3.1 | 509.5 | 506.3 to 560.5 | 1,456 | 2,175 | 0 | 0 | 2.5 MiB | 2.0× slower |
| | Open5GS v2.8.0 | 729.9 | 728.9 to 748.1 | 2,096 | 6,115 | 0 | 0 | 1.9 MiB | 2.9× slower |
| | free5GC util v1.4.0 | 1,304 | 1,295 to 1,440 | 3,618 | 8,666 | 19 | 1,248 | 9.1 MiB | 5.2× slower |
| 128-NEA1 (SNOW 3G), 1,500 octets | oxirush-security | 5,341 | 5,285 to 5,417 | 15,212 | 32,945 | 0 | 0 | 2.5 MiB | |
| | cryptography-rs 0.9.1, Snow3g | 6,660 | 6,549 to 6,889 | 19,121 | 65,349 | 0 | 0 | 2.5 MiB | 1.2× slower |
| | cryptography-rs 0.9.1, Snow3gCt | 102,923 | 102,517 to 110,283 | 294,480 | 935,599 | 0 | 0 | 2.5 MiB | 19× slower |
| | Open5GS v2.8.0 | 4,858 | 4,844 to 9,283 | 13,886 | 42,136 | 0 | 0 | 1.9 MiB | about the same |
| | free5GC nas v1.3.1 | 1,097,303 | 1,095,249 to 1,100,614 | 3,128,170 | 5,359,643 | 3 | 3,152 | 5.4 MiB | 210× slower |
| 128-NEA2 (AES-CTR), 1,500 octets | oxirush-security | 588.3 | 585.8 to 607.2 | 1,688 | 2,457 | 0 | 0 | 2.5 MiB | |
| | aes 0.9.4, ctr 0.10.1 | 563.4 | 562.7 to 577.3 | 1,632 | 3,028 | 0 | 0 | 2.5 MiB | about the same |
| | Open5GS v2.8.0 | 7,203 | 7,191 to 7,304 | 20,624 | 69,722 | 0 | 0 | 1.9 MiB | 12× slower |
| | free5GC nas v1.3.1 | 1,193 | 1,184 to 1,211 | 3,240 | 6,162 | 4 | 2,576 | 8.9 MiB | 2.0× slower |
| 128-NEA3 (ZUC), 1,500 octets | oxirush-security | 5,984 | 5,974 to 6,436 | 17,058 | 50,722 | 0 | 0 | 2.5 MiB | |
| | zuc 0.4.1 | 5,564 | 5,532 to 5,689 | 16,272 | 55,064 | 0 | 0 | 2.4 MiB | about the same |
| | cryptography-rs 0.9.1, Zuc128 | 5,608 | 5,558 to 5,660 | 15,989 | 59,125 | 0 | 0 | 2.5 MiB | about the same |
| | cryptography-rs 0.9.1, Zuc128Ct | 94,117 | 93,842 to 101,883 | 269,198 | 852,168 | 0 | 0 | 2.5 MiB | 16× slower |
| | Open5GS v2.8.0 | 13,469 | 13,446 to 13,926 | 38,668 | 126,029 | 1 | 1,596 | 1.9 MiB | 2.3× slower |
| | free5GC nas v1.3.1 | 21,780 | 21,707 to 22,527 | 61,224 | 203,008 | 2 | 3,072 | 8.9 MiB | 3.6× slower |
| 128-NIA1 (SNOW 3G), 1,500 octets | oxirush-security | 819.4 | 809 to 852.9 | 2,342 | 4,964 | 0 | 0 | 2.5 MiB | |
| | Open5GS v2.8.0 | 1,033,330 | 1,031,140 to 1,038,496 | 2,955,274 | 5,514,519 | 0 | 0 | 1.9 MiB | 1,300× slower |
| | free5GC nas v1.3.1 | 826,652 | 825,179 to 836,979 | 2,361,550 | 4,031,764 | 3 | 108 | 4.5 MiB | 1,000× slower |
| 128-NIA2 (AES-CMAC), 1,500 octets | oxirush-security | 2,537 | 2,534 to 2,552 | 7,278 | 2,722 | 0 | 0 | 2.5 MiB | |
| | aes 0.9.4, cmac 0.8.0 | 2,546 | 2,535 to 2,559 | 7,314 | 2,533 | 0 | 0 | 2.5 MiB | about the same |
| | Open5GS v2.8.0 | 6,712 | 6,701 to 6,902 | 19,208 | 60,224 | 0 | 0 | 1.9 MiB | 2.6× slower |
| | free5GC nas v1.3.1 | 4,281 | 4,257 to 4,455 | 12,007 | 20,996 | 8 | 2,240 | 8.9 MiB | 1.7× slower |
| 128-NIA3 (ZUC), 1,500 octets | oxirush-security | 6,476 | 6,433 to 6,727 | 18,566 | 55,234 | 0 | 0 | 2.5 MiB | |
| | zuc 0.4.1 | 10,650 | 10,578 to 11,045 | 30,576 | 114,561 | 0 | 0 | 2.5 MiB | 1.6× slower |
| | Open5GS v2.8.0 | 61,437 | 61,000 to 72,129 | 175,584 | 443,082 | 1 | 1,604 | 1.9 MiB | 9.5× slower |
| | free5GC nas v1.3.1 | 59,150 | 58,999 to 59,739 | 167,172 | 602,354 | 2 | 1,540 | 8.9 MiB | 9.1× slower |

- "Cycles" and "Instructions" are for one operation. "Peak memory" is for the whole program.
- The `Ct` types of cryptography-rs read no table at a secret index, like this crate. Its
  other types, `zuc` and Open5GS do.
- Where the table says "about the same", another implementation can be faster. Open5GS takes
  9 % less time for 128-NEA1. For 128-NEA3, `zuc` takes 7 % less and `Zuc128` 6 % less. For
  128-NEA2, `aes` with `ctr` takes 25 ns less, about what the clearing costs.
- For 128-NIA1, Open5GS and free5GC multiply two numbers of 64 bits bit by bit, and start
  again from the first bit for each bit that is set. This crate uses the carry-less
  multiplication of the processor.
- Open5GS is called through `ogs_nas_encrypt` and `ogs_nas_mac_calculate`, as its AMF does.

To run it on core 3:

```sh
benches/compare/compare.sh 3
```

The script downloads and builds the other implementations. `ROUNDS` sets the number of rounds
(10 by default). If `perf` needs root, set `PERF="sudo -n perf"`.
