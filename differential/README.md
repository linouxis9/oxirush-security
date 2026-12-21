# MILENAGE compared with three other implementations

Each case has a random K, OP, RAND, SQN, AMF and SQN of the USIM. The program computes the
values of MILENAGE with this crate, and those that each other implementation has a
function for. It fails if one differs.

## Run

```sh
git clone --depth 1 --branch v2.8.0 https://github.com/open5gs/open5gs ../../open5gs
(cd free5gc && go build -o ../target/free5gc-milenage .)
OPEN5GS=../../open5gs FREE5GC=target/free5gc-milenage cargo run --release -- 1000000
```

```text
1000000 random subscribers of seed 11400714819323198485:
  milenage 0.1.6: 8000000 values compared, 0 cases differ
  Open5GS: 13000000 values compared, 0 cases differ
  free5GC: 14000000 values compared, 0 cases differ
```

- `OPEN5GS` is the source tree of Open5GS. It is needed at build time.
- `FREE5GC` is the program of [`free5gc/`](free5gc). It is needed at run time.
- `--without open5gs` and `--without free5gc` leave one out.
- `--seed` repeats a run. A difference is printed as the number of its case, without keys.

## What is compared

OPc, the authentication vector, the check of an AUTN, an AUTS and its check, and RES\*. An
AUTN and an AUTS with one wrong bit must be refused.

| Implementation | Revision | Functions |
|----------------|----------|-----------|
| [`milenage`](https://crates.io/crates/milenage) | 0.1.6 | `Milenage::new_with_op`, `f1`, `f1star`, `f2345`, `f5star`, `compute_res_star` |
| Open5GS, `lib/crypt/milenage.c` | v2.8.0 | `milenage_opc`, `milenage_generate`, `milenage_check`, `milenage_f1`, `milenage_f2345`, `milenage_auts` |
| free5GC, `github.com/free5gc/util/milenage` | util v1.3.2, that of free5GC v4.2.3 | `GenerateOPc`, `GenerateAKAParameters`, `GenerateKeysWithAUTN`, `GenerateAUTS`, `ValidateAUTS` |

CI runs one million cases. The published crate does not depend on any of these
implementations.
