<div align="center">

# RainbowCrack-NG Extended

**SHA-256 · Argon2id · Deterministic rainbow chains · Multithreaded CPU generation**

[![C++17](https://img.shields.io/badge/C%2B%2B-17-blue)](https://isocpp.org/)
[![Linux](https://img.shields.io/badge/platform-Linux-informational)](#installation)
[![Experimental](https://img.shields.io/badge/status-experimental-orange)](#current-status)

An independent extension of [RainbowCrack-NG](https://github.com/inAudible-NG/RainbowCrack-NG), focused on reproducible rainbow-table generation and CPU performance.

</div>

> [!IMPORTANT]
> Experimental software for research, education, and authorized security assessment. The Argon2id implementation uses a fixed test salt for reproducible synthetic reference tables.

## Overview

RainbowCrack-NG Extended implements the classic rainbow-table workflow: generate hash/reduction chains, store their endpoints, sort the resulting table, and reconstruct candidate chains during lookup.

```text
plaintext x₀ → H(x₀) → R₀ → x₁ → H(x₁) → R₁ → ... → endpoint
```

The reduction function maps a digest back into the selected plaintext space; it does **not** reverse the hash. The stored `.rt` table contains the **starting index and endpoint index** for each chain, not the full intermediate sequence.

## Features

| Component | Status | Details |
| --- | --- | --- |
| SHA-256 | Implemented, tested | OpenSSL; 32-byte digest |
| Argon2id | Named and custom profiles | `argon2idm4t2p1` (4 MiB, 2 passes) and `argon2idm256t6p1` (256 MiB, 6 passes), both p=1 with a 32-byte digest |
| Argon2id timing campaigns | Implemented | `argon2bench`: repeated hash timings at 4 MiB / 2 passes and 256 MiB / 6 passes |
| Legacy hash routines | Inherited | Including SHA-1 and MD5 |
| Rainbow chain generation | Working | Position-dependent reductions |
| Table sorting and lookup | Working | `rtsort`, `rcrack` |
| Multithreaded generation | Experimental | `--threads N` (1–64); tested with 1, 2, 4 threads |
| Deterministic starting indices | Experimental | Fixed-seed permutation; unique within one table when count ≤ plaintext space |
| Configurable Argon2id costs | Implemented | Custom memory (KiB), passes and lanes, with a versioned per-table metadata file |
| Generation ranges | Implemented | Select the first chain with `--start-chain`. The seed is fixed. |
| Compact table format | Not yet implemented | Uses legacy `.rt` files |

Unique starting indices do not prevent internal revisits or chain merges. Equal endpoints are **not** evidence of cryptographic hash collisions.

## Installation

Linux build with a C++17 compiler, OpenSSL and libargon2 development headers.

```bash
sudo apt update
sudo apt install -y git build-essential libssl-dev libargon2-dev

git clone https://github.com/Julian516/RainbowCrack-NG-Extended.git
cd RainbowCrack-NG-Extended/src
make clean
make -j4
```

Executables:

| Command | Purpose |
| --- | --- |
| `rtgen` | Generate rainbow tables |
| `rtsort` | Sort a generated table |
| `rcrack` | Search hashes using sorted tables |
| `rtdump` | Inspect table records |
| `argon2bench` | Measure Argon2id latency on a fixed synthetic input and write CSV |

If linking fails with `undefined reference to argon2id_hash_raw`, check that the executable targets link against `-largon2` after the object files. OpenSSL 3 may also report deprecation warnings for legacy routines such as MD4; those warnings are unrelated to SHA-256 or Argon2id.

## Quick start

Run from `src/` so that `charset.txt` is accessible. Each command uses a distinct suffix to avoid resuming an earlier output file.

### SHA-256

```bash
./rtgen sha256 numeric 1 4 0 100 1000 demo256 --threads 4
./rtsort 'sha256_numeric#1-4_0_100x1000_demo256.rt'
./rcrack 'sha256_numeric#1-4_0_100x1000_demo256.rt' \
  -h 03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4
```

The sample is the SHA-256 digest of `1234`. A lookup may return `<notfound>` if the table does not cover that plaintext.

### Argon2id

```bash
./rtgen argon2idm4t2p1 numeric 1 4 0 10 10 demoargon --threads 4
./rtsort 'argon2idm4t2p1_numeric#1-4_0_10x10_demoargon.rt'
```

The named profiles retain their historical algorithms and fixed 16-byte test salt. For an explicit configuration, use `argon2id` and supply all three costs. The raw digest is 32 bytes. The `.rt.argon2` sidecar records the algorithm, version, salt and costs. Lookup checks any supplied costs against this file. Historical tables for named profiles can still be read without sidecars.

```bash
./rtgen argon2id numeric 1 1 0 3 10 example --argon2-m 64 --argon2-t 3 --argon2-p 2 --coverage --metrics-json generation.json
table='argon2id_numeric#1-1_0_3x10_example.rt'
./rtsort "$table" --threads 4 --metrics-json sort.json
./rtsort "$table" --verify
printf '0\n2\n7\n9\n' > controls.txt
./rcrack "$table" --test-plains controls.txt --threads 2 --batch-size 2 --results controls.csv --metrics-json lookup.json
```

The example requests 64 KiB per hash. `--argon2-p` sets the lanes within a hash. `--threads` controls independent work in the executable. For SHA-256 and Argon2id, `rcrack --test-plains --threads N` uses up to N workers for reference hashing and table lookup. Each result is checked against the original bytes. The default is one thread. Raw input modes and the format-only check use one thread. Custom and 256 MiB Argon2id tables take known reference inputs through `--test-plains`.

#### Measuring Argon2id on a campaign node

From `src/` on Debian, run:

```bash
make argon2bench
./argon2bench all 10 > "argon2id-$(hostname)-$(date -u +%Y%m%dT%H%M%SZ).csv"
```

`all 10` runs one warm-up and ten measured hashes per profile. Both profiles hash a fixed synthetic input. Each digest is checked against an independent reference. Allocation errors and digest mismatches return a nonzero exit code.

The CSV records the profile, memory in KiB, passes, lanes, sample number and elapsed wall time in milliseconds. Each row measures one call to libargon2, including its memory allocation. For a separate measurement of hashing and chain steps in either profile, `rtgen` also supports:

```bash
./rtgen argon2idm4t2p1 numeric 1 4 0 -bench
```

This runs 25 hashes followed by 25 chain steps. An explicit repetition count is the total per phase, shared across the requested workers. Each worker starts from a reproducible index. The rates include thread launch and join. With `--metrics-json`, the report records `benchmark_workers`, `hash_seconds` and `step_seconds`.

Run `make -C src -B check-rtgen` from the repository root to rebuild the generator and test it in temporary directories. The checks cover reference records for SHA-256 and Argon2id, both coverage bitmaps, parallel benchmarks, interrupted runs and rejected writes. Testing the 256 MiB profile with four workers requires 1 GiB for Argon2id plus process overhead.

`make -C src check-argon2id` also exercises the named profiles through sorting and lookup.

### Fixed-length lowercase passwords

```bash
./rtgen sha256 loweralpha 5 5 0 100 1000 lower5 --threads 4
./rtsort 'sha256_loweralpha#5-5_0_100x1000_lower5.rt'
```

Here, `loweralpha 5 5` selects exactly five characters from `a` to `z`, giving **26⁵ = 11,881,376** candidate plaintexts. This command generates a small table; it does not cover the entire space.

## CLI

```text
rtgen HASH CHARSET MIN_LEN MAX_LEN TABLE_INDEX CHAIN_LENGTH CHAIN_COUNT SUFFIX [--threads N] [--metrics-file PATH] [--metrics-interval N] [--metrics-per-thread]
```

- **HASH:** registered algorithm (`sha256`, `argon2idm4t2p1`, etc.).
- **CHARSET:** named alphabet in `charset.txt` (`numeric`, `loweralpha`, etc.).
- **MIN_LEN / MAX_LEN:** plaintext length bounds.
- **TABLE_INDEX:** reduction-table index.
- **CHAIN_LENGTH:** length of each generated chain.
- **CHAIN_COUNT:** number of chains to generate.
- **SUFFIX:** identifies an output file.
- **--threads N:** optional CPU thread count; default is 1.

With `--metrics-file`, the generator writes a Prometheus snapshot at startup, every five seconds by default, and at shutdown. It counts completed chains and successful table writes separately. For worker configuration, collection and acceptance tests, see the [telemetry guide](doc/telemetry.md).

Files follow the naming scheme:

```text
HASH_CHARSET#MIN-MAX_INDEX_LENGTHxCOUNT_SUFFIX.rt
```

The legacy file format records two 64-bit indices per chain (**16 bytes per record**). Thus 1,000 chains occupy 16,000 bytes before filesystem overhead.

## Deterministic generation and threading

Threads work on separate chain contexts. A single writer collects each batch's results in a stable order. The current implementation assigns start indices through a fixed-seed affine permutation:

\[
\operatorname{start}(i) = (a i + b) \bmod N, \qquad \gcd(a,N)=1.
\]

For a fixed configuration and a chain count no greater than `N`, this avoids repeated starting indices within the table. In a generation JSON report, `threads_requested` is the configured count and `counters.generation_threads_used` counts worker slots that started at least one new chain. Replaying a checkpoint is accounted for separately.

### Bounded memory and sort order

The three tools accept `--memory-limit MiB`, `--metrics-json PATH`, `--help`, `--version`, `--quiet` and `--verbose`. The operating system enforces the memory limit (virtual address space on Linux, committed memory on Windows). JSON reports give the independently measured resident-memory peak in bytes. Allocation and input errors return a nonzero exit code. Quiet mode suppresses regular stdout.

Before creating a table, `rtgen` checks the combined size of concurrent Argon2id matrices and coverage bitmaps against the cap. Bitmap merging is a separate allocation phase. Thread stacks, libraries and allocator overhead also count toward the operating system limit.

`rtsort --threads N` orders records by endpoint, breaking ties by start index. Each thread sorts at least 16,384 records. Small blocks stay sequential. Large tables spill sorted blocks to the table's directory and merge them with bounded buffers. The default is one thread. Allow space beside the table for the runs and their merges. `rtsort TABLE --verify` checks endpoint order and record alignment. Named tables are also checked for declared count, index bounds and consistent bitmaps.

### Reference corpora, checkpoints and integrity

`rcrack --check-corpus FILE` streams a format-only check. Both corpus modes accept one nonempty reference per line (1–256 bytes), LF or CRLF and an optional final newline. The default batch size is 512. Repeated inputs are distinct observations. The CSV contains a row number and status. `valid` means the row passed the format check. `found` requires a byte-for-byte match in the synthetic lookup.

```bash
./rcrack --check-corpus controls.txt --batch-size 8192 --results format.csv --memory-limit 128
./rcrack --check-corpus controls.txt --batch-size 8192 --results format.csv --resume
```

| Tool | How to resume | Integrity check |
| --- | --- | --- |
| `rtgen` | Repeat the original command. Include `--resume --coverage` to rebuild coverage from a partial table. | Verify the start and endpoint of each saved record before appending. Overwrite an incomplete trailing record. Explicit `--resume` also replays a full unsealed generation checkpoint before publishing its manifest. |
| `rtsort` | Use `--resume` on the first and subsequent invocations to save sorted blocks in `TABLE.rtsort-state/`. | Check source and block fingerprints. Interrupted merges restart from the saved blocks. The sorted file is published by rename. |
| `rcrack` reference and format checks | Supply `--results PATH` on the first invocation and add `--resume` on restart. | Verify the corpus, table descriptors, sidecars and committed CSV prefix against `PATH.state`. Discard any tail written after the last committed batch. |

Keep a table with its sidecars. Newly published complete tables have a `.rt.integrity` manifest covering the records, Argon2id metadata and both coverage bitmaps. Historical tables without this baseline receive structural checks. An altered in-range index in such a file can pass structural validation. The hashed bitmap must be a subset of the visited bitmap, with the expected byte length and zero unused bits. The empty `.rt.lock` file can be reused after a process exits. Checkpoints cover process interruption. Power-loss durability depends on the filesystem.

### Reading JSON metrics

`--metrics-json PATH` publishes a final `rcng.run.v1` document by same-directory rename. It contains CPU and wall seconds, peak RSS, configured limit, requested threads, parameters, status, exit code and throughput with its numerator and unit. Only applicable counters appear. A force-killed process cannot publish a final report.

| Scope | Numerator and subsets |
| --- | --- |
| Generation | `hashes` and `reductions` count operations in the current generation. `resume_validation_hashes` counts replay separately. `chains_completed` counts computed endpoints and `chains_written` counts successful record writes. |
| Coverage (`--coverage`) | For the complete table, `positions_visited = unique_visited + revisits`. `unique_hashed` excludes positions visited only as endpoints. |
| Sorting | `records_input` is input length in records. `records_published` counts final output. `threads_used` is the maximum used by one block. |
| Reference lookup | `lookup_hashes_total = candidate_walk_hashes + alarm_verification_hashes`. `false_alarm_hashes` is included in alarm verification. `reference_hashes` and `table_validation_hashes` are separate. Target counts sum distinct hashes per batch. `parameters.lookup_threads` is the requested limit. `measurements.peak_lookup_workers_used` is the largest number of workers that handled targets in a single table chunk during this invocation. |
| Corpus progress | `rows_processed` measures the current invocation. `rows_committed_total = rows_resumed + rows_processed`. `verified_found` includes previously committed matches. Throughput uses this invocation's rows and wall time. |

### Native verification

```bash
make -C src -j4 check-runtime
cd src
./runtime-tests . --bench-sort
./runtime-tests . --large-reference
```

The C++17 suite compares binary output across thread counts, exercises profile errors, memory limits and interruption recovery, and checks two million synthetic CSV row numbers. The optional benchmark alternates 1, 2 and 4 threads on the same 2,097,152 records. It prints wall time, process CPU time and peak resident bytes per trial, then checks an external merge against the sequential reference.

`--large-reference` exercises the full SHA-256 reference lookup with two million distinct synthetic inputs. Ten single-digit controls occur at known positions. The test verifies every CSV row against this expected outcome under a 128 MiB process limit. One Windows run reported 10 matches, 1,999,990 misses, 93.7 s of wall time and a 10.4 MiB resident-memory peak.

On one Windows host, the median end-to-end sort times for 32 MiB of records were 0.944 s (1 thread), 0.717 s (2) and 0.699 s (4) across three trials per setting. The outputs were byte-identical. An earlier series on the same host measured 0.941 s, 0.720 s and 0.799 s respectively. Both parallel settings improved on the sequential median. The faster parallel setting varied between the series.

## Preliminary performance

A single WSL test used Argon2id (`m=4 MiB`, `t=2`, `p=1`) and 100 chains of length 100:

| CPU threads | Throughput | Speedup |
| ---: | ---: | ---: |
| 1 | 2.64 chains/s | 1.00× |
| 2 | 4.71 chains/s | 1.78× |
| 4 | 8.17 chains/s | 3.09× |

These are preliminary single-run measurements, **not** controlled hardware benchmarks. In one deterministic SHA-256 table containing 100 chains, all 100 starts were unique, while only 68 endpoints were unique. Endpoint duplication does not directly quantify exact coverage.

## Source layout

```text
src/
├── HashAlgorithm.cpp        # Hash implementations
├── HashRoutine.cpp          # Algorithm registration and digest sizes
├── ChainWalkContext.cpp     # Plaintext conversion, chain walks, reductions
├── RainbowTableGenerate.cpp # Generation and threading
├── RainbowTableSort.cpp     # Table sorting
├── CrackEngine.cpp          # Lookup and chain reconstruction
├── RainbowCrack.cpp         # Lookup command-line application
├── charset.txt              # Named alphabets
└── Makefile                 # Linux build
```

## Attribution

Based on [inAudible-NG/RainbowCrack-NG](https://github.com/inAudible-NG/RainbowCrack-NG) and the original RainbowCrack by **Zhu Shuanglei**, implementing rainbow-table techniques associated with **Philippe Oechslin**. Preserve upstream copyright notices and review the original licensing terms before redistribution. No new license is asserted for inherited source code here.
