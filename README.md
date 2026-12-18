# L-HBTS implementation

Implementation and benchmarks for *Compact Adaptively-Secure Two-Round
Lattice-based Threshold Signatures* (L-HBTS). It has two implementations of the
scheme:

- **The Python reference, [`lhbts/`](lhbts/README.md):** the version to read
  next to the paper. It follows Fig. 3 step by step, derives the paper's
  parameter sets, bounds and sizes, and writes the vectors that the C core is
  checked against.
- **The C core, [`c/`](c/README.md):** the fast version, which matches the
  reference byte for byte and produces the paper's running times (Section 7).

## Prerequisites

| To run                                                  | You need                                                                                                                                                                                                               |
| ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The Python reference and its tests (`lhbts/`, `tests/`) | Python 3.9 or later; no other packages.                                                                                                                                                                                |
| The C core (`c/`)                                       | A C11 compiler with `unsigned __int128` (GCC or Clang), `make`, and `python3` to generate its vectors.                                                                                                                 |
| The timing comparison (`bench-compare/`)                | `git`, `make`, a C compiler, `python3` and Go, and about 8 GB of free memory for Ringtail at N = 1024; macOS or Linux.                                                                                                 |
| The parameter search (`parameters/`)                    | SageMath 10.7 or 10.8 and a checkout of the [lattice estimator](https://github.com/malb/lattice-estimator) at commit `53da598`; macOS, Linux or WSL. See [`parameters/README.md`](parameters/README.md#prerequisites). |

## Quick start

```sh
python3 -m unittest discover -s tests   # the Python reference against the paper's parameters and sizes
cd c
make test            # check the C core against the reference (generates the vectors first)
make bench           # per-operation timings, then full-threshold sessions without reduction losses
make bench-losses    # the same with reduction losses
make test-all        # both Keccak backends, also under sanitizers
```

On CPUs with the ARMv8 SHA3 instructions, such as Apple M-series, add
`KECCAK=armv8-sha3` for the hardware Keccak.

## Reproducing

```sh
python3 -m unittest discover -s tests       # the Python reference, under a minute
(cd c && make test-all)                     # the C core against the reference, both backends, sanitizers
python3 bench-compare/compare.py --lhbts-rows opt,opt-losses   # the paper's rows, default sessions, about 1.5 h
```

The paper's run used more sessions; [`bench-compare/README.md`](bench-compare/README.md#reproducing-tables-4-and-5-and-fig-5)
has its exact command. Single-core timings are sensitive to background load:
close other applications and let any cloud sync finish first.

## Results

The running times of the paper's Section 7 (Tables 4 and 5, Fig. 5), measured
overnight on 2026-12-16 on an Apple M4 MacBook Air, one core, at full threshold
(T = N) with every signature verified, at Q_H = 2^60. Mean signing time per
party, over 100 sessions at N = 4 and 10 at N = 1024 (Ringtail: 50 and 2):

| Signing per party                         | N = 4             | N = 1024        |
| ----------------------------------------- | ----------------- | --------------- |
| L-HBTS, portable Keccak                   | 1.76 ms           | 70.0 ms         |
| L-HBTS, SHA3 instructions                 | 1.57 ms           | 38.9 ms         |
| L-HBTS with reduction losses, portable    | 3.60 ms           | 121 ms          |
| L-HBTS with reduction losses, SHA3 instr. | 3.21 ms           | 71.5 ms         |
| Threshold Raccoon                         | 1.45 ms           | 122 ms          |
| Ringtail, total (online part)             | 66.8 ms (2.48 ms) | 3.64 s (436 ms) |

The portable rows are the like-for-like comparison: on this machine neither
Threshold Raccoon nor Ringtail has vector hashing. Verification takes
56–74 µs with A already expanded. [`bench-compare/README.md`](bench-compare/README.md)
has every N, the per-round details, and how to read them.

Sizes at N = 1024 and Q_H = 2^60, from the paper's Tables 1, 3, 6 and 7 and
reproduced by `tests/test_paper.py`:

| At N = 1024                  | Public key | Signature | Communication per party |
| ---------------------------- | ---------- | --------- | ----------------------- |
| L-HBTS                       | 4.2 KB     | 19.0 KB   | 25.4 KB                 |
| L-HBTS with reduction losses | 13.1 KB    | 29.8 KB   | 43.7 KB                 |

## Repository layout

| Path                                        | Role                                                                                                                                                                                                     |
| ------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`lhbts/`](lhbts/README.md), `tests/`       | **Python reference**: the scheme, the paper's κ = 128 parameter sets, bounds, wire encoding and sizes, and the known-answer vectors for the C core; unit tests.                                          |
| [`c/`](c/README.md)                         | **C core**: ring arithmetic, exact Gaussian sampling, SHAKE256 random oracles, dealer key generation, Sign1, Sign2, Combine and Verify, with its checks and benchmarks.                                  |
| [`bench-compare/`](bench-compare/README.md) | Times the C core next to Threshold Raccoon and Ringtail on one machine, with and without reduction losses.                                                                                               |
| `benchmark-results/`                        | The run the paper reports, `comparison-2026-12-16/` and `comparison-2026-12-16-ringtail/`, each with `summary.md` and `results.json`. Raw logs (`raw/`) are not committed. The run also timed an earlier variant (`base` in `results.json`), which the code no longer has and `summary.md` omits. |
| [`parameters/`](parameters/README.md)       | **Parameter search**: computes the parameters of Tables 6 and 7 with the lattice estimator, which is not included; its README lists the commands. `results/correctness-128/` holds the saved κ = 128 run. |

## Reader guide

| If you want to …                           | Start with                              | Then                                                                                                |
| ------------------------------------------ | --------------------------------------- | --------------------------------------------------------------------------------------------------- |
| Read the scheme as code, next to the paper | `lhbts/scheme.py`                       | [Mapping to the paper](lhbts/README.md#mapping-to-the-paper)                                        |
| See how parameters and sizes are derived   | `lhbts/paper.py`, `tests/test_paper.py` | [Parameter derivation](lhbts/README.md#parameter-derivation), [`parameters/`](parameters/README.md) |
| See the paper's running times              | [Results](#results) below               | [`bench-compare/README.md`](bench-compare/README.md): every N, conventions, caveats                 |
| Read or audit the C core                   | [`c/README.md`](c/README.md)            | `c/lhbts.c` (the protocol), `c/ring.c`, `c/gauss.c`, `c/fips202.c`                                  |
| Check the C core against the reference     | `cd c && make test`                     | [What the checks cover](c/README.md#what-the-checks-cover)                                          |
| Reproduce the running times                | `python3 bench-compare/compare.py`      | [`bench-compare/README.md`](bench-compare/README.md#reproducing-tables-4-and-5-and-fig-5)           |

**Names.** Identifiers and file names call the paper's L-HBTS (Fig. 3, with
bit dropping) `lhbts_opt` or `opt`, a suffix kept from an earlier version of
the code that also had a variant without bit dropping. The query-count settings `prior-work` and `running-time` are the paper's
Q_H = 2^60 and Q_H ≤ t_A. The paper times only Q_H = 2^60, and these READMEs
report only the timings the paper uses.

## Paper and repository

| In the paper (current draft)                           | In this repository                                                                                                                          |
| ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------- |
| The scheme (Fig. 3)                                    | `lhbts/scheme.py`; `c/lhbts.c`                                                                                                              |
| Correctness bounds (Table 2, Theorem 4.2)              | `lhbts/parameters.py` (`Parameters.bounds`)                                                                                                 |
| Parameters and sizes (Section 6; Tables 1, 3, 6 and 7) | `lhbts/paper.py` and `tests/test_paper.py` for the κ = 128 rows; parameter search, κ = 192 and 256, and hardness estimates in `parameters/` |
| Running times (Section 7; Tables 4 and 5, Fig. 5)      | `bench-compare/`; data in `benchmark-results/comparison-2026-12-16/` and `comparison-2026-12-16-ringtail/`                                  |
| The implementation (Section 7)                         | [`lhbts/README.md`](lhbts/README.md), [`c/README.md`](c/README.md)                                                                          |

## Limitations

- Keys come from a trusted dealer; there is no distributed key generation.
- Neither implementation is constant time.
- The C core has no wire encoding yet; sizes come from the reference's codec.
- Each Sign1 state may be used only once; the C core leaves this to the caller.

## AI usage

The code was generated with AI under the authors' direction:

- The Python reference (`lhbts/`), the C core (`c/`), the benchmark
  comparison (`bench-compare/`), the tests (`tests/`) and their documentation
  were written with [Claude Code](https://claude.com/claude-code), Anthropic's
  AI coding agent.
- The parameter toolkit (`parameters/`) was written with AI assistance.
- The XKCP cores in `c/third_party/xkcp/` are third-party code, used unmodified
  (see [License](#license)).

The authors reviewed the generated code and tested it with the Python test
suites in `tests/` and `parameters/tests/`, and with the C core's known-answer
tests, which recompute every value in vectors written by the Python reference
(`make -C c test`).

## License

This project is licensed under the [BSD 3-Clause License](LICENSE)
(`BSD-3-Clause`), copyright University of Washington.

Third-party code keeps its own license:

- The vendored XKCP cores in `c/third_party/xkcp/` are used under the MIT
  license; see their [licensing information](c/third_party/xkcp/README.md#license)
  and [license text](c/third_party/xkcp/LICENSE-MIT).
- The parameter toolkit runs the
  [lattice estimator](https://github.com/malb/lattice-estimator)
  (LGPL-3.0-or-later) from a separate checkout. None of its code is included
  here.
- The benchmark comparison downloads
  [Threshold Raccoon](https://github.com/masksign/ec24-thrc) and
  [Ringtail](https://github.com/daryakaviani/ringtail) from their own
  repositories. Neither is included here.

**License audit.** On 2026-12-18 we scanned the repository at commit
`60ab3ef` with ScanCode Toolkit 32.4.1. The only license found on the
project's own files is BSD-3-Clause. The only third-party code is the two
XKCP files, which are byte-identical to upstream XKCP. The other license names
the scan found are in documentation that refers to the projects listed above.
We also confirmed that the repository contains no files or code excerpts from
the lattice estimator, Threshold Raccoon or Ringtail. A review of the available
transcripts of the AI coding sessions found no code copied from other projects.
So did code-similarity comparisons with the lattice estimator, Threshold
Raccoon and public SHA-3 implementations.
