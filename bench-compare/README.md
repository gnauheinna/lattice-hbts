# Comparison with Threshold Raccoon and Ringtail

`compare.py` benchmarks this repository's C core (the paper's L-HBTS at the
parameters of Tables 6 and 7), [Threshold Raccoon](https://github.com/masksign/ec24-thrc)
(EUROCRYPT 2024) and [Ringtail](https://github.com/daryakaviani/ringtail)
(IEEE S&P 2025) on the same machine, one after another, with the same
conventions. It drops every run whose signature does not verify, and records
why. It produces the running times of the paper's Section 7.

```sh
python3 bench-compare/compare.py --lhbts-rows opt,opt-losses   # the paper's rows, N = 4 ... 1024
python3 bench-compare/compare.py --parties 4,16,64             # minutes rather than hours
python3 bench-compare/compare.py --only traccoon,ringtail --runs 4:20,16:20
python3 bench-compare/compare.py --only lhbts-portable,lhbts-armv8-sha3 \
    --lhbts-rows opt,opt-losses                                 # time only our rows
```

`--lhbts-rows` picks the parameter rows of our core (default
`base,opt,opt-losses,opt-losses-tA`). The paper reports `opt` and `opt-losses`;
the script keeps the others:

| Row             | Parameters                                           | In the paper     | Label in the tables          |
| --------------- | ---------------------------------------------------- | ---------------- | ---------------------------- |
| `opt`           | Table 6, Q_H = 2^60                                  | Tables 4 and 5   | L-HBTSopt                    |
| `opt-losses`    | Table 7 (with reduction losses), Q_H = 2^60          | Table 4          | L-HBTSopt, losses            |
| `opt-tA`        | Table 6, Q_H ≤ t_A                                   | not timed        | L-HBTSopt, Q_H ≤ t_A         |
| `opt-losses-tA` | Table 7, Q_H ≤ t_A                                   | not timed        | L-HBTSopt, losses, Q_H ≤ t_A |
| `base`          | the earlier variant without bit dropping, Q_H = 2^60 | not in the paper | L-HBTS                       |

The paper's L-HBTS is L-HBTSopt here, the construction with bit dropping.

The script needs `git`, `make`, a C compiler, `python3` and Go, and about 8 GB
of free memory for Ringtail at N = 1024 (it peaked at 5.5 GB). It works on
Apple Silicon and Intel Macs and on Linux. The SHA3-instruction build of our
core needs an ARM CPU with the SHA3 instructions, such as any Apple Silicon or
AWS Graviton 3, and is skipped elsewhere. On x86-64, both other implementations
use their AVX2 hashing, while ours has only the portable Keccak.

If `go` is not on the `PATH`, unpack an official Go toolchain into the tools
directory, where the Go module and build caches are also kept:

- on macOS: `~/Library/Caches/lhbts-bench-compare/go<version>/`;
- elsewhere: `bench-compare/.tools/`;
- `LHBTS_BENCH_TOOLS` overrides both.

The script clones both projects at pinned commits into `third_party/`, applies
the local patches in `patches/`, builds everything, and runs every N. The
patches are not distributed with this repository (`patches/` is in
`.gitignore`), and the script stops if one is missing; see
[What the patches change](#what-the-patches-change) to recreate them. Its
outputs, written after every step, go to `benchmark-results/comparison-<date>/`
(or `--out`):

- `summary.md`: one table per N;
- `results.json`: every run, with the dropped ones and their reasons, plus the
  machine, compilers, commits and load averages;
- `raw/`: each process's output (not committed; see `.gitignore`).

On an Apple M4, a run with the default session counts takes about 1.5 hours.
Ringtail at N = 1024 alone takes about an hour: one run means 1,024 parties
doing about 4 s of work each. The script keeps a Mac awake while it runs
(`caffeinate -i`). To chain several runs, wrap them all in one
`caffeinate -ims`, as in the command below: otherwise the Mac can fall asleep
between them.

## Results

These are the running times of the paper's Section 7 (Tables 4 and 5, Fig. 5),
at Q_H = 2^60. Apple M4 MacBook Air (Mac16,12, fanless), macOS 27.2.1, Apple
clang 17, Go 1.26.11, on AC power, measured overnight on 2026-12-16 at commit
`92d2492`. Two passes ran back to back under one `caffeinate`, so the machine
could not sleep:

- our core and Threshold Raccoon, with 100 verified sessions at each N up to
  256 and 10 at N = 1024, in 5 hours;
- then Ringtail, with 50, 50, 20, 4 and 2, in 2.5 hours. It gets fewer
  sessions because one session at N = 1024 takes about an hour.

```sh
caffeinate -ims zsh -c '
D=$(date +%F)
python3 -u bench-compare/compare.py --only lhbts-armv8-sha3,lhbts-portable,traccoon \
    --lhbts-rows base,opt,opt-tA,opt-losses,opt-losses-tA \
    --runs 4:100,16:100,64:100,256:100,1024:10 --out benchmark-results/comparison-$D
python3 -u bench-compare/compare.py --only ringtail \
    --runs 4:50,16:50,64:20,256:4,1024:2 --out benchmark-results/comparison-$D-ringtail
'
```

The run also timed the rows the paper does not report (`base`, `opt-tA` and
`opt-losses-tA`); they are in `results.json` but not below. The load average
was 1.8–3.5 before every step. (`results.json` marks the tree as modified only
because untracked result folders were present.)

### Signing time per party

Mean per party, T = N, every signature verified:

- **L-HBTS and Threshold Raccoon:** every round depends on the message, so all
  signing is online.
- **Ringtail:** the figure in parentheses is its online part, Sign2 online. The
  rest (Sign1 and the Sign2 preprocessing) can run before the message is known.

| Signing per party            | N = 4             | N = 16           | N = 64           | N = 256         | N = 1024        |
| ---------------------------- | ----------------- | ---------------- | ---------------- | --------------- | --------------- |
| L-HBTSopt, SHA3 instructions | 1.57 ms           | 2.07 ms          | 3.79 ms          | 10.7 ms         | 38.9 ms         |
| L-HBTSopt, portable          | 1.76 ms           | 2.59 ms          | 5.84 ms          | 18.5 ms         | 70.0 ms         |
| Threshold Raccoon            | 1.45 ms           | 2.80 ms          | 8.16 ms          | 29.5 ms         | 122 ms          |
| Ringtail                     | 66.8 ms (2.48 ms) | 104 ms (7.78 ms) | 268 ms (28.1 ms) | 936 ms (110 ms) | 3.64 s (436 ms) |

### Details at N = T = 1024

Rounds per party are listed in protocol order:

- L-HBTS: Sign1 + Sign2;
- Threshold Raccoon: rounds 1, 2 and 3;
- Ringtail: Sign1 + Sign2 preprocessing + Sign2 online.

KeyGen is the dealer's total, with total ÷ N in parentheses.

| At N = T = 1024              | Rounds per party            | Combine | Verify  | KeyGen (÷ N)     |
| ---------------------------- | --------------------------- | ------- | ------- | ---------------- |
| L-HBTSopt, SHA3 instructions | 1.59 ms + 37.3 ms           | 3.41 ms | 66.8 µs | 4.89 s (4.78 ms) |
| L-HBTSopt, portable          | 1.74 ms + 68.2 ms           | 3.44 ms | 73.4 µs | 4.90 s (4.78 ms) |
| Threshold Raccoon            | 21.7 ms + 22.9 ms + 76.9 ms | 11.1 ms | 170 µs  | 2.01 s (1.96 ms) |
| Ringtail                     | 1.07 s + 2.13 s + 436 ms    | 1.68 ms | 622 µs  | 434 ms (424 µs)  |

### How to read these numbers

- **Like-for-like row:** the portable rows are the fair comparison. On this ARM
  machine neither Threshold Raccoon nor Ringtail has vector hashing, so our
  portable Keccak matches them. The SHA3-instruction rows show what this CPU's
  hardware Keccak adds.
- **Verify:** ours and Ringtail's take a public key with A already expanded.
  Threshold Raccoon's includes expanding A, which is why the paper lists it
  separately, as Ver^A.
- **Repetitions:** for our core and Threshold Raccoon, 100 verified runs for
  each N from 4 to 256 and 10 for N = 1024; for Ringtail, 50, 50, 20, 4 and 2.
  Threshold Raccoon needed 496 attempts to get its 410 verified runs: 67 failed
  to decode their signature (the decoder bug described below), and 19 failed
  Combine's norm bound. Every session of L-HBTS verified, and so did every
  Ringtail run.
- **Sessions at N = 1024:** each figure there averages over the 1,024 parties
  of each session, and over 10 sessions for our core and Threshold Raccoon and
  2 for Ringtail. Combine and Verify are one measurement per session, and vary
  the most between runs: Ringtail's Combine took 1.29 ms and 2.07 ms in its two
  sessions.
- **Data:** `benchmark-results/comparison-2026-12-16/` (our core and Threshold
  Raccoon) and `comparison-2026-12-16-ringtail/` each have `results.json`
  (every run, the dropped ones with their reasons, and the load average before
  every measurement) and `summary.md`. The per-process logs in their `raw/`
  folders are not committed.
- **Published numbers are not comparable:** the papers measured other
  machines. Ringtail's paper (Table 4, an AWS c5.4xlarge) reports 4.72 s of
  signing per party at t = 1024, 794 ms of it online. Threshold Raccoon's
  (Table 2, an i7-12700 at a fixed 2.1 GHz) gives 256 ms per signer at
  T = 1024. Compare only numbers measured on one machine, such as the tables
  above.

## Results with reduction losses

From the same run as the tables above, at Q_H = 2^60 (Table 7 parameters; the
paper's Table 4), so the rows with losses compare directly with the Threshold
Raccoon and Ringtail figures there. Every session verified.

### Signing time per party, with and without losses

Mean per party, T = N; all signing is online.

| Signing per party              | N = 4   | N = 16  | N = 64  | N = 256 | N = 1024 |
| ------------------------------ | ------- | ------- | ------- | ------- | -------- |
| L-HBTSopt, losses, portable    | 3.60 ms | 4.80 ms | 10.4 ms | 31.7 ms | 121 ms   |
| L-HBTSopt, losses, SHA3 instr. | 3.21 ms | 3.92 ms | 7.23 ms | 19.4 ms | 71.5 ms  |
| L-HBTSopt, portable            | 1.76 ms | 2.59 ms | 5.84 ms | 18.5 ms | 70.0 ms  |
| L-HBTSopt, SHA3 instr.         | 1.57 ms | 2.07 ms | 3.79 ms | 10.7 ms | 38.9 ms  |
| Threshold Raccoon (no losses)  | 1.45 ms | 2.80 ms | 8.16 ms | 29.5 ms | 122 ms   |

### Details at N = T = 1024, with losses

| At N = T = 1024                 | Rounds per party  | Combine | Verify  | KeyGen (÷ N)     |
| ------------------------------- | ----------------- | ------- | ------- | ---------------- |
| L-HBTSopt, losses, portable     | 3.49 ms + 117 ms  | 7.26 ms | 174 µs  | 9.28 s (9.06 ms) |
| L-HBTSopt, losses, SHA3 instr.  | 3.26 ms + 68.2 ms | 7.16 ms | 160 µs  | 9.28 s (9.06 ms) |
| L-HBTSopt, portable (no losses) | 1.74 ms + 68.2 ms | 3.44 ms | 73.4 µs | 4.90 s (4.78 ms) |

### What the losses cost

- **Signing:** 1.7–2.0× the row without losses, with either Keccak. The factor
  is largest at small N, where Sign1 dominates. With portable Keccak at
  N = 1024, that is 121 ms per party, against 122 ms for Threshold Raccoon
  (whose parameters do not account for reduction losses) and 3.64 s for
  Ringtail (436 ms online).
- **Sign1:** with portable Keccak, 3.3–3.5 ms, up from 1.6–1.7 ms. It is mostly
  exact Gaussian sampling, of 9,216–9,984 nonce coefficients instead of
  4,864–5,376.
- **Sign2 at N = 1024:** 1.7–1.8×. Each of the 2(N − 1) pairwise masks has
  m + 1 = 15 polynomials instead of 11, and the first-round transcript every
  party hashes is 2.4× larger (15.4 KB per party instead of 6.4 KB).
- **Verify:** 135–174 µs, 2.2–2.5× the rows without losses.

## Conventions

|            | L-HBTS (`c/bench.c`)                    | Threshold Raccoon (`xtest`)           | Ringtail (`main.go l`)                 |
| ---------- | --------------------------------------- | ------------------------------------- | -------------------------------------- |
| Signer set | T = N, all N sign                       | `xtest N N N`: T = N = active signers | `Threshold = parties`, all sign        |
| Keys       | Dealer, once per row                    | Dealer, once per process              | Dealer, once per iteration             |
| Run        | One process per row: sessions in a loop | One process per session               | One process: iterations in a loop      |
| Timer      | Wall clock (monotonic)                  | Process CPU time (`clock()`)          | Wall clock                             |
| Threads    | One                                     | One                                   | Go code on one thread (`GOMAXPROCS=1`) |

Common to all three:

- **Statistic:** per-party times are means, a session's total over its N
  parties divided by N, averaged over the runs that verified. That is what both
  other harnesses report: Threshold Raccoon divides each round's total by the
  number of signers, and Ringtail averages each party over its iterations and
  then over parties. Combine and Verify are means over runs.
- **Repetitions:** by default, the same number of timed runs for all three: 5,
  5, 5, 2 and 1 for N = 4, 16, 64, 256 and 1024, as `c/bench.c` uses (`--runs`
  changes it; the paper's run used more, see [Results](#results)). Ringtail's
  paper averages 100 executions, which is affordable here only for small N.
- **Warm-up:** every process first spins for 0.3 s, so the core has left its
  idle state. Runs with N <= 64 are preceded by one discarded run (an extra
  `xtest` process, an extra Ringtail iteration, or `c/bench.c`'s own warm-up
  session).
- **Order:** at each N the implementations take turns, and the order rotates
  with N, so drift in machine state (heat on a fanless laptop, background
  work) does not fall on one implementation.
- **KeyGen** is reported as the dealer's total, and as total ÷ N. Threshold
  Raccoon's harness prints only total ÷ N, under the name KeyGen.
- **Online** is the message-dependent part of signing per party:
  - L-HBTS: Sign1 and Sign2, since Sign1 hashes the message;
  - Threshold Raccoon: all three rounds;
  - Ringtail: Sign2 online only, since Sign1 and the Sign2 preprocessing (MAC
    checks, hashing the round-1 messages, the full-rank test) do not depend on
    the message (Ringtail paper, Sec. 4.3).

## What the patches change

Neither patch changes any timed code. The patch files are not distributed with
this repository. To recreate one, make the changes below in a checkout at the
pinned commit (see `PINNED` in `compare.py`) and save its `git diff` as
`patches/<name>`.

- **`ec24-thrc-arm64.patch`:**
  - the Makefile uses `-DRACC_AVX2 -march=native` on x86-64 as published, and
    otherwise the portable C paths with `-mcpu=native`;
  - the test driver uses `getentropy` on macOS, which has no `getrandom`;
  - the driver spins for 0.3 s before key generation.
- **`ringtail-per-run.patch`:** the local driver prints one `RUN` line per
  iteration, with its per-party means and its verification result, so failed
  iterations can be dropped. It also spins for 0.3 s first.

## Caveats

- **No x86 vector hashing on ARM:** both other implementations lose their
  AVX2 Keccak or BLAKE3 code on ARM. Threshold Raccoon then runs its portable
  C Keccak, and the BLAKE3 library that Ringtail uses has assembly only for
  amd64. Our portable build (`KECCAK=portable`) is therefore the like-for-like
  row; the SHA3-instruction build shows what this CPU's hardware Keccak adds.
- **Threshold Raccoon's failed runs:**
  - About one run in seven fails after signing (67 of 496 attempts in the run
    above): `thrc_decode_sig` loads the next byte as soon as a byte is used up,
    so a signature whose encoding ends exactly on a byte boundary fails to
    decode (it returns 0), and Verify then rejects it. The repository's own
    README example shows this.
  - Less often (19 of 496), `thrc_combine` reports a norm-bound failure. One
    appears in the project's own published N = 1024 run (`dat/u2-1024.txt`).
  - Both happen outside the timed signing rounds; such runs are dropped and
    replaced, up to twice the requested number of attempts.
- **Ringtail's iterations repeat one session:** every iteration recreates the
  same keys from an all-zero dealer seed, and its Sign1 randomness comes from a
  hash of the key share, so iterations repeat the same work.
- **Published Ringtail comparison:** the Ringtail paper's Table 4 does not
  re-run Threshold Raccoon. Its tRaccoon rows are the cycle counts of the
  Threshold Raccoon paper's Table 2 divided by 2.1, and their Gen entries are
  per signer (total ÷ T), while Ringtail's own are totals.
- **Background load:** single-core timings are sensitive to other work on the
  machine. Results record the load average before each measurement; for final
  numbers, close other applications and let any cloud sync finish first.
