# HBTS parameter toolkit

> **Copy.** This directory is a copy of `parameters/toolkit/` in the paper
> repository (`writing/lattice-hbts`, commit `2e0cb9c`, copied on
> 2026-12-16). The paper repository holds the working copy;
> update this copy from it rather than editing both. The Go prototype reads
> `results/correctness-128/paper-rows.json` from here.
>
> The `../estimation/` archive mentioned below (pinned lattice estimator and
> reference data, about 150 MB) is not copied. Without it you can derive bounds
> and sizes and regenerate the tables from `results/`, and 41 of the 47 tests
> pass; rerunning the hardness estimates and the six `Archived*` tests need the
> archive, or the estimator at the commit given below.

This directory holds the maintained parameter calculations for the lattice HBTS scheme. It derives noise widths, norm bounds, rounding parameters and sizes from a configuration file, checks them, and compares MLWE and MSIS attack costs from the pinned lattice estimator with the targets. The archive in `../estimation/` is read-only: the toolkit reads its estimator and reference data and checks that no archived file changes during a run.

Names follow the write-up: γ_c is `gamma_c`, (n, m) are `n` and `m`, s₀ and s₁ are the nonce widths as standard deviations, and so on. `docs/bounds.md` has the full symbol table, including the old names used in archived records.

Full-loss calculations use the October model: ordinary MSIS with the forking-lemma square-root loss and its runtime allowances. That model's bound is conditional on the attack-cost model; it is not a proof of hardness.

## Running

Use Python 3.8 or later; the arithmetic and reports need no extra packages. Fresh attack estimates need SageMath 10.8 as `sage` on `PATH`, and timed attacks need macOS, Linux or WSL. From the repository root:

```bash
python3 parameters/toolkit/run.py test          # reference tests
python3 parameters/toolkit/run.py comparisons   # recompute the archived comparison studies
python3 parameters/toolkit/run.py all           # tests, comparisons, fresh estimates, verification
```

`all` estimates nine attacks for each of the ten configured parameter sets, with 120 seconds per attack, so it can take about three hours. `search` is a separate command.

Each command except `test` writes a new directory under `runs/` (or `--out PATH`, which must not exist). Read `summary.json` first, then `report.md`. `verification.json` has every check and derived value at full precision, `estimates-N.json` the raw attack results, `source-hashes.json` the toolkit code and inputs, and `archive-before.json`/`archive-after.json` the archive hashes. Use `--archive PATH` if the archive is elsewhere.

## Paper model

`python3 parameters/toolkit/run.py paper` derives parameters for L-HBTS and L-HBTSopt **as written in the paper**, independently of the archived A–E studies below. It differs from them in several ways:
- it uses Gaussian keys of width σ_sk;
- it applies Table 2's Gaussian-sum bounds, with no smoothing floors;
- it reads the hardness targets from the two unforgeability theorems and `lem:selftarget-msis-hardness`;
- it covers both schemes.

The rows are listed in `configs/paper_settings.json`: query profile × loss model × scheme × N. There are 40 rows by default, run in parallel Sage workers.

Correctness has a separate `correctness_bits` target (128 by default). `kappa_cor`
is 129 for L-HBTS and 130 for L-HBTSopt. The model checks the exact union bound
`2^-Ds + events*2^-kappa_cor <= 2^-correctness_bits`, with one or three random
tail events. These settings do not change the security tail `t`, Gaussian
widths, or hardness targets. The response uses the Euclidean Gaussian-sum
tail; the hint uses the coefficientwise tail over `dn` coefficients, plus the
same deterministic key bound. All rounding errors remain `2^nu - 1`.

Each row runs in three stages:
1. **Screening.** It enumerates α, the key standard deviation, n, m, q (the largest NTT prime below 2^k), ν₁ and ν₂. It discards candidates that fail an arithmetic check or the closed-form versions of the estimator's uSVP and Euclidean-SIS formulas, then ranks the rest by signature bytes + 0.1 × one signer's communication.
2. **Confirmation.** It runs the pinned estimator on the ranked candidates in order: first `usvp`, `dual` and the two SIS radii, then the full attack list. The first candidate that passes is reported.
3. **Public-key rounding (L-HBTSopt).** For the confirmed candidate, `paper_search.compress_pk` bisects for the largest ν_pk (bits dropped from t) that keeps β_h unchanged and still passes. It re-estimates only the two SIS radii and reuses the MLWE estimates. The other parameters are unchanged.

To recheck all original tuples and search for improvements, use:

```sh
python3 parameters/toolkit/run.py paper \
  --baseline parameters/toolkit/configs/paper_baseline.json \
  --estimator /path/to/lattice-estimator --out /path/to/new-run
```

`--estimator` accepts a clean standalone checkout at commit
`53da5982597709ba0fdf94ea37a84d822310fd84`; this paper-only workflow does not
need the legacy archive. Put Sage on `PATH`. Sage 10.7 also runs this pinned
estimator; set `SAGE_MAXIMA_FAS` to its Maxima library if needed. The original
archive workflow remains available through `--archive`.

With `--baseline`, each row first confirms the original tuple using the new
bounds and the full attack list. It then searches for a lower selection cost,
retaining the confirmed baseline if no improvement passes. Both records are
saved, so fixed-tuple savings and search gains can be distinguished. The
search retains 200 candidates, tries at most 25 after screening, and considers
the three largest hint-feasible values of ν₂ for each ν₁. It is a heuristic,
not a certificate of global optimality. A timeout or missing attack result
does not count as a passing estimate.

The arithmetic tests run without Sage or the archive:

```sh
python3 -B -m unittest discover -s parameters/toolkit/tests -p test_paper_model.py
```

After a completed search, recheck the saved arithmetic and full attack evidence
and export compact results without Sage:

```sh
python3 -B parameters/toolkit/audit_paper.py --run /path/to/run --out /path/to/new-export
```

The export includes the selected and fixed tables, exact bounds and attack
results, a byte-level savings report, and source hashes. It rejects missing
attacks, stale arithmetic, failed checks, and a selected cost above the baseline.

Two loss models:
- **`no_loss`.**
  - MLWE ≥ κ bits.
  - MSIS ≥ κ bits at radius β_msis (self-target MSIS read as MSIS).
  - log₂|C| ≥ κ and η = 2^-κ.
  - Every top-level term of the theorem's bound is ≤ 1 with Adv_X = 2^-κ_X.
- **`with_loss`.**
  - The requirement is Adv ≤ t·2^-κ for every t ≤ 2^κ.
  - It assumes Adv_X(t) ≤ t·2^-κ_X, with hash-query counts min(t, Q_max).
  - Self-target MSIS goes through the forking lemma: radius 2β_msis, √ loss.
  - The targets come from `paper_model.required_bits`.
  - After estimation, the total bound, including the pairwise-seed terms with
    256-bit seeds (`paper_model.log2_total`), must also be ≤ t·2^-κ.

Two query profiles:
- **`literature`:** Q_H = 2^60, as in Ringtail and TalonG.
- **`runtime`:** Q_H ≤ t ≤ 2^κ.

The no-loss model does not check the pairwise-seed terms: with 256-bit seeds
they are below 2^-100 in every setting.

Outputs go to `runs/<timestamp>/`:
- `paper-rows.json`: every attempt with its exact record and attack results.
- `report.md`
- `tables.tex`: the LaTeX tables used in the paper.
- `row-NN.log`
- With `--baseline`: `fixed-rows.json`, `fixed-tables.tex`, and `savings.md`
  separate fixed-tuple savings from the selected search results.

Finite MLWE estimates are shared across workers in `paper-attack-cache/`,
keyed by the full instance, estimator-source digest, Sage version, attack,
cost model and timeout policy. SIS is rerun at each new radius. Set
`HBTS_PAPER_CACHE` to use a different cache directory. Failed and timed-out
attacks are never reused as evidence.

The files are `paper_model.py` (formulas, targets, sizes, approximations), `paper_search.py` (screening and confirmation), `paper_report.py` (report and tables) and `tests/test_paper_model.py`.

## Files

| File | Contents |
|---|---|
| `bounds.py` | Bound formulas: shift bound, widths, Rényi loss, response bounds, fork-model targets and rate terms, collision bound, comparison formulas. |
| `parameters.py` | Configuration validation, rounding and hint bounds, codec sizes, and the parameter record. |
| `verify.py` | The estimator adapter (`estimate_attacks`) and the checks (`verify_parameters`, which never starts attacks). |
| `search.py` | Search over explicitly listed values. |
| `reporting.py` | JSON input and output, the archived-name table, archive hashes, reports, and the legacy reproduction. |
| `run.py` | Command-line entry point; starts one Sage worker per attack estimate. |
| `docs/bounds.md` | Symbol table, formula sources, and check coverage. |
| `tests/test_parameters.py` | Reference tests against the archive, plus rejection and boundary cases. |

## Configurations

`configs/studies.json` lists the parameter files, and `configs/comparisons.json` selects the comparison studies. A parameter file is a JSON list of objects; a custom file may hold a single object.

- `full_loss_msis.json` holds October A–E under `ordinary_msis_fork_v1`. Its derived fields reproduce the archived 120-digit audit exactly.
- `no_loss.json` holds A–E under `no_loss_v1`, which compares raw attack costs with the targets. D and E keep their saved widths (`nonce_policy: fixed`). A–C were re-derived on 6 November 2026 for the write-up's full challenge set with κ_c = γ_c; see `study_version`.

To change parameters, copy a configuration and edit its fields. The fields are:

- `d`, `n`, `m`, `q`, `gamma_c`: ring degree, matrix dimensions, modulus and challenge weight.
- `nu_1`, `nu_2`: bits dropped in rounds one and two.
- `log_Q_Hb`, `log_Q_2`, `log_Q_1`: base-two query bounds for H_b, Sign₂ and Sign₁. In this model Q_{H_c} = Q_{H_b}.
- `N`: maximum number of signers; must be a power of two.
- `policy`: `r2` or `factor2`, the width allocation (see `WIDTH_POLICIES` in `bounds.py`).
- `alpha`: integer Rényi order, at least two.
- `log_eta_inv`: the cutoff η = 2^-160; only 160 is supported.
- `proof_model`: `ordinary_msis_fork_v1` or `no_loss_v1`.
- `nonce_policy`: `derived` (default) or `fixed`, which reads `s_0` and `s_1`.
- `requirements`: `security_bits`, `correctness_bits`, `collision_bits`, `chal_entropy_bits`, optional `require_ntt`, and optional `*_max` size limits.
- `attack_policy`: attack names and the per-attack timeout.
- `search_ranges`: lists of values for `n`, `m`, `q`, `gamma_c`, `nu_1`, `nu_2`.

Unknown keys are rejected, so a configuration that still uses archived names (`k`, `tau`, `nuf`, …) fails with a pointer to `docs/bounds.md`. The derivation supports CBD2 secrets and errors, the full fixed-weight challenge set, the audited 160-bit cutoff, and odd moduli below 2^64. Widths are standard deviations; the write-up's σ_r is √(2π)·s₀.

The Gaussian and product-tail studies recompute saved tuples at fixed layouts. They do not infer Gaussian hardness from CBD2 costs or run a new Gaussian search, and the combined-bound study reports approximate main-block savings, not final signature sizes.

## Verify and search

```bash
# One configuration object with its matching saved evidence.
python3 parameters/toolkit/run.py verify --config my_parameters.json --estimates my_estimates.json

# Without evidence the arithmetic is checked and the attack checks are UNKNOWN.
python3 parameters/toolkit/run.py verify --config my_parameters.json

# Search the listed values.
python3 parameters/toolkit/run.py search --config my_parameters.json

# Short limits exercise the timeout handling; they are not an attack audit.
python3 parameters/toolkit/run.py all --timeout 1
```

Saved evidence must match the exact instance, MSIS radius, distributions, proof model, estimator revision, cost model and attack policy, and the timeout is part of the policy. `--estimates` requires exactly one configuration object.

`search` names each candidate after the values it varies, for example `A[nu_1=24,nu_2=30]`. It checks the arithmetic of every candidate, then estimates attacks in order of the write-up's selection cost, signature bytes plus 0.1 times one signer's communication, and stops at the first candidate that passes. The result is local to the listed values, with no claim of global optimality, and the command exits with 0 when every searched configuration found a passing candidate.

## Statuses

- `PASS`: the check meets its target under the declared assumptions.
- `FAIL`: the check misses its target, or the supplied evidence does not match.
- `UNKNOWN`: evidence is missing, an attack failed or timed out, the estimator returned a non-finite cost, or the margin is below the numerical precision.

A set passes only when every check passes. Errors, timeouts and non-finite costs never count as passes; in particular, the `rop = ∞` that Arora–GB returns when it finds no feasible attack is UNKNOWN. `run.py` exits with 0 when the requested workflow passed and with 2 otherwise, including operational errors.

## Estimator and licenses

The adapter uses Martin Albrecht's `malb/lattice-estimator` at commit `53da5982597709ba0fdf94ea37a84d822310fd84`, kept in `../estimation/research/lattice-estimator/`. The archive manifest is checked before any work starts. The adapter uses classical ADPS16 costs, GSA for primal attacks, and Euclidean SIS; it applies the historical numerical workarounds in memory and restores them afterwards. Set `SAGE_MAXIMA_FAS` if Maxima is not at the macOS app's default location. Sources and license notices stay in the archive, and Sage runtime caches are kept inside each run directory.

Attack estimates model known attacks; they are not lower bounds on all attacks, and the unstructured LWE and SIS estimates do not analyze attacks that use the module structure.
