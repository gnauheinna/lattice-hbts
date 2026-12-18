# Bounds, sources and notation

> **Paper model.** `paper_model.py` does not use the archived formulas described below. It follows the paper directly:
> - **Widths:** Table 1 (`figures/parameter-table.tex`), in the paper's s-convention, with σ_r = B_c√(2παQ₂) and σ_r′ = √(2παQ₂γ_c).
> - **B_c:** eq. `iuf-shift-cutoff`, with t = ln(Q_Hb·Q_Hc/η).
> - **Verification bounds:** β_z, β_z′ and β_h as in Table 1, with E_j = 2^{ν_j} − 1.
> - **Public-key rounding (L-HBTSopt):** t is published rounded by ν_pk bits. E_pk = γ_c(2^{ν_pk} − 1) is added to the error terms of β_z and β_h, and √(dn)·E_pk is added once more to β_z in β_msis.
> - **MSIS radius:** β_msis from Theorems 4.2/4.3.
> - **Collision term:** C(Q₁,2)·(ξ^{(ν₁)})^{dn}, with ξ^{(ν₁)} ≤ 3·2^{ν₁−1}(1/σ_r + 1/q).
> - **Targets:** `required_bits`, derived from the theorems and the forking lemma `lem:selftarget-msis-hardness`. See the README section "Paper model".
>
> The rest of this document describes the legacy A–E studies.

This document maps every calculation in the toolkit to the archived script it was taken from, and every symbol to its name in the code and in the JSON files. Archive paths are relative to `../../estimation/`. The toolkit reproduces the archived formulas and inherits their conditional hypotheses; it is not a new proof audit.

## Notation

Names follow the write-up: `lattice-hbts/main.tex`, its macros in `macros-champ.tex`, the scheme in `figures/l-hbts-opt.tex`, and the parameter section `tex_files/concrete-parameters.tex`. A few quantities exist only in the October full-loss fork model; they use the symbols of that model's report, `research/full-loss-2026-10-14/build_report.py`, and are marked "old model".

The same name is used for the Python variable, the configuration key and the output key. The last column gives the name in archived records; `reporting.PARAMETER_KEYS` translates archived records when the toolkit reads them.

| Symbol | Meaning | Toolkit name | Archived name |
|---|---|---|---|
| d | ring degree of R = Z[X]/(X^d + 1) | `d` | `degree` |
| n, m | rows and columns of A; t, ẑ₀ and h have n entries, z₁ has m | `n`, `m` | `k`, `ell` |
| q | modulus | `q` | `q` |
| γ_c | challenge weight: ChalSet = {c : ‖c‖_∞ = 1, ‖c‖₁ = γ_c} | `gamma_c` | `tau` |
| κ_c | bound on ‖Rot(c)‖_op; the toolkit sets κ_c = γ_c | (none) | `kappa` (read only by archived reproductions, as `kappa_c_archived`) |
| κ | security parameter; seeds have κ = 256 bits | `kappa` | `seed_bits` |
| \|ChalSet\| | size of the challenge set | `chal_set_size`, `log_chal_set_size` | `challenge_cardinality`, `challenge_entropy` |
| N, T | maximum number of signers, threshold | `N`, `T_range` | `amax`/`Nmax`, `threshold_range` |
| Q₁, Q₂, Q_{H_b}, Q_{H_c} | query bounds for Sign₁, Sign₂, H_b, H_c (base-two logarithms) | `log_Q_1`, `log_Q_2`, `log_Q_Hb`, `log_Q_Hc` | `log_Q1`, `log_Q2`, `log_Qb`, `log_Qc` |
| η | shift-cutoff error, 2^-160 | `log_eta_inv` = 160 (input), `log_eta` = -160 (output) | `eta_bits`, `log_epsilon_s` |
| t | cutoff tail exponent ln(Q_{H_b}\|ChalSet\|/η) | `t` | `u` |
| B_c | maximum-shift bound | `B_c`, `B_c_sq` | `Bshift`, `Bshift2` |
| s₀, s₁ | nonce widths as standard deviations; σ_r = √(2π)s₀, σ_r′ = √(2π)s₁ | `s_0`, `s_1` | `sigma0`, `sigma1` |
| η_ε | smoothing floors for s₀ and s₁ | `eta_eps_0`, `eta_eps_1` | `smoothing0`, `smoothing1` |
| α | Rényi order | `alpha` | `proof_alpha` |
| ν₁, ν₂ | bits dropped in rounds one and two | `nu_1`, `nu_2` | `nu1`, `nuf` |
| q_{ν₁}, q_{ν₂} | rounded moduli | `q_nu1`, `q_nu2` | `qnu1`, `qnuf` |
| β_z | bound on ‖(ẑ₀, z₁)‖₂, both rounding errors included | `beta_z` | `Bverify` |
| (none) | the same bound before rounding errors | `beta_z_pre` | `Bmain` |
| β_z′ | bound on ‖z₂‖₂ | `beta_z_prime` | `Blast` |
| Ĉ₀; C₀, C₁ | coefficient bounds with and without rounding errors | `C0_hat`; `C0`, `C1` | `Cverify`; `Cmain`, `Clast` |
| β_h, K_h | ‖h‖_∞ and ‖h‖₁ hint bounds | `beta_h`, `K_h` | `hint_bound`, `Kh` |
| b₀, b₁, b_h | coefficient bits for z₁, z₂ and h | `b_0`, `b_1`, `b_h` | `width0`, `width1`, `hint_bits` |
| D | main-block dimension d(n + m) | `D` | `main_dimension` |
| β | ordinary-fork extraction radius 2√(β_z² + β_z′² + γ_c) (old model) | `beta_fork` | `beta_sis` |
| v, ρ, ρ_max | energy B_c²/s₀² + γ_c/s₁², ρ = Q₂v/(2 ln 2), and its cap (old model) | `v`, `rho`, `rho_max` | `v`, `rho`, `rho_cap` |
| D_α | Rényi divergence bound α Q₂ v/2 + smoothing term (old model) | `D_alpha`, `D_alpha_sm` (smoothing term, nats) | `proof_divergence`, `smoothing_divergence` |
| g₀, x_*, P_* | log₂ 3, b − g₀, and the penalty of the old report | `log2(QUERY_FACTOR)`, `x_star`, `P_star` | `log_peak_runtime`, `penalty` |
| κ_L, κ_S | required MLWE and MSIS cost exponents (old model) | `required_mlwe_bits`, `required_msis_bits` | `required_lwe`, `required_sis` |
| ε_pre | pre-comparison error | `log_eps_pre` | `log_pre_error` |

The estimator adapter is the one place where the estimator's own LWE names appear: its secret dimension is d·m (`mlwe_secret_dim`) and its sample count is d·n (`mlwe_samples`).

## Full-loss source

`research/full-loss-2026-10-14/audit_parameters.py` is the 120-digit source of the full-loss derivation, and `research/full-loss-2026-10-14/verify_parameters.py` supplies the five-term conditional rate bound. `audited-parameters.json` holds independently saved values for A–E; the tests require every saved field to be reproduced exactly, and the five rate terms to match `parameter-validation.json`.

The fork model's rate bound has five terms: ε_pre, Q_{H_b}L_msg, L_pk + Q_{H_b}L_target, Q_{H_b}Q_{H_c}/|ChalSet|, and Q_{H_b}√(Q_{H_c}S). `fork_term_logs()` evaluates their rate maxima under the runtime allowances t_L ≤ 2³²T and t_S ≤ 2³³T. The target calculation gives each term 2^-(security_bits + 3), which is the archived 131-bit allocation at 128 bits. The verifier also checks the actual sum against `requirements.security_bits`. The result is a conditional rate bound, not an unconditional bound on advantage.

## Source map

| Calculation or check | Implementation | Source or justification |
|---|---|---|
| Challenge set size and entropy | `bounds.chal_set_size`, `noise_bounds` | Full signed fixed-weight set, as in the write-up's ChalSet. |
| Shift cutoff t and B_c | `bounds.noise_bounds` | `concrete-parameters.tex` with κ_c = γ_c; union over every fixed challenge. |
| Smoothing floors | `bounds.noise_bounds` | October `smooth0`, `smooth1`; ε₀ = ε/3 with ε = 2^-(160 + log Q₂ + log N). |
| Width allocation and flooding | `bounds.noise_bounds` | October `F`, `sig0`, `sig1`, `v`, `rho`; policies `r2` and `factor2` are explained at `WIDTH_POLICIES`. |
| Rényi loss | `bounds.noise_bounds` | October `smooth` and `divergence` at the declared order α. |
| Response norm and coefficient bounds | `bounds.response_bounds` | October `b0`, `b1`, `c0`, `c1`: four tail events, each at most 2^-130. |
| Correctness union | `verify.verify_parameters` | Sum of those four events against `requirements.correctness_bits`, using the same constants as the bounds. |
| Rounding moduli, errors, hints | `parameters.encode` | October `delta1` through `Kh`, plus explicit coverage, power-of-two and no-wrap checks. |
| Codec and byte counts | `parameters.rice_or_fixed`, `encode` | October `rice` and codec sizes. These are size bounds, not a wire-format encoder. |
| Ordinary-fork radius β | `parameters.encode` | October `beta`; MSIS rows d·n and columns d(n + m + 2). |
| Pre-errors and required exponents | `bounds.full_loss_targets` | October `mask`, `expand`, `repeat_log`, `pre`, `penalty`, `hneed`, `lneed`, `sneed`. |
| Five-term rate bound | `bounds.fork_term_logs` | October `verify_parameters.py`, `logs`. |
| Rounded commitment collision | `bounds.rounded_collision_log2` | `research/nonce-collision-revision-2026-11-04/check_rounded.py`, with Q₁ from `log_Q_1`. |
| Challenge entropy | `verify.verify_parameters` | `requirements.chal_entropy_bits` in every model; the fork model also needs its derived `required_log_chal_set_size`. |
| Modulus primality | `verify.is_prime64` | Deterministic seven-base Miller–Rabin below 2^64; larger moduli are rejected. |
| NTT congruence | `verify.verify_parameters` | q ≡ 1 mod 2d when `requirements.require_ntt` is set. |
| MLWE and MSIS costs | `verify.estimate_attacks`, `instance_record` | Archived `check_attacks.py` and `run_parameters.py`: pinned estimator, ADPS16 costs, GSA primal shape, Euclidean SIS. |

## Comparison sources

`bounds.combined_comparison()` is the `calculate()` function of `research/combined-gains-2026-11-04/calculate.py`. It compares the old and new shift bounds at fixed layouts, with key width σ_sk = 8; it does not search for new dimensions or claim security.

`bounds.root_bound()` and `product_widths()` are the pure functions of `research/product-tail-2026-11-03/parameters/calculate_comparison.py`, and `parameters.derive_product_variant()` recomputes each saved feasible tuple with the shared encoder. This reproduction reads the archived κ_c = 23 of no-loss A–C from the saved records; it is the only place where κ_c differs from γ_c.

`reporting.legacy_reproduction()` runs the five original arithmetic checks on a temporary copy of the archive, so the old scripts can write only to that copy.

## Checks and numerical precision

Each check reports its value, target, margin and status. Structural identities use exact equality. Derivation recomputes every codec and hint limit rather than accepting stored values, and validation rejects unknown configuration keys, so a configuration that still uses archived names fails with a pointer to the table above.

Integer square-root ceilings and bit lengths are exact. Derivation uses a local 120-digit Decimal context; the combined comparison uses 90 digits and the product comparison 100. A comparison within a relative 10^-100 of its target is reported as UNKNOWN. Decimal arithmetic is a high-precision numerical check, not interval arithmetic.

An estimator cost that is not finite, including the `rop = ∞` that Arora–GB returns when it finds no feasible attack, is UNKNOWN, as are errors and timeouts.
