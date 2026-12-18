# Parameter search for L-HBTS

This directory computes the L-HBTS parameters in Tables 6 and 7 of the paper. Attack costs come from the [lattice estimator](https://github.com/malb/lattice-estimator). In the code the scheme is called `lhbts_opt`; `lhbts` is an earlier unoptimized variant without bit-dropping that is not in the paper. Notation follows the paper; `docs/bounds.md` maps its symbols to the names in the code.

## Prerequisites

- Python 3.8 or later
- SageMath 10.7 or 10.8, as `sage` on `PATH` (on macOS, set `SAGE_MAXIMA_FAS` if Sage cannot find its Maxima library)
- macOS, Linux or WSL
- The lattice estimator at the commit we used. It is a separate project (LGPL-3.0-or-later) and is not included here:

  ```sh
  git clone https://github.com/malb/lattice-estimator
  git -C lattice-estimator checkout 53da5982597709ba0fdf94ea37a84d822310fd84
  ```

## Running Our Parameters Estimation

Run from the repository root, with `E` set to the estimator checkout:

```sh
# κ = 128
python3 parameters/run.py paper --estimator $E \
  --baseline parameters/configs/paper_baseline.json

# κ = 192
python3 parameters/run.py paper --estimator $E \
  --settings parameters/configs/paper_settings_192.json

# κ = 256, except the with-loss Q_H ≤ t_A entries (they fail here, so this exits with 2)
python3 parameters/run.py paper --estimator $E \
  --settings parameters/configs/paper_settings_256_d512.json

# κ = 256, with loss, Q_H ≤ t_A (raises the estimator's block-size limit to 4000 while it runs;
# your estimator checkout is not modified)
python3 parameters/run.py paper --estimator $E \
  --settings parameters/configs/paper_settings_256_d512_beta4000.json \
  --rows lhbts_opt/with_loss/runtime/
```

Each command writes a new directory under `parameters/runs/`. Its `tables.tex` has the entries as printed in Tables 6 and 7, and `report.md` lists the exact sizes in bytes. 

To check the arithmetic without Sage:

```sh
python3 -B -m unittest discover -s parameters/tests -p test_paper_model.py
```

## Files

| File | Contents |
|---|---|
| `paper_model.py` | Formulas, targets, sizes and approximations of the paper model. |
| `paper_search.py` | Screening, confirmation and public-key rounding. |
| `paper_report.py` | Reports and LaTeX tables. |
| `audit_paper.py` | Rechecks a completed run and exports it without Sage. |
| `bounds.py` | Bound formulas: shift bound, widths, Rényi loss, response bounds, fork-model targets and rate terms, collision bound, comparison formulas. |
| `parameters.py` | Configuration validation, rounding and hint bounds, codec sizes, and the parameter record. |
| `verify.py` | The estimator adapter (`estimate_attacks`) and the checks (`verify_parameters`, which never starts attacks). |
| `search.py` | Search over explicitly listed values. |
| `reporting.py` | JSON input and output, key renaming, directory hashes, run directories and reports. |
| `run.py` | Command-line entry point; starts one Sage worker per attack estimate. |
| `configs/` | `paper_settings*.json`, the settings for κ = 128, 192 and 256; `paper_baseline.json`, the fixed tuples for `--baseline`. |
| `results/correctness-128/` | The exported κ = 128 run. |
| `docs/bounds.md` | Symbol table, formula sources, and check coverage. |
| `tests/test_paper_model.py` | Arithmetic tests for the paper model. |
| `tests/test_parameters.py` | Configuration validation, verification and search tests. |

## Notes

- The κ = 128 settings also compute the `lhbts` entries not included in the paper.
- `configs/paper_settings_192_d512.json` and `configs/paper_settings_256.json` are additional settings that the paper does not use.
