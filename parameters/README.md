# Parameter search for L-HBTS

This directory computes the L-HBTS parameters in Tables 6 and 7 of the paper. Attack costs come from the [lattice estimator](https://github.com/malb/lattice-estimator). In the code the scheme is called `lhbts_opt`. Notation follows the paper.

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

## Saved results

`results/correctness-128/` is the κ = 128 run behind Tables 6 and 7, so the
attack results can be checked without rerunning Sage. `paper-rows.json` has,
for every row, the selected tuple and the fixed tuple from
`configs/paper_baseline.json`, each with its lattice-estimator attack results;
`tables.tex` and `report.md` are the tables built from it. The run predates the
removal of the earlier variant, so it also has rows for that variant
(`lhbts/...`); the paper's rows are the `lhbts_opt/...` ones, and their selected
tuples are the parameters in `lhbts/paper.py`. `provenance.json` hashes the
sources as they were at the time of the run; the tests above recheck every
`lhbts_opt` row against the current model and the targets.

## Files

| File | Contents |
|---|---|
| `paper_model.py` | Formulas, targets, sizes and approximations of the paper model. |
| `paper_search.py` | Screening, confirmation and public-key rounding. |
| `paper_report.py` | Reports and LaTeX tables. |
| `audit_paper.py` | Rechecks a completed run and exports it without Sage. |
| `verify.py` | Runs the lattice estimator's attacks, each with a time limit. |
| `reporting.py` | JSON input and output, file hashes, and run directories. |
| `run.py` | Command-line entry point; starts one Sage worker per table row. |
| `configs/` | `paper_settings*.json`, the settings for κ = 128, 192 and 256; `paper_baseline.json`, the fixed tuples for `--baseline`. |
| `results/correctness-128/` | The saved κ = 128 run behind Tables 6 and 7 (see [Saved results](#saved-results)). |
| `tests/test_paper_model.py` | Arithmetic tests for the paper model, and a recheck of the saved run. |

## Notes

- `configs/paper_settings_192_d512.json` and `configs/paper_settings_256.json` are additional settings that the paper does not use.
