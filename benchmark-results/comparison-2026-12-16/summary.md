# Full-threshold comparison

Mac16,12, Apple M4, macOS 27.2.1; power: Now drawing from 'AC Power'; started 2026-12-17 05:45 UTC; load average at start 2.16 / 2.93 / 2.70.

T = N, all N parties sign, serially on one core. Per-party times are means over the runs that verified; "Online" is the message-dependent part (all rounds for L-HBTS and Threshold Raccoon; Sign2 online for Ringtail). Rounds are listed in protocol order. KeyGen is the dealer's total, and its total ÷ N.

L-HBTS rows use the paper's parameters for Q_H = 2^60 without reduction losses (Table 6) unless marked: "losses" rows use Table 7, with reduction losses, and "Q_H ≤ t_A" rows the second query-count setting.

## N = T = 4

| Implementation | Runs kept | KeyGen | KeyGen ÷ N | Rounds per party | Signing per party | Online per party | Combine | Verify |
|---|---|---|---|---|---|---|---|---|
| L-HBTSopt (SHA3 instr.) | 100 of 100 | 1.47 ms | 366.6 µs | 1.46 ms + 113.5 µs | 1.57 ms | 1.57 ms | 62.3 µs | 56.0 µs |
| L-HBTSopt, losses (SHA3 instr.) | 100 of 100 | 3.23 ms | 806.4 µs | 3.01 ms + 203.8 µs | 3.21 ms | 3.21 ms | 147.2 µs | 135.2 µs |
| L-HBTSopt, Q_H ≤ t_A (SHA3 instr.) | 100 of 100 | 1.55 ms | 388.4 µs | 1.51 ms + 117.7 µs | 1.63 ms | 1.63 ms | 69.4 µs | 61.4 µs |
| L-HBTSopt, losses, Q_H ≤ t_A (SHA3 instr.) | 100 of 100 | 4.04 ms | 1.01 ms | 4.52 ms + 252.2 µs | 4.78 ms | 4.78 ms | 190.3 µs | 177.9 µs |
| L-HBTS (SHA3 instr.) | 100 of 100 | 1.49 ms | 371.4 µs | 1.43 ms + 254.3 µs | 1.69 ms | 1.69 ms | 32.7 µs | 64.3 µs |
| L-HBTSopt (portable) | 100 of 100 | 1.56 ms | 390.1 µs | 1.56 ms + 197.6 µs | 1.76 ms | 1.76 ms | 70.4 µs | 63.7 µs |
| L-HBTSopt, losses (portable) | 100 of 100 | 3.39 ms | 846.4 µs | 3.28 ms + 324.8 µs | 3.60 ms | 3.60 ms | 167.2 µs | 153.0 µs |
| L-HBTSopt, Q_H ≤ t_A (portable) | 100 of 100 | 1.65 ms | 411.5 µs | 1.65 ms + 201.9 µs | 1.85 ms | 1.85 ms | 76.5 µs | 69.3 µs |
| L-HBTSopt, losses, Q_H ≤ t_A (portable) | 100 of 100 | 4.48 ms | 1.12 ms | 4.88 ms + 400.5 µs | 5.28 ms | 5.28 ms | 212.9 µs | 195.8 µs |
| L-HBTS (portable) | 100 of 100 | 1.51 ms | 377.6 µs | 1.56 ms + 430.5 µs | 1.99 ms | 1.99 ms | 38.1 µs | 76.7 µs |
| Threshold Raccoon | 100 of 113 | 299.0 µs | 74.7 µs | 1.03 ms + 88.7 µs + 324.7 µs | 1.45 ms | 1.45 ms | 175.3 µs | 165.3 µs |

Dropped: Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README)

## N = T = 16

| Implementation | Runs kept | KeyGen | KeyGen ÷ N | Rounds per party | Signing per party | Online per party | Combine | Verify |
|---|---|---|---|---|---|---|---|---|
| L-HBTSopt (SHA3 instr.) | 100 of 100 | 4.34 ms | 271.0 µs | 1.57 ms + 493.8 µs | 2.07 ms | 2.07 ms | 107.4 µs | 63.0 µs |
| L-HBTSopt, losses (SHA3 instr.) | 100 of 100 | 8.37 ms | 523.3 µs | 3.05 ms + 867.3 µs | 3.92 ms | 3.92 ms | 229.8 µs | 140.7 µs |
| L-HBTSopt, Q_H ≤ t_A (SHA3 instr.) | 100 of 100 | 4.42 ms | 276.2 µs | 1.57 ms + 493.5 µs | 2.07 ms | 2.07 ms | 107.6 µs | 62.7 µs |
| L-HBTSopt, losses, Q_H ≤ t_A (SHA3 instr.) | 100 of 100 | 10.78 ms | 674.1 µs | 4.66 ms + 1.09 ms | 5.75 ms | 5.75 ms | 295.2 µs | 184.3 µs |
| L-HBTS (SHA3 instr.) | 100 of 100 | 3.98 ms | 249.0 µs | 1.52 ms + 1.02 ms | 2.54 ms | 2.54 ms | 77.8 µs | 70.1 µs |
| L-HBTSopt (portable) | 100 of 100 | 4.14 ms | 259.0 µs | 1.68 ms + 907.1 µs | 2.59 ms | 2.59 ms | 116.3 µs | 69.9 µs |
| L-HBTSopt, losses (portable) | 100 of 100 | 8.43 ms | 526.8 µs | 3.30 ms + 1.50 ms | 4.80 ms | 4.80 ms | 249.7 µs | 155.8 µs |
| L-HBTSopt, Q_H ≤ t_A (portable) | 100 of 100 | 4.52 ms | 282.8 µs | 1.70 ms + 906.9 µs | 2.60 ms | 2.60 ms | 116.7 µs | 70.0 µs |
| L-HBTSopt, losses, Q_H ≤ t_A (portable) | 100 of 100 | 11.50 ms | 718.8 µs | 5.01 ms + 1.85 ms | 6.86 ms | 6.86 ms | 319.6 µs | 202.2 µs |
| L-HBTS (portable) | 100 of 100 | 4.09 ms | 255.8 µs | 1.62 ms + 1.83 ms | 3.45 ms | 3.45 ms | 82.3 µs | 78.8 µs |
| Threshold Raccoon | 100 of 126 | 1.01 ms | 63.2 µs | 1.30 ms + 349.9 µs + 1.15 ms | 2.80 ms | 2.80 ms | 205.4 µs | 165.3 µs |

Dropped: Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README)

## N = T = 64

| Implementation | Runs kept | KeyGen | KeyGen ÷ N | Rounds per party | Signing per party | Online per party | Combine | Verify |
|---|---|---|---|---|---|---|---|---|
| L-HBTSopt (SHA3 instr.) | 100 of 100 | 26.78 ms | 418.4 µs | 1.55 ms + 2.25 ms | 3.79 ms | 3.79 ms | 249.4 µs | 61.1 µs |
| L-HBTSopt, losses (SHA3 instr.) | 100 of 100 | 52.86 ms | 825.9 µs | 3.23 ms + 4.00 ms | 7.23 ms | 7.23 ms | 562.8 µs | 152.6 µs |
| L-HBTSopt, Q_H ≤ t_A (SHA3 instr.) | 100 of 100 | 28.63 ms | 447.3 µs | 1.61 ms + 2.21 ms | 3.83 ms | 3.83 ms | 269.8 µs | 65.5 µs |
| L-HBTSopt, losses, Q_H ≤ t_A (SHA3 instr.) | 100 of 100 | 68.70 ms | 1.07 ms | 4.88 ms + 4.98 ms | 9.86 ms | 9.86 ms | 711.7 µs | 196.7 µs |
| L-HBTS (SHA3 instr.) | 100 of 100 | 27.28 ms | 426.3 µs | 1.54 ms + 4.29 ms | 5.84 ms | 5.84 ms | 270.6 µs | 78.1 µs |
| L-HBTSopt (portable) | 100 of 100 | 27.74 ms | 433.4 µs | 1.68 ms + 4.15 ms | 5.84 ms | 5.84 ms | 260.3 µs | 67.2 µs |
| L-HBTSopt, losses (portable) | 100 of 100 | 59.13 ms | 923.9 µs | 3.44 ms + 6.98 ms | 10.42 ms | 10.42 ms | 579.8 µs | 165.8 µs |
| L-HBTSopt, Q_H ≤ t_A (portable) | 100 of 100 | 30.25 ms | 472.6 µs | 1.72 ms + 4.11 ms | 5.83 ms | 5.83 ms | 280.0 µs | 72.1 µs |
| L-HBTSopt, losses, Q_H ≤ t_A (portable) | 100 of 100 | 69.16 ms | 1.08 ms | 5.28 ms + 8.59 ms | 13.87 ms | 13.87 ms | 732.6 µs | 213.2 µs |
| L-HBTS (portable) | 100 of 100 | 28.09 ms | 438.9 µs | 1.70 ms + 7.85 ms | 9.55 ms | 9.55 ms | 284.4 µs | 88.4 µs |
| Threshold Raccoon | 100 of 120 | 9.24 ms | 144.4 µs | 2.28 ms + 1.39 ms + 4.48 ms | 8.16 ms | 8.16 ms | 338.1 µs | 165.4 µs |

Dropped: Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README)

## N = T = 256

| Implementation | Runs kept | KeyGen | KeyGen ÷ N | Rounds per party | Signing per party | Online per party | Combine | Verify |
|---|---|---|---|---|---|---|---|---|
| L-HBTSopt (SHA3 instr.) | 100 of 100 | 332.44 ms | 1.30 ms | 1.59 ms + 9.10 ms | 10.70 ms | 10.70 ms | 895.9 µs | 66.5 µs |
| L-HBTSopt, losses (SHA3 instr.) | 100 of 100 | 624.73 ms | 2.44 ms | 3.20 ms + 16.19 ms | 19.39 ms | 19.39 ms | 1.82 ms | 153.3 µs |
| L-HBTSopt, Q_H ≤ t_A (SHA3 instr.) | 100 of 100 | 332.54 ms | 1.30 ms | 1.61 ms + 9.11 ms | 10.72 ms | 10.72 ms | 902.0 µs | 66.8 µs |
| L-HBTSopt, losses, Q_H ≤ t_A (SHA3 instr.) | 100 of 100 | 778.82 ms | 3.04 ms | 4.84 ms + 19.97 ms | 24.82 ms | 24.82 ms | 2.30 ms | 196.2 µs |
| L-HBTS (SHA3 instr.) | 100 of 100 | 317.71 ms | 1.24 ms | 1.58 ms + 17.53 ms | 19.10 ms | 19.10 ms | 1.04 ms | 83.2 µs |
| L-HBTSopt (portable) | 100 of 100 | 334.98 ms | 1.31 ms | 1.71 ms + 16.76 ms | 18.47 ms | 18.47 ms | 968.2 µs | 73.8 µs |
| L-HBTSopt, losses (portable) | 100 of 100 | 620.89 ms | 2.43 ms | 3.42 ms + 28.33 ms | 31.74 ms | 31.74 ms | 1.85 ms | 166.7 µs |
| L-HBTSopt, Q_H ≤ t_A (portable) | 100 of 100 | 333.93 ms | 1.30 ms | 1.72 ms + 16.76 ms | 18.48 ms | 18.48 ms | 961.5 µs | 72.8 µs |
| L-HBTSopt, losses, Q_H ≤ t_A (portable) | 100 of 100 | 786.15 ms | 3.07 ms | 5.27 ms + 33.70 ms | 38.97 ms | 38.97 ms | 2.35 ms | 215.3 µs |
| L-HBTS (portable) | 100 of 100 | 318.29 ms | 1.24 ms | 1.68 ms + 31.62 ms | 33.30 ms | 33.30 ms | 1.26 ms | 95.5 µs |
| Threshold Raccoon | 100 of 127 | 127.10 ms | 496.5 µs | 6.13 ms + 5.57 ms + 17.80 ms | 29.50 ms | 29.50 ms | 958.3 µs | 165.5 µs |

Dropped: Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_combine, thrc_verify; Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README); Threshold Raccoon: thrc_verify (signature decoding failed; see README)

## N = T = 1024

| Implementation | Runs kept | KeyGen | KeyGen ÷ N | Rounds per party | Signing per party | Online per party | Combine | Verify |
|---|---|---|---|---|---|---|---|---|
| L-HBTSopt (SHA3 instr.) | 10 of 10 | 4.89 s | 4.78 ms | 1.59 ms + 37.32 ms | 38.90 ms | 38.90 ms | 3.41 ms | 66.8 µs |
| L-HBTSopt, losses (SHA3 instr.) | 10 of 10 | 9.28 s | 9.06 ms | 3.26 ms + 68.24 ms | 71.50 ms | 71.50 ms | 7.16 ms | 160.2 µs |
| L-HBTSopt, Q_H ≤ t_A (SHA3 instr.) | 10 of 10 | 4.90 s | 4.78 ms | 1.62 ms + 37.29 ms | 38.91 ms | 38.91 ms | 3.39 ms | 69.3 µs |
| L-HBTSopt, losses, Q_H ≤ t_A (SHA3 instr.) | 10 of 10 | 11.20 s | 10.93 ms | 4.76 ms + 81.27 ms | 86.03 ms | 86.03 ms | 8.58 ms | 193.9 µs |
| L-HBTS (SHA3 instr.) | 10 of 10 | 4.91 s | 4.79 ms | 1.60 ms + 74.34 ms | 75.94 ms | 75.94 ms | 4.88 ms | 93.0 µs |
| L-HBTSopt (portable) | 10 of 10 | 4.90 s | 4.78 ms | 1.74 ms + 68.21 ms | 69.95 ms | 69.95 ms | 3.44 ms | 73.4 µs |
| L-HBTSopt, losses (portable) | 10 of 10 | 9.28 s | 9.06 ms | 3.49 ms + 117.38 ms | 120.86 ms | 120.86 ms | 7.26 ms | 173.8 µs |
| L-HBTSopt, Q_H ≤ t_A (portable) | 10 of 10 | 4.90 s | 4.79 ms | 1.74 ms + 68.21 ms | 69.94 ms | 69.94 ms | 3.43 ms | 72.6 µs |
| L-HBTSopt, losses, Q_H ≤ t_A (portable) | 10 of 10 | 11.21 s | 10.94 ms | 5.12 ms + 136.53 ms | 141.64 ms | 141.64 ms | 8.50 ms | 210.3 µs |
| L-HBTS (portable) | 10 of 10 | 4.91 s | 4.80 ms | 1.73 ms + 134.75 ms | 136.48 ms | 136.48 ms | 5.01 ms | 101.8 µs |
| Threshold Raccoon | 10 of 10 | 2.01 s | 1.96 ms | 21.70 ms + 22.95 ms + 76.86 ms | 121.51 ms | 121.51 ms | 11.09 ms | 170.5 µs |

