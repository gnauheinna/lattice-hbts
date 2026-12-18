# Full-threshold comparison

Mac16,12, Apple M4, macOS 27.2.1; power: Now drawing from 'AC Power'; started 2026-12-17 10:44 UTC; load average at start 1.89 / 1.83 / 1.84.

T = N, all N parties sign, serially on one core. Per-party times are means over the runs that verified; "Online" is the message-dependent part (all rounds for L-HBTS and Threshold Raccoon; Sign2 online for Ringtail). Rounds are listed in protocol order. KeyGen is the dealer's total, and its total ÷ N.

L-HBTS rows use the paper's parameters for Q_H = 2^60 without reduction losses (Table 6) unless marked: "losses" rows use Table 7, with reduction losses, and "Q_H ≤ t_A" rows the second query-count setting.

## N = T = 4

| Implementation | Runs kept | KeyGen | KeyGen ÷ N | Rounds per party | Signing per party | Online per party | Combine | Verify |
|---|---|---|---|---|---|---|---|---|
| Ringtail | 50 of 50 | 3.00 ms | 750.0 µs | 9.56 ms + 54.75 ms + 2.48 ms | 66.79 ms | 2.48 ms | 51.2 µs | 685.2 µs |

## N = T = 16

| Implementation | Runs kept | KeyGen | KeyGen ÷ N | Rounds per party | Signing per party | Online per party | Combine | Verify |
|---|---|---|---|---|---|---|---|---|
| Ringtail | 50 of 50 | 5.82 ms | 363.7 µs | 21.10 ms + 75.59 ms + 7.78 ms | 104.47 ms | 7.78 ms | 66.9 µs | 668.0 µs |

## N = T = 64

| Implementation | Runs kept | KeyGen | KeyGen ÷ N | Rounds per party | Signing per party | Online per party | Combine | Verify |
|---|---|---|---|---|---|---|---|---|
| Ringtail | 20 of 20 | 17.00 ms | 265.7 µs | 68.18 ms + 171.91 ms + 28.09 ms | 268.18 ms | 28.09 ms | 134.1 µs | 679.0 µs |

## N = T = 256

| Implementation | Runs kept | KeyGen | KeyGen ÷ N | Rounds per party | Signing per party | Online per party | Combine | Verify |
|---|---|---|---|---|---|---|---|---|
| Ringtail | 4 of 4 | 70.33 ms | 274.7 µs | 261.54 ms + 563.80 ms + 110.24 ms | 935.59 ms | 110.24 ms | 301.5 µs | 611.7 µs |

## N = T = 1024

| Implementation | Runs kept | KeyGen | KeyGen ÷ N | Rounds per party | Signing per party | Online per party | Combine | Verify |
|---|---|---|---|---|---|---|---|---|
| Ringtail | 2 of 2 | 434.32 ms | 424.1 µs | 1.07 s + 2.13 s + 435.62 ms | 3.64 s | 435.62 ms | 1.68 ms | 621.7 µs |

