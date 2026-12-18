# Paper-model parameter study

Each row: the first ranked candidate confirmed by the full attack list, or the rechecked fixed tuple if no cheaper candidate passed. The ranking is signature bytes + 0.1 x communication. This heuristic search does not establish global optimality. Hardness bits are the minimum over the listed attacks. Correctness uses the separate target and tail exponent in each record.

| Row | Status | (n,m) | log q | gamma_c | sd | alpha | (nu1,nu2,nu_pk) | pk B | sig B | comm B | MLWE (req) | MSIS (req) | worst term | attempts |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| lhbts/no_loss/literature/N=4 | PASS | (8,10) | 52 | 23 | 1 | 2 | (0,0,0) | 13344 | 27106 | 44928 | 134.9 (128.0) | 129.1 (128.0) | -34.2 (limit 0) | 1 |
| lhbts/no_loss/literature/N=16 | PASS | (8,10) | 54 | 23 | 1 | 2 | (0,0,0) | 13856 | 27714 | 46656 | 128.3 (128.0) | 128.2 (128.0) | -33.3 (limit 0) | 1 |
| lhbts/no_loss/literature/N=64 | PASS | (9,10) | 51 | 23 | 1 | 2 | (0,0,0) | 14720 | 29820 | 47328 | 138.6 (128.0) | 131.7 (128.0) | -35.5 (limit 0) | 1 |
| lhbts/no_loss/literature/N=256 | PASS | (9,10) | 53 | 23 | 1 | 2 | (0,0,0) | 15296 | 30460 | 49184 | 131.7 (128.0) | 131.4 (128.0) | -34.9 (limit 0) | 1 |
| lhbts/no_loss/literature/N=1024 | PASS | (10,10) | 53 | 23 | 1 | 2 | (0,0,0) | 16992 | 32663 | 52576 | 131.7 (128.0) | 144.0 (128.0) | -35.5 (limit 0) | 3 |
| lhbts_opt/no_loss/literature/N=4 | PASS | (9,9) | 50 | 23 | 2 | 2 | (38,43,33) | 4928 | 16228 | 19456 | 131.7 (128.0) | 128.2 (128.0) | -33.3 (limit 0) | 1 |
| lhbts_opt/no_loss/literature/N=16 | PASS | (10,9) | 52 | 23 | 4 | 2 | (39,45,37) | 4832 | 17039 | 20800 | 131.4 (128.0) | 139.0 (128.0) | -35.0 (limit 0) | 1 |
| lhbts_opt/no_loss/literature/N=64 | PASS | (9,10) | 53 | 23 | 1 | 2 | (33,45,33) | 5792 | 17955 | 24416 | 131.7 (128.0) | 128.2 (128.0) | -33.3 (limit 0) | 1 |
| lhbts_opt/no_loss/literature/N=256 | PASS | (10,10) | 53 | 23 | 1 | 2 | (35,46,40) | 4192 | 18599 | 24416 | 131.7 (128.0) | 135.8 (128.0) | -35.1 (limit 0) | 1 |
| lhbts_opt/no_loss/literature/N=1024 | PASS | (10,10) | 54 | 23 | 1 | 2 | (34,47,41) | 4192 | 18951 | 25408 | 128.3 (128.0) | 132.3 (128.0) | -33.4 (limit 0) | 1 |
| lhbts/with_loss/literature/N=4 | PASS | (19,15) | 57 | 41 | 1 | 16 | (0,0,0) | 34688 | 52576 | 98496 | 205.0 (197.7) | 397.7 (396.4) | -2.0 (limit -2) | 3 |
| lhbts/with_loss/literature/N=16 | PASS | (17,17) | 66 | 41 | 1 | 16 | (0,0,0) | 35936 | 53696 | 109824 | 200.6 (197.7) | 399.7 (396.4) | -2.0 (limit -2) | 3 |
| lhbts/with_loss/literature/N=64 | PASS | (19,16) | 62 | 41 | 1 | 16 | (0,0,0) | 37728 | 56392 | 109120 | 200.6 (197.7) | 405.3 (396.4) | -2.0 (limit -2) | 2 |
| lhbts/with_loss/literature/N=256 | PASS | (21,15) | 58 | 41 | 1 | 16 | (0,0,0) | 39008 | 59153 | 107648 | 200.6 (197.7) | 400.0 (396.4) | -2.0 (limit -2) | 3 |
| lhbts/with_loss/literature/N=1024 | PASS | (19,17) | 66 | 41 | 1 | 16 | (0,0,0) | 40160 | 60337 | 118272 | 200.6 (197.7) | 398.9 (396.4) | -2.0 (limit -2) | 2 |
| lhbts_opt/with_loss/literature/N=4 | PASS | (22,13) | 55 | 41 | 4 | 16 | (43,46,37) | 12704 | 25947 | 33088 | 198.6 (197.7) | 396.8 (396.4) | -2.0 (limit -2) | 1 |
| lhbts_opt/with_loss/literature/N=16 | PASS | (22,14) | 54 | 41 | 1 | 16 | (40,45,36) | 12704 | 27134 | 35776 | 200.9 (197.7) | 400.3 (396.4) | -2.0 (limit -2) | 1 |
| lhbts_opt/with_loss/literature/N=64 | PASS | (23,14) | 57 | 41 | 2 | 16 | (40,49,39) | 13280 | 27988 | 39872 | 198.9 (197.7) | 396.8 (396.4) | -2.0 (limit -2) | 4 |
| lhbts_opt/with_loss/literature/N=256 | PASS | (23,14) | 57 | 41 | 2 | 16 | (39,48,36) | 15488 | 28698 | 40608 | 198.9 (197.7) | 399.7 (396.4) | -2.0 (limit -2) | 1 |
| lhbts_opt/with_loss/literature/N=1024 | PASS | (24,14) | 59 | 41 | 4 | 16 | (39,50,42) | 13088 | 29846 | 43680 | 198.9 (197.7) | 404.4 (396.4) | -2.0 (limit -2) | 1 |
| lhbts/no_loss/runtime/N=4 | PASS | (8,10) | 53 | 23 | 1 | 2 | (0,0,0) | 13600 | 27241 | 45792 | 131.7 (130.4) | 131.1 (130.4) | -0.8 (limit 0) | 1 |
| lhbts/no_loss/runtime/N=16 | PASS | (9,10) | 50 | 23 | 1 | 2 | (0,0,0) | 14432 | 29321 | 46400 | 142.1 (130.4) | 134.0 (130.4) | -2.7 (limit 0) | 1 |
| lhbts/no_loss/runtime/N=64 | PASS | (9,10) | 52 | 23 | 1 | 2 | (0,0,0) | 15008 | 29961 | 48256 | 134.9 (130.4) | 133.7 (130.4) | -2.2 (limit 0) | 1 |
| lhbts/no_loss/runtime/N=256 | PASS | (9,10) | 56 | 23 | 2 | 2 | (0,0,0) | 16160 | 31241 | 51968 | 130.5 (130.4) | 133.2 (130.4) | -0.8 (limit 0) | 2 |
| lhbts/no_loss/runtime/N=1024 | PASS | (9,11) | 56 | 23 | 1 | 2 | (0,0,0) | 16160 | 32810 | 53760 | 139.1 (130.4) | 132.6 (130.4) | -1.9 (limit 0) | 1 |
| lhbts_opt/no_loss/runtime/N=4 | PASS | (10,9) | 50 | 23 | 2 | 2 | (39,43,32) | 5792 | 16443 | 19520 | 131.7 (130.4) | 147.2 (130.4) | -1.1 (limit 0) | 1 |
| lhbts_opt/no_loss/runtime/N=16 | PASS | (10,9) | 52 | 23 | 4 | 2 | (39,45,34) | 5792 | 17051 | 20800 | 131.4 (130.4) | 139.0 (130.4) | -1.0 (limit 0) | 1 |
| lhbts_opt/no_loss/runtime/N=64 | PASS | (10,10) | 52 | 23 | 1 | 2 | (36,45,38) | 4512 | 18221 | 23424 | 134.9 (130.4) | 141.0 (130.4) | -2.7 (limit 0) | 1 |
| lhbts_opt/no_loss/runtime/N=256 | PASS | (10,10) | 53 | 23 | 1 | 2 | (35,46,39) | 4512 | 18573 | 24416 | 131.7 (130.4) | 137.2 (130.4) | -1.1 (limit 0) | 1 |
| lhbts_opt/no_loss/runtime/N=1024 | PASS | (10,10) | 55 | 23 | 2 | 2 | (35,48,40) | 4832 | 19216 | 25760 | 132.9 (130.4) | 131.1 (130.4) | -0.6 (limit 0) | 1 |
| lhbts/with_loss/runtime/N=4 | PASS | (24,18) | 55 | 63 | 1 | 2 | (0,0,0) | 42272 | 63513 | 117920 | 270.5 (264.0) | 530.9 (527.1) | -2.0 (limit -2) | 5 |
| lhbts/with_loss/runtime/N=16 | PASS | (22,20) | 62 | 63 | 1 | 2 | (0,0,0) | 43680 | 64889 | 128960 | 267.3 (264.0) | 530.9 (527.1) | -2.0 (limit -2) | 2 |
| lhbts/with_loss/runtime/N=64 | PASS | (24,19) | 59 | 63 | 1 | 2 | (0,0,0) | 45344 | 67810 | 128384 | 266.2 (264.0) | 528.5 (527.1) | -2.0 (limit -2) | 1 |
| lhbts/with_loss/runtime/N=256 | PASS | (25,19) | 59 | 63 | 1 | 2 | (0,0,0) | 47232 | 70795 | 132160 | 266.2 (264.0) | 530.3 (527.1) | -2.0 (limit -2) | 1 |
| lhbts/with_loss/runtime/N=1024 | PASS | (22,22) | 69 | 63 | 1 | 2 | (0,0,0) | 48608 | 72235 | 147936 | 264.9 (264.0) | 528.2 (527.1) | -2.0 (limit -2) | 2 |
| lhbts_opt/with_loss/runtime/N=4 | PASS | (27,16) | 54 | 63 | 4 | 2 | (41,44,35) | 16448 | 31765 | 40608 | 266.6 (264.0) | 536.7 (527.1) | -2.0 (limit -2) | 9 |
| lhbts_opt/with_loss/runtime/N=16 | PASS | (28,17) | 55 | 63 | 2 | 2 | (40,47,34) | 18848 | 32573 | 45120 | 268.3 (264.0) | 533.8 (527.1) | -2.0 (limit -2) | 7 |
| lhbts_opt/with_loss/runtime/N=64 | PASS | (29,17) | 57 | 63 | 4 | 2 | (39,49,38) | 17664 | 33811 | 49536 | 268.1 (264.0) | 537.9 (527.1) | -2.0 (limit -2) | 5 |
| lhbts_opt/with_loss/runtime/N=256 | PASS | (29,18) | 56 | 63 | 1 | 2 | (36,48,36) | 18592 | 34921 | 52608 | 264.9 (264.0) | 544.0 (527.1) | -2.0 (limit -2) | 2 |
| lhbts_opt/with_loss/runtime/N=1024 | PASS | (28,18) | 56 | 63 | 1 | 2 | (34,46,35) | 18848 | 36320 | 53760 | 264.9 (264.0) | 530.0 (527.1) | -2.0 (limit -2) | 3 |
