# Correctness-bound savings

Old sizes use the original cutoffs. Fixed sizes use the new cutoffs at exactly the old tuple. Selected sizes include the new search. All sizes are bytes; signing communication is per party. The search is heuristic, with full estimator confirmation of every reported selection.

| Row | Fixed check | Old sig | Fixed sig | Fixed saving | Old/fixed/selected hint | Selected sig | Selected pk | Selected comm |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| lhbts/no_loss/literature/N=4 | PASS | 29280 | 28540 | 2.53% | 0/0/0 | 27106 | 13344 | 44928 |
| lhbts/no_loss/literature/N=16 | PASS | 29920 | 29180 | 2.47% | 0/0/0 | 27714 | 13856 | 46656 |
| lhbts/no_loss/literature/N=64 | PASS | 30560 | 29820 | 2.42% | 0/0/0 | 29820 | 14720 | 47328 |
| lhbts/no_loss/literature/N=256 | PASS | 32772 | 31991 | 2.38% | 0/0/0 | 30460 | 15296 | 49184 |
| lhbts/no_loss/literature/N=1024 | PASS | 33444 | 32663 | 2.34% | 0/0/0 | 32663 | 16992 | 52576 |
| lhbts_opt/no_loss/literature/N=4 | PASS | 17676 | 16589 | 6.15% | 62/7/11 | 16228 | 4928 | 19456 |
| lhbts_opt/no_loss/literature/N=16 | PASS | 18730 | 17727 | 5.36% | 62/7/11 | 17039 | 4832 | 20800 |
| lhbts_opt/no_loss/literature/N=64 | PASS | 19268 | 18177 | 5.66% | 122/12/6 | 17955 | 5792 | 24416 |
| lhbts_opt/no_loss/literature/N=256 | PASS | 19907 | 18836 | 5.38% | 33/4/7 | 18599 | 4192 | 24416 |
| lhbts_opt/no_loss/literature/N=1024 | PASS | 20205 | 19010 | 5.91% | 126/12/7 | 18951 | 4192 | 25408 |
| lhbts/with_loss/literature/N=4 | PASS | 55432 | 54088 | 2.42% | 0/0/0 | 52576 | 34688 | 98496 |
| lhbts/with_loss/literature/N=16 | PASS | 56584 | 55240 | 2.38% | 0/0/0 | 53696 | 35936 | 109824 |
| lhbts/with_loss/literature/N=64 | PASS | 59347 | 57969 | 2.32% | 0/0/0 | 56392 | 37728 | 109120 |
| lhbts/with_loss/literature/N=256 | PASS | 60531 | 59153 | 2.28% | 0/0/0 | 59153 | 39008 | 107648 |
| lhbts/with_loss/literature/N=1024 | PASS | 63391 | 61978 | 2.23% | 0/0/0 | 60337 | 40160 | 118272 |
| lhbts_opt/with_loss/literature/N=4 | PASS | 28626 | 27078 | 5.41% | 15/2/14 | 25947 | 12704 | 33088 |
| lhbts_opt/with_loss/literature/N=16 | PASS | 29461 | 27120 | 7.95% | 29/3/14 | 27134 | 12704 | 35776 |
| lhbts_opt/with_loss/literature/N=64 | PASS | 30642 | 28227 | 7.88% | 29/3/5 | 27988 | 13280 | 39872 |
| lhbts_opt/with_loss/literature/N=256 | PASS | 31940 | 29506 | 7.62% | 30/3/14 | 28698 | 15488 | 40608 |
| lhbts_opt/with_loss/literature/N=1024 | PASS | 32954 | 30540 | 7.33% | 30/3/15 | 29846 | 13088 | 43680 |
| lhbts/no_loss/runtime/N=4 | PASS | 29435 | 28681 | 2.56% | 0/0/0 | 27241 | 13600 | 45792 |
| lhbts/no_loss/runtime/N=16 | PASS | 30075 | 29321 | 2.51% | 0/0/0 | 29321 | 14432 | 46400 |
| lhbts/no_loss/runtime/N=64 | PASS | 31355 | 30601 | 2.40% | 0/0/0 | 29961 | 15008 | 48256 |
| lhbts/no_loss/runtime/N=256 | PASS | 32935 | 32138 | 2.42% | 0/0/0 | 31241 | 16160 | 51968 |
| lhbts/no_loss/runtime/N=1024 | PASS | 33607 | 32810 | 2.37% | 0/0/0 | 32810 | 16160 | 53760 |
| lhbts_opt/no_loss/runtime/N=4 | PASS | 18517 | 17516 | 5.41% | 36/4/13 | 16443 | 5792 | 19520 |
| lhbts_opt/no_loss/runtime/N=16 | PASS | 18947 | 18256 | 3.65% | 10/2/13 | 17051 | 5792 | 20800 |
| lhbts_opt/no_loss/runtime/N=64 | PASS | 19540 | 18439 | 5.63% | 37/5/7 | 18221 | 4512 | 23424 |
| lhbts_opt/no_loss/runtime/N=256 | PASS | 20185 | 19082 | 5.46% | 37/4/7 | 18573 | 4512 | 24416 |
| lhbts_opt/no_loss/runtime/N=1024 | PASS | 21107 | 19904 | 5.70% | 38/5/7 | 19216 | 4832 | 25760 |
| lhbts/with_loss/runtime/N=4 | PASS | 65822 | 64128 | 2.57% | 0/0/0 | 63513 | 42272 | 117920 |
| lhbts/with_loss/runtime/N=16 | PASS | 68045 | 66402 | 2.41% | 0/0/0 | 64889 | 43680 | 128960 |
| lhbts/with_loss/runtime/N=64 | PASS | 71038 | 69355 | 2.37% | 0/0/0 | 67810 | 45344 | 128384 |
| lhbts/with_loss/runtime/N=256 | PASS | 74096 | 72373 | 2.33% | 0/0/0 | 70795 | 47232 | 132160 |
| lhbts/with_loss/runtime/N=1024 | PASS | 75568 | 73845 | 2.28% | 0/0/0 | 72235 | 48608 | 147936 |
| lhbts_opt/with_loss/runtime/N=4 | PASS | 35246 | 31481 | 10.68% | 37/3/31 | 31765 | 16448 | 40608 |
| lhbts_opt/with_loss/runtime/N=16 | PASS | 36600 | 32703 | 10.65% | 37/3/5 | 32573 | 18848 | 45120 |
| lhbts_opt/with_loss/runtime/N=64 | PASS | 37720 | 33816 | 10.35% | 38/3/5 | 33811 | 17664 | 49536 |
| lhbts_opt/with_loss/runtime/N=256 | PASS | 39092 | 37028 | 5.28% | 15/2/5 | 34921 | 18592 | 52608 |
| lhbts_opt/with_loss/runtime/N=1024 | PASS | 40127 | 37007 | 7.78% | 28/3/31 | 36320 | 18848 | 53760 |
