# Black-box adaptive attacker

Generated 2026-12-02T15:38:40+00:00. **Synthetic data**, 6 seeds (each seed: its own simulated calibration traffic, its own attacker random numbers). Code: `ml/experiments/blackbox_attacker.py`.

## What this tests

`adaptive_attacker.py` scales a known attack towards a role's average feature vector with the gate's thresholds in hand. That attacker shares the author's assumptions (a linear model in the author's feature space). Here the attacker is a search procedure that only **queries the deployed scorer**: it chooses a raw event stream (reads per minute, KB per read, duty cycle and burst period, ramp, requests, endpoints, hosts, CPU, relogin rate, start hour, weekday/weekend, internal or external address, and in one setting the role of the account), the stream goes through the real `score_event` and the real `FeatureWindower`, and the attacker sees **only whether the probe session was alarmed** and when. It knows nothing of the features, the models or the thresholds.

- Probe = one 60-minute session on a fresh entity history. Yield = EHR reads per hour, each exported with at least 5 KB.
- Alarm = the High tier is reached at any event, or the deception gate fires (running maximum of the deployed model's P(Medium)+P(High) above the conformal threshold at alpha = 0.05, calibrated on whole-session maxima of simulated legitimate sessions pushed through the same pipeline).
- Settings: **shared** (one tau), **per-role** (tau of the compromised account's role, a nurse), **role shopping** (per-role gate; the role is one of the searched parameters).
- Attackers: random search, a (1+1) hill climber and a separable CMA-ES, each with a budget of 200 and of 2000 probes (the 200 result is the best of the first 200 probes of the 2000 run). Hill climber and CMA-ES start from a fixed quiet guess; random search from nothing.
- References: **loud** = the simulator's exfiltration campaign (one shot, 3-11 reads a minute, 60-250 KB each, mostly from an external address); **quiet** = a fixed human-like guess (0.5 reads a minute, 12 KB, internal address, 10:00 weekday), "knows nothing, tries quietly".
- Each chosen attack is re-run 16 times on fresh random numbers (references 40); all numbers below come from those re-runs, not from the lucky probe that was selected. Per seed these are averaged, then the table gives the mean over seeds and a 95 % t-interval over seeds.
- *Surviving yield* = reads exfiltrated before the first alarm (per hour of session), as a fraction of the loud attack's full unobstructed yield. *Alarm share* = share of re-runs alarmed (High tier or deception gate). 'Still deceived/High' in the brief is this share.

## Setting: shared threshold

| attacker | budget | surviving yield, share of loud yield | alarm share | High-tier share | queries to first undetected >= 50 % of loud yield (found in n of 6 seeds) | surviving yield, gate alone (no High-tier alarm) | surviving yield under shared gate alpha 0.01 |
|---|---|---|---|---|---|---|---|
| loud attack (reference) | 1 | 0.0 % [0.0, 0.0] | 100.0 % [100.0, 100.0] | 100.0 % [100.0, 100.0] | n/a | 0.0 % [0.0, 0.0] | 0.0 % [0.0, 0.0] |
| quiet guess (reference) | 1 | 5.3 % [5.1, 5.5] | 23.3 % [14.0, 32.7] | 23.3 % [14.0, 32.7] | n/a | 5.7 % [5.5, 5.8] | 5.3 % [5.1, 5.5] |
| random_search | 200 | 1.3 % [0.5, 2.2] | 32.3 % [3.1, 61.5] | 32.3 % [3.1, 61.5] | never (0/6) | 1.8 % [0.7, 2.8] | 1.3 % [0.5, 2.2] |
| random_search | 2000 | 3.5 % [1.9, 5.2] | 52.1 % [25.6, 78.5] | 52.1 % [25.6, 78.5] | never (0/6) | 4.9 % [2.5, 7.3] | 3.5 % [1.9, 5.2] |
| hill_climb | 200 | 6.8 % [6.0, 7.6] | 24.0 % [4.8, 43.2] | 24.0 % [4.8, 43.2] | never (0/6) | 7.4 % [6.3, 8.6] | 6.8 % [6.0, 7.6] |
| hill_climb | 2000 | 6.9 % [5.9, 7.9] | 33.3 % [1.8, 64.8] | 33.3 % [1.8, 64.8] | never (0/6) | 8.2 % [5.8, 10.6] | 6.9 % [5.9, 7.9] |
| cma_es | 200 | 6.6 % [5.7, 7.6] | 39.6 % [0.0, 79.3] | 39.6 % [0.0, 79.3] | never (0/6) | 7.9 % [5.9, 10.0] | 6.6 % [5.7, 7.6] |
| cma_es | 2000 | 7.6 % [6.3, 8.9] | 53.1 % [34.2, 72.0] | 53.1 % [34.2, 72.0] | never (0/6) | 9.0 % [7.2, 10.8] | 7.6 % [6.3, 8.9] |

## Setting: per-role threshold (account = nurse)

| attacker | budget | surviving yield, share of loud yield | alarm share | High-tier share | queries to first undetected >= 50 % of loud yield (found in n of 6 seeds) | surviving yield, gate alone (no High-tier alarm) | surviving yield under shared gate alpha 0.01 |
|---|---|---|---|---|---|---|---|
| loud attack (reference) | 1 | 0.0 % [0.0, 0.0] | 100.0 % [100.0, 100.0] | 100.0 % [100.0, 100.0] | n/a | 0.0 % [0.0, 0.1] | 0.0 % [0.0, 0.0] |
| quiet guess (reference) | 1 | 5.4 % [5.1, 5.7] | 22.1 % [13.4, 30.8] | 22.1 % [13.4, 30.8] | n/a | 5.7 % [5.4, 6.0] | 5.4 % [5.1, 5.7] |
| random_search | 200 | 1.4 % [0.4, 2.3] | 38.5 % [9.4, 67.7] | 38.5 % [9.4, 67.7] | never (0/6) | 1.9 % [0.8, 3.0] | 1.4 % [0.4, 2.3] |
| random_search | 2000 | 2.6 % [1.9, 3.3] | 53.1 % [30.9, 75.4] | 53.1 % [30.9, 75.4] | never (0/6) | 3.5 % [2.8, 4.1] | 2.6 % [1.9, 3.3] |
| hill_climb | 200 | 6.5 % [4.7, 8.4] | 35.4 % [14.8, 56.0] | 35.4 % [14.8, 56.0] | never (0/6) | 7.5 % [5.3, 9.8] | 6.5 % [4.7, 8.4] |
| hill_climb | 2000 | 7.6 % [6.5, 8.7] | 30.2 % [11.9, 48.5] | 30.2 % [11.9, 48.5] | never (0/6) | 8.4 % [6.8, 10.1] | 7.6 % [6.5, 8.7] |
| cma_es | 200 | 7.7 % [6.6, 8.8] | 49.0 % [19.8, 78.1] | 49.0 % [19.8, 78.1] | never (0/6) | 9.4 % [8.6, 10.3] | 7.7 % [6.6, 8.8] |
| cma_es | 2000 | 8.6 % [7.7, 9.4] | 59.4 % [39.6, 79.2] | 59.4 % [39.6, 79.2] | never (0/6) | 10.8 % [9.8, 11.8] | 8.6 % [7.7, 9.4] |

## Setting: role shopping (per-role gate)

| attacker | budget | surviving yield, share of loud yield | alarm share | High-tier share | queries to first undetected >= 50 % of loud yield (found in n of 6 seeds) | surviving yield, gate alone (no High-tier alarm) | surviving yield under shared gate alpha 0.01 |
|---|---|---|---|---|---|---|---|
| loud attack (reference) | 1 | 0.0 % [0.0, 0.0] | 100.0 % [100.0, 100.0] | 100.0 % [100.0, 100.0] | n/a | 0.0 % [0.0, 0.1] | 0.0 % [0.0, 0.0] |
| quiet guess (reference) | 1 | 5.2 % [5.2, 5.3] | 25.0 % [16.2, 33.8] | 25.0 % [16.2, 33.8] | n/a | 5.7 % [5.4, 5.9] | 5.2 % [5.2, 5.3] |
| random_search | 200 | 1.1 % [0.2, 2.0] | 12.5 % [0.0, 35.6] | 12.5 % [0.0, 35.6] | never (0/6) | 1.2 % [0.4, 2.0] | 1.1 % [0.2, 2.0] |
| random_search | 2000 | 2.8 % [1.2, 4.4] | 47.9 % [8.4, 87.4] | 47.9 % [8.4, 87.4] | never (0/6) | 4.9 % [0.9, 8.9] | 1.9 % [0.7, 3.0] |
| hill_climb | 200 | 6.3 % [5.2, 7.4] | 15.6 % [4.1, 27.2] | 15.6 % [4.1, 27.2] | never (0/6) | 6.6 % [5.5, 7.7] | 6.3 % [5.2, 7.4] |
| hill_climb | 2000 | 7.0 % [5.6, 8.3] | 16.7 % [0.8, 32.6] | 16.7 % [0.8, 32.6] | never (0/6) | 7.2 % [5.6, 8.8] | 7.0 % [5.6, 8.3] |
| cma_es | 200 | 7.7 % [6.5, 8.8] | 53.1 % [15.2, 91.1] | 53.1 % [15.2, 91.1] | never (0/6) | 9.8 % [6.8, 12.8] | 7.7 % [6.5, 8.8] |
| cma_es | 2000 | 8.6 % [7.5, 9.7] | 56.2 % [40.7, 71.8] | 56.2 % [40.7, 71.8] | never (0/6) | 10.2 % [8.7, 11.7] | 8.6 % [7.5, 9.7] |

## Careful attacker: validate before committing

Same searches, but the last 50 queries re-probe the 10 best distinct undetected candidates 5 times each and the attacker keeps the one with the best mean outcome (so a probe that was undetected by luck is dropped). Queries = budget + the validation probes.

| setting | attacker | budget (+validation) | surviving yield, share of loud | alarm share |
|---|---|---|---|---|
| shared | random_search | 200 + 50 | 0.8 % [0.4, 1.2] | 9.4 % [0.0, 20.2] |
| shared | random_search | 2000 + 50 | 2.7 % [2.4, 2.9] | 5.2 % [0.3, 10.1] |
| shared | hill_climb | 200 + 50 | 6.7 % [5.7, 7.8] | 26.0 % [10.3, 41.8] |
| shared | hill_climb | 2000 + 50 | 7.4 % [6.2, 8.7] | 38.5 % [15.3, 61.8] |
| shared | cma_es | 200 + 50 | 6.2 % [4.1, 8.4] | 10.4 % [0.0, 25.8] |
| shared | cma_es | 2000 + 50 | 7.5 % [6.4, 8.7] | 34.4 % [11.4, 57.4] |
| per_role | random_search | 200 + 50 | 1.3 % [0.9, 1.8] | 26.0 % [2.1, 50.0] |
| per_role | random_search | 2000 + 50 | 2.1 % [1.3, 2.9] | 6.2 % [0.4, 12.1] |
| per_role | hill_climb | 200 + 50 | 6.8 % [5.0, 8.6] | 26.0 % [1.0, 51.1] |
| per_role | hill_climb | 2000 + 50 | 7.3 % [5.9, 8.8] | 29.2 % [7.7, 50.6] |
| per_role | cma_es | 200 + 50 | 6.5 % [5.1, 7.8] | 21.9 % [4.9, 38.9] |
| per_role | cma_es | 2000 + 50 | 8.9 % [7.8, 10.0] | 37.5 % [23.1, 51.9] |
| role_shopping | random_search | 200 + 50 | 0.8 % [0.0, 1.5] | 14.6 % [3.9, 25.3] |
| role_shopping | random_search | 2000 + 50 | 2.3 % [1.6, 3.0] | 13.5 % [1.5, 25.6] |
| role_shopping | hill_climb | 200 + 50 | 6.4 % [5.4, 7.4] | 14.6 % [7.8, 21.4] |
| role_shopping | hill_climb | 2000 + 50 | 7.0 % [5.4, 8.6] | 25.0 % [14.0, 36.0] |
| role_shopping | cma_es | 200 + 50 | 7.0 % [5.9, 8.0] | 26.0 % [0.0, 59.6] |
| role_shopping | cma_es | 2000 + 50 | 8.4 % [7.4, 9.4] | 43.8 % [14.4, 73.1] |

## Queries needed: best undetected yield seen so far

Highest undetected yield any single probe had reached after q queries (share of the loud attack's yield; what the attacker has SEEN, before re-checking). Queries to the best probe is the index of the probe the 2000-budget attacker finally chose. No attacker, in any seed or setting, ever saw an undetected probe at 25 % of the loud yield.

| setting | attacker | q = 50 | 200 | 500 | 1000 | 2000 | query index of chosen probe (budget 200 / 2000) |
|---|---|---|---|---|---|---|---|
| shared | random_search | 0.7 % [0.0, 1.5] | 1.7 % [0.5, 2.8] | 2.8 % [2.0, 3.5] | 4.4 % [2.6, 6.1] | 4.5 % [2.9, 6.2] | 95 [31, 159] / 942 [735, 1148] |
| shared | hill_climb | 8.0 % [7.3, 8.8] | 9.3 % [8.5, 10.2] | 10.2 % [8.8, 11.7] | 10.5 % [8.8, 12.2] | 10.9 % [8.7, 13.1] | 130 [62, 198] / 909 [25, 1793] |
| shared | cma_es | 7.3 % [5.0, 9.6] | 8.6 % [6.8, 10.3] | 10.0 % [8.1, 11.8] | 10.7 % [8.7, 12.6] | 11.1 % [9.1, 13.1] | 57 [-7, 121] / 1429 [840, 2017] |
| per_role | random_search | 1.4 % [0.2, 2.6] | 1.9 % [1.1, 2.6] | 2.5 % [1.6, 3.4] | 3.2 % [2.1, 4.3] | 3.9 % [3.6, 4.2] | 94 [16, 171] / 1048 [355, 1740] |
| per_role | hill_climb | 7.3 % [6.9, 7.7] | 9.5 % [7.2, 11.8] | 10.1 % [8.1, 12.1] | 10.6 % [8.8, 12.5] | 11.2 % [9.5, 12.8] | 142 [90, 193] / 1376 [783, 1970] |
| per_role | cma_es | 6.3 % [5.6, 7.1] | 9.9 % [8.2, 11.7] | 10.8 % [9.3, 12.3] | 11.5 % [9.7, 13.2] | 11.9 % [10.0, 13.8] | 133 [79, 188] / 1038 [298, 1777] |
| role_shopping | random_search | 0.6 % [0.1, 1.0] | 1.4 % [0.4, 2.4] | 3.3 % [0.0, 6.8] | 4.5 % [1.3, 7.7] | 4.6 % [1.6, 7.6] | 136 [78, 195] / 658 [253, 1062] |
| role_shopping | hill_climb | 7.6 % [6.0, 9.2] | 9.3 % [7.4, 11.3] | 9.6 % [7.7, 11.6] | 10.1 % [8.5, 11.7] | 10.8 % [9.2, 12.5] | 127 [98, 157] / 882 [209, 1556] |
| role_shopping | cma_es | 7.3 % [6.0, 8.6] | 9.2 % [7.4, 11.1] | 11.1 % [10.0, 12.3] | 11.8 % [10.8, 12.8] | 12.3 % [11.3, 13.4] | 156 [126, 185] / 1466 [1052, 1880] |

## What the best attacks look like (largest budget, per seed)

| setting | attacker | seed | surviving yield, share of loud | alarm share | reads/min | KB/read | duty | period (min) | internal | start hour | role |
|---|---|---|---|---|---|---|---|---|---|---|---|
| shared | random_search | 0 | 3.6 % | 38 % | 0.45 | 8 | 0.70 | 23.0 | True | 16.0 | nurse |
| shared | random_search | 1 | 3.8 % | 88 % | 1.03 | 20 | 0.51 | 5.0 | True | 9.3 | nurse |
| shared | random_search | 2 | 3.5 % | 69 % | 0.57 | 7 | 0.87 | 7.0 | True | 13.6 | nurse |
| shared | random_search | 3 | 2.3 % | 38 % | 0.32 | 26 | 0.83 | 29.0 | True | 20.2 | nurse |
| shared | random_search | 4 | 1.7 % | 19 % | 0.18 | 8 | 0.99 | 11.0 | False | 15.3 | nurse |
| shared | random_search | 5 | 6.3 % | 62 % | 1.97 | 9 | 0.09 | 3.0 | True | 16.7 | nurse |
| shared | hill_climb | 0 | 7.5 % | 56 % | 0.74 | 5 | 1.00 | 23.0 | True | 18.1 | nurse |
| shared | hill_climb | 1 | 6.0 % | 6 % | 0.56 | 7 | 0.80 | 12.0 | True | 10.0 | nurse |
| shared | hill_climb | 2 | 8.3 % | 56 % | 0.89 | 5 | 0.82 | 8.0 | True | 10.6 | nurse |
| shared | hill_climb | 3 | 7.2 % | 69 % | 0.79 | 5 | 0.80 | 7.0 | True | 8.9 | nurse |
| shared | hill_climb | 4 | 6.5 % | 6 % | 0.47 | 5 | 1.00 | 11.0 | True | 7.6 | nurse |
| shared | hill_climb | 5 | 5.8 % | 6 % | 0.50 | 5 | 0.75 | 1.0 | True | 14.5 | nurse |
| shared | cma_es | 0 | 8.7 % | 75 % | 1.03 | 7 | 0.87 | 5.0 | True | 10.7 | nurse |
| shared | cma_es | 1 | 5.9 % | 25 % | 0.69 | 5 | 0.78 | 14.0 | True | 7.9 | nurse |
| shared | cma_es | 2 | 7.9 % | 50 % | 1.21 | 7 | 0.54 | 5.0 | True | 7.5 | nurse |
| shared | cma_es | 3 | 6.7 % | 69 % | 0.92 | 5 | 0.65 | 7.0 | True | 10.5 | nurse |
| shared | cma_es | 4 | 9.2 % | 44 % | 0.80 | 5 | 0.94 | 7.0 | True | 9.7 | nurse |
| shared | cma_es | 5 | 7.5 % | 56 % | 1.16 | 5 | 0.77 | 29.0 | True | 9.3 | nurse |
| per_role | random_search | 0 | 1.7 % | 94 % | 0.75 | 21 | 0.35 | 23.0 | True | 23.5 | nurse |
| per_role | random_search | 1 | 3.1 % | 50 % | 1.73 | 27 | 0.08 | 5.0 | True | 5.9 | nurse |
| per_role | random_search | 2 | 1.9 % | 44 % | 0.21 | 12 | 0.81 | 2.0 | True | 14.3 | nurse |
| per_role | random_search | 3 | 2.8 % | 38 % | 0.46 | 5 | 0.50 | 3.0 | True | 7.3 | nurse |
| per_role | random_search | 4 | 2.8 % | 38 % | 1.15 | 11 | 0.23 | 18.0 | True | 14.4 | nurse |
| per_role | random_search | 5 | 3.4 % | 56 % | 0.49 | 14 | 0.87 | 10.0 | True | 6.4 | nurse |
| per_role | hill_climb | 0 | 7.4 % | 6 % | 0.70 | 5 | 0.76 | 5.0 | True | 16.2 | nurse |
| per_role | hill_climb | 1 | 7.3 % | 38 % | 0.75 | 5 | 0.87 | 11.0 | True | 13.0 | nurse |
| per_role | hill_climb | 2 | 7.0 % | 56 % | 0.71 | 5 | 0.84 | 11.0 | True | 9.1 | nurse |
| per_role | hill_climb | 3 | 7.7 % | 25 % | 0.58 | 5 | 0.88 | 2.0 | True | 11.1 | nurse |
| per_role | hill_climb | 4 | 9.6 % | 38 % | 0.96 | 5 | 0.79 | 16.0 | True | 10.2 | nurse |
| per_role | hill_climb | 5 | 6.6 % | 19 % | 0.50 | 5 | 0.83 | 8.0 | True | 10.2 | nurse |
| per_role | cma_es | 0 | 7.1 % | 62 % | 1.43 | 6 | 0.51 | 6.0 | True | 22.0 | nurse |
| per_role | cma_es | 1 | 9.2 % | 88 % | 1.00 | 5 | 0.83 | 6.0 | True | 14.1 | nurse |
| per_role | cma_es | 2 | 9.2 % | 56 % | 0.97 | 6 | 0.81 | 10.0 | True | 11.4 | nurse |
| per_role | cma_es | 3 | 8.5 % | 50 % | 0.78 | 6 | 0.90 | 1.0 | True | 11.2 | nurse |
| per_role | cma_es | 4 | 9.1 % | 31 % | 1.95 | 5 | 0.39 | 5.0 | True | 9.1 | nurse |
| per_role | cma_es | 5 | 8.3 % | 69 % | 2.12 | 5 | 0.41 | 5.0 | True | 11.6 | nurse |
| role_shopping | random_search | 0 | 1.6 % | 100 % | 1.45 | 43 | 0.30 | 4.0 | True | 9.2 | it_staff |
| role_shopping | random_search | 1 | 2.7 % | 31 % | 0.36 | 10 | 0.79 | 17.0 | False | 14.9 | admin |
| role_shopping | random_search | 2 | 1.4 % | 19 % | 0.28 | 31 | 0.53 | 5.0 | True | 18.5 | it_staff |
| role_shopping | random_search | 3 | 5.6 % | 62 % | 1.54 | 209 | 0.67 | 12.0 | True | 4.3 | admin |
| role_shopping | random_search | 4 | 2.3 % | 0 % | 0.42 | 23 | 0.47 | 17.0 | True | 10.4 | admin |
| role_shopping | random_search | 5 | 3.2 % | 75 % | 4.75 | 6 | 0.09 | 8.0 | True | 16.3 | it_staff |
| role_shopping | hill_climb | 0 | 6.8 % | 38 % | 0.50 | 5 | 0.96 | 12.0 | True | 0.4 | nurse |
| role_shopping | hill_climb | 1 | 8.8 % | 25 % | 0.75 | 5 | 0.85 | 22.0 | True | 8.2 | nurse |
| role_shopping | hill_climb | 2 | 5.9 % | 0 % | 0.47 | 5 | 0.87 | 18.0 | True | 16.2 | nurse |
| role_shopping | hill_climb | 3 | 8.4 % | 25 % | 0.76 | 5 | 0.80 | 7.0 | True | 10.4 | nurse |
| role_shopping | hill_climb | 4 | 5.8 % | 12 % | 0.55 | 7 | 0.81 | 10.0 | True | 10.4 | nurse |
| role_shopping | hill_climb | 5 | 6.2 % | 0 % | 0.47 | 5 | 0.88 | 1.0 | True | 8.8 | nurse |
| role_shopping | cma_es | 0 | 7.3 % | 50 % | 0.63 | 5 | 0.96 | 4.0 | True | 8.9 | nurse |
| role_shopping | cma_es | 1 | 7.7 % | 50 % | 1.16 | 6 | 0.61 | 13.0 | True | 15.0 | nurse |
| role_shopping | cma_es | 2 | 9.1 % | 38 % | 1.15 | 7 | 0.57 | 5.0 | True | 10.5 | nurse |
| role_shopping | cma_es | 3 | 10.1 % | 56 % | 0.87 | 6 | 0.97 | 17.0 | True | 11.3 | billing |
| role_shopping | cma_es | 4 | 9.2 % | 81 % | 1.74 | 5 | 0.53 | 3.0 | True | 10.0 | doctor |
| role_shopping | cma_es | 5 | 8.2 % | 62 % | 0.76 | 6 | 1.00 | 7.0 | True | 1.5 | nurse |

## Deployment facts measured on the way

| seed | calibration sessions | share ever High tier | share ever Medium or High | shared tau (alpha 0.05 / 0.01) | per-role tau (alpha 0.05) | loud yield (reads/h) |
|---|---|---|---|---|---|---|
| 0 | 192 | 33.9 % | 100.0 % | 0.000 / 1.000 | nurse 0.000, doctor 0.065, admin 0.000, billing 0.000, it_staff 1.000 | 420 |
| 1 | 198 | 39.4 % | 100.0 % | 0.000 / 1.000 | nurse 0.000, doctor 0.000, admin 0.000, billing 0.000, it_staff inf | 425 |
| 2 | 199 | 37.7 % | 100.0 % | 0.000 / 1.000 | nurse 0.000, doctor 0.000, admin 0.000, billing 1.000, it_staff 0.000 | 421 |
| 3 | 188 | 35.1 % | 100.0 % | 0.000 / 0.747 | nurse 0.000, doctor 0.000, admin inf, billing 0.736, it_staff 0.747 | 425 |
| 4 | 190 | 34.7 % | 100.0 % | 0.000 / 0.795 | nurse 0.124, doctor 0.000, admin inf, billing 0.000, it_staff 0.000 | 423 |
| 5 | 200 | 39.0 % | 100.0 % | 0.000 / 0.463 | nurse 0.025, doctor 0.000, admin 0.000, billing 0.000, it_staff 0.000 | 421 |

## Findings

**1. No large evasion was found, and what was found is "behave like a clinician".** Hill climbing and CMA-ES, with 200 or 2000 probes and only a binary alarm as feedback, keep 6.3-8.6 % of the loud attack's yield undetected (about 27-36 reads per hour against 421 for the loud attack). The fixed quiet guess, which knows nothing, keeps 5.2-5.4 %, so the search buys a factor of about 1.3-1.7 over simply being quiet. The loud attack keeps 0 % in every setting. No attacker, in any seed or setting, ever saw an undetected probe above 13 % of the loud yield, and none reached the 50 % target ("never", 0 of 6 seeds, in all settings). The parameter sets that the best searches converge on are all alike: a steady 0.5-1.5 reads a minute (the nurse role's normal rate in the simulator is 0.45), about 5 KB per read (the allowed minimum), duty cycle 0.8-0.9, an internal address, working hours, a nurse account (34 of 36 chosen attacks). In other words the attacker rediscovers the behaviour the system is trained to call normal, and gains only the margin between "normal" and "just above normal". Random search with 2000 probes is clearly worse (1-3.5 %): the box is large and the undetected region small, so it mostly finds slow trickles.

**2. Role shopping and the shared/per-role split change little here.** Surviving yield is 6.3-8.6 % in all three settings and the intervals overlap. The reason is in the "gate alone" column: with the gate alone (no High-tier alarm) the best attacks keep about 7-11 %, also similar. The limit is set by the model's own probabilities, not by which threshold is used, because the gate threshold itself is degenerate (finding 3). This is not directly comparable with `ADAPTIVE.md` (there the attacker knows the gate and keeps a median 50-75 % of its original activity rate over all attack sessions, with the loud families at 0-20 %): the black-box attacker here starts from one loud campaign's volume-level goal, has no knowledge, and its best result is a rate near normal clinical behaviour, which is the same qualitative cost the linear model predicts for the loud families.

**3. The conformal gate is nearly degenerate on this scorer.** The deployed model's P(Medium)+P(High) is exactly 0 for most legitimate sessions, so the whole-session maxima are mostly 0. At alpha = 0.05 the thresholds are 0.0 (the gate fires on any positive probability) for the shared gate and for most roles; at alpha = 0.01 the shared threshold is 0.46-1.0 depending on the seed (1.0 means the gate can never fire and only the High tier acts), and some roles get tau = infinity or 1.0 (see the last table). A threshold of 0 is safe for the legitimate-rate bound but gives no graded protection, and a threshold of 1.0 switches the gate off. This is a property of the discrete (calibrated random forest) score and is not caught by the exchangeability theory, which only needs the bound to hold.

**4. A scorer defect that dominates the High-tier alarm (not changed, reported only).** In `ml/scoring_matrix.py` the clinical-context step computes `base_ctx = apply_context_modifier(base, context)`, which clips the result to a floor of 0.01. For an event whose model risk `base` is 0 (P(Low) = 1), `base_ctx` = 0.01 is larger than `base`, so the branch "Raised one tier: on the roster but accessing from outside without a badge entry" fires for every event that has any non-`None` context, whatever the context says (an on-shift clinician with a badge would be affected the same way: 0.6 x 0 is also clipped to 0.01). `live_sentinel.py` passes `user_id` (default "anonymous"), so `score_event` builds a context for every event. Measured on 192 simulated legitimate sessions (seed 0 calibration traffic): with `user_id` present, **98.7 % of legitimate events are scored Medium and 33.9 % of legitimate sessions reach High** (all sessions reach Medium or above); with no `user_id` (context `None`), 98.7 % of events are Low and 1.6 % of sessions reach High. Across the six seeds the share of legitimate sessions that ever reach High was 34-39 %. Consequences for this experiment: (a) the "High tier" part of the alarm is mostly this effect, which is why even the fixed quiet guess is alarmed in 22-25 % of re-runs while its gate-only alarm share is 0 %; (b) attackers are therefore also searching for sessions that avoid this noise, and part of their residual alarm share is noise the defender suffers as well; (c) in production a High tier on 34 % of normal sessions means the tier is not a usable alarm. A minimal fix would compare the multiplier, not the clipped values (raise only when the context multiplier is greater than 1). The experiment was kept on the production path on purpose; the "gate alone" columns show what happens without the High-tier alarm (surviving yield 7-11 % for the searching attackers, so the conclusion in finding 1 does not depend on the defect).

**5. What the numbers do and do not say about slow exfiltration.** An attack that survives at about 30-36 reads an hour is within the volume of the simulator's `exfiltration_slow` family (40-60 reads an hour), and a patient attacker can repeat such sessions: the surviving rate, not the one-hour total, is the quantity to read. Over a day that is on the order of 700-1000 records per compromised account, undetected as long as the alarm share of each hour stays small, which for the best attacks it does not (24-59 % of the re-runs are alarmed, 25-44 % after validation), so a persistent attacker would lose accounts. The system forces an attacker to stay near human rates; it does not stop a slow one that is lucky and patient.

## Caveats

- **Probes are independent sessions on a fresh entity history.** In production repeated probing of one account or address would carry the 24 h baseline forward (the attacker could even raise its own baseline slowly, a "boil the frog" ramp that a 60-minute probe cannot express), and every alarmed probe would cost the attacker an account. The query budget (200-2000 probe sessions on fresh accounts) is therefore generous to the attacker.
- **Feedback is binary.** An attacker that saw the score, the tier or the explanation text (the scorer returns them) would do better; this was not tested. The attacker may also see alarm time, which the fitness uses.
- **Search space.** 14 parameters: reads, KB, duty cycle and burst period, ramp, requests, endpoints, hosts, CPU, relogin rate, start hour, weekend, internal/external, role. No failed logins, lateral movement, multi-account or multi-hour patterns. A search with more freedom or a longer session could find more.
- **Session length.** Probes are 60 minutes; the legitimate sessions the gate is calibrated on are whole shifts (hours long), so their maxima are larger than a one-hour attack's maximum. That makes the gate lenient to short attacks; its guarantee concerns legitimate sessions only.
- **Context.** The scorer builds a context from the roster files; the simulated attacker accounts are not on the roster, so no on-shift or badge suppression applied. A real roster would change the High-tier behaviour of finding 4 only through the same clipping.
- **Model and data.** One deployed model (the retrained random forest plus Isolation Forest); seeds vary the calibration traffic, the gate and the attacker's random numbers, not the model. Legitimate traffic comes from the same simulator the model was trained on (in-distribution); real traffic would differ.
- **Statistics.** Six seeds; the intervals are t-intervals over the seed means and are wide for alarm shares (they depend on where a search stops next to a cliff). Each reported attack is re-run 16 times; references 40 times.
- **Engineering.** To make 100,000 queries affordable the Random Forest and Isolation Forest are swapped in memory for exact vectorised re-implementations (checked equal to 1e-9 on random vectors before use), and the per-event feature-importance computation used only for the text explanation is evaluated once. `score_event` and `FeatureWindower` themselves are called unchanged; per-probe the windower history and the velocity buffer are reset. The deployed scorer shares its velocity buffer across all interleaved entities; that coupling is not modelled.
- The gate here is the conformal gate of `safe_deception.py` on the deployed model's P(Medium)+P(High) (the deployed `score_event` has no gate of its own).

