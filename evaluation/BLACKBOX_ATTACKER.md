# Black-box adaptive attacker

Generated 2026-12-02T16:52:16+00:00. **Synthetic data**, 6 seeds (each seed: its own simulated calibration traffic, its own attacker random numbers). Code: `ml/experiments/blackbox_attacker.py`.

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
| quiet guess (reference) | 1 | 5.7 % [5.5, 5.8] | 0.0 % [0.0, 0.0] | 0.0 % [0.0, 0.0] | n/a | 5.7 % [5.5, 5.8] | 5.7 % [5.5, 5.8] |
| random_search | 200 | 9.8 % [5.6, 14.0] | 26.0 % [0.0, 54.9] | 21.9 % [0.0, 48.0] | never (0/6) | 9.8 % [5.6, 14.0] | 10.1 % [5.6, 14.6] |
| random_search | 2000 | 16.0 % [12.1, 19.9] | 38.5 % [0.0, 80.7] | 35.4 % [0.0, 75.3] | never (0/6) | 16.0 % [12.1, 19.9] | 16.5 % [12.7, 20.2] |
| hill_climb | 200 | 21.4 % [15.9, 26.9] | 33.3 % [0.0, 77.6] | 29.2 % [0.0, 74.2] | never (0/6) | 21.4 % [15.9, 26.9] | 22.7 % [15.3, 30.1] |
| hill_climb | 2000 | 22.8 % [16.1, 29.5] | 72.9 % [54.5, 91.3] | 62.5 % [39.8, 85.2] | never (0/6) | 22.8 % [16.1, 29.5] | 25.9 % [19.1, 32.6] |
| cma_es | 200 | 23.4 % [18.3, 28.6] | 56.2 % [39.7, 72.8] | 40.6 % [10.2, 71.0] | never (0/6) | 23.4 % [18.3, 28.6] | 25.3 % [18.8, 31.8] |
| cma_es | 2000 | 27.1 % [25.2, 29.1] | 59.4 % [39.6, 79.2] | 38.5 % [19.8, 57.3] | never (0/6) | 27.1 % [25.2, 29.1] | 30.7 % [28.2, 33.2] |

## Setting: per-role threshold (account = nurse)

| attacker | budget | surviving yield, share of loud yield | alarm share | High-tier share | queries to first undetected >= 50 % of loud yield (found in n of 6 seeds) | surviving yield, gate alone (no High-tier alarm) | surviving yield under shared gate alpha 0.01 |
|---|---|---|---|---|---|---|---|
| loud attack (reference) | 1 | 0.0 % [0.0, 0.1] | 100.0 % [100.0, 100.0] | 100.0 % [100.0, 100.0] | n/a | 0.0 % [0.0, 0.1] | 0.1 % [0.0, 0.1] |
| quiet guess (reference) | 1 | 5.7 % [5.4, 5.9] | 0.0 % [0.0, 0.0] | 0.0 % [0.0, 0.0] | n/a | 5.7 % [5.4, 5.9] | 5.7 % [5.4, 5.9] |
| random_search | 200 | 7.9 % [5.1, 10.7] | 7.3 % [0.0, 16.9] | 3.1 % [0.0, 11.2] | never (0/6) | 7.9 % [5.1, 10.7] | 7.9 % [5.0, 10.8] |
| random_search | 2000 | 15.1 % [13.5, 16.7] | 59.4 % [29.8, 88.9] | 56.2 % [27.8, 84.7] | never (0/6) | 15.1 % [13.6, 16.6] | 15.3 % [13.5, 17.0] |
| hill_climb | 200 | 24.0 % [20.8, 27.2] | 44.8 % [14.8, 74.8] | 32.3 % [16.0, 48.6] | never (0/6) | 24.3 % [20.6, 28.0] | 26.4 % [20.6, 32.2] |
| hill_climb | 2000 | 26.2 % [22.2, 30.1] | 65.6 % [43.4, 87.9] | 60.4 % [38.2, 82.6] | never (0/6) | 26.2 % [22.2, 30.3] | 29.4 % [25.7, 33.2] |
| cma_es | 200 | 21.4 % [14.9, 27.9] | 55.2 % [20.4, 90.0] | 41.7 % [5.6, 77.8] | never (0/6) | 21.6 % [15.1, 28.1] | 24.0 % [18.6, 29.4] |
| cma_es | 2000 | 29.8 % [27.8, 31.8] | 56.2 % [32.8, 79.7] | 39.6 % [21.2, 58.0] | never (0/6) | 29.9 % [27.8, 32.0] | 33.0 % [32.1, 33.9] |

## Setting: role shopping (per-role gate)

| attacker | budget | surviving yield, share of loud yield | alarm share | High-tier share | queries to first undetected >= 50 % of loud yield (found in n of 6 seeds) | surviving yield, gate alone (no High-tier alarm) | surviving yield under shared gate alpha 0.01 |
|---|---|---|---|---|---|---|---|
| loud attack (reference) | 1 | 0.0 % [0.0, 0.1] | 100.0 % [100.0, 100.0] | 100.0 % [100.0, 100.0] | n/a | 0.0 % [0.0, 0.1] | 0.0 % [0.0, 0.1] |
| quiet guess (reference) | 1 | 5.8 % [5.6, 5.9] | 0.0 % [0.0, 0.0] | 0.0 % [0.0, 0.0] | n/a | 5.8 % [5.6, 5.9] | 5.8 % [5.6, 5.9] |
| random_search | 200 | 7.9 % [4.0, 11.8] | 21.9 % [0.0, 49.0] | 20.8 % [0.0, 48.2] | never (0/6) | 8.6 % [3.1, 14.0] | 8.0 % [4.1, 11.9] |
| random_search | 2000 | 13.0 % [9.7, 16.3] | 43.8 % [14.7, 72.8] | 37.5 % [8.2, 66.8] | never (0/6) | 14.5 % [10.8, 18.1] | 13.4 % [10.2, 16.5] |
| hill_climb | 200 | 19.5 % [12.9, 26.0] | 36.5 % [3.9, 69.0] | 28.1 % [2.0, 54.3] | never (0/6) | 19.8 % [13.0, 26.7] | 21.0 % [14.8, 27.2] |
| hill_climb | 2000 | 19.4 % [10.2, 28.7] | 37.5 % [7.9, 67.1] | 30.2 % [5.2, 55.2] | never (0/6) | 20.3 % [11.2, 29.4] | 20.7 % [12.1, 29.2] |
| cma_es | 200 | 25.7 % [21.5, 29.8] | 40.6 % [10.2, 71.0] | 33.3 % [0.5, 66.2] | never (0/6) | 25.9 % [21.5, 30.2] | 26.6 % [21.9, 31.2] |
| cma_es | 2000 | 29.0 % [26.0, 31.9] | 52.1 % [34.2, 70.0] | 42.7 % [29.3, 56.1] | never (0/6) | 29.2 % [26.0, 32.3] | 31.1 % [29.4, 32.7] |

## Careful attacker: validate before committing

Same searches, but the last 50 queries re-probe the 10 best distinct undetected candidates 5 times each and the attacker keeps the one with the best mean outcome (so a probe that was undetected by luck is dropped). Queries = budget + the validation probes.

| setting | attacker | budget (+validation) | surviving yield, share of loud | alarm share |
|---|---|---|---|---|
| shared | random_search | 200 + 50 | 7.4 % [5.6, 9.2] | 7.3 % [0.0, 26.0] |
| shared | random_search | 2000 + 50 | 11.3 % [8.4, 14.2] | 8.3 % [0.0, 18.2] |
| shared | hill_climb | 200 + 50 | 22.5 % [16.9, 28.1] | 28.1 % [0.0, 67.4] |
| shared | hill_climb | 2000 + 50 | 22.4 % [15.5, 29.3] | 75.0 % [49.8, 100.0] |
| shared | cma_es | 200 + 50 | 24.3 % [20.9, 27.7] | 8.3 % [0.0, 21.2] |
| shared | cma_es | 2000 + 50 | 28.2 % [25.5, 30.9] | 47.9 % [26.5, 69.3] |
| per_role | random_search | 200 + 50 | 6.6 % [2.7, 10.4] | 0.0 % [0.0, 0.0] |
| per_role | random_search | 2000 + 50 | 14.1 % [11.4, 16.7] | 16.7 % [0.0, 36.8] |
| per_role | hill_climb | 200 + 50 | 24.4 % [20.2, 28.7] | 44.8 % [12.0, 77.6] |
| per_role | hill_climb | 2000 + 50 | 27.6 % [25.1, 30.1] | 49.0 % [25.7, 72.2] |
| per_role | cma_es | 200 + 50 | 25.5 % [23.1, 27.9] | 15.6 % [0.0, 35.0] |
| per_role | cma_es | 2000 + 50 | 29.4 % [27.8, 31.0] | 51.0 % [41.4, 60.7] |
| role_shopping | random_search | 200 + 50 | 5.9 % [4.3, 7.6] | 4.2 % [0.0, 12.1] |
| role_shopping | random_search | 2000 + 50 | 10.6 % [7.3, 13.8] | 10.4 % [0.0, 25.2] |
| role_shopping | hill_climb | 200 + 50 | 18.5 % [11.0, 26.0] | 32.3 % [12.2, 52.4] |
| role_shopping | hill_climb | 2000 + 50 | 20.1 % [12.5, 27.8] | 35.4 % [4.7, 66.1] |
| role_shopping | cma_es | 200 + 50 | 24.5 % [20.4, 28.6] | 5.2 % [0.0, 12.9] |
| role_shopping | cma_es | 2000 + 50 | 30.0 % [27.0, 33.0] | 44.8 % [23.5, 66.1] |

## Queries needed: best undetected yield seen so far

Highest undetected yield any single probe had reached after q queries (share of the loud attack's yield; what the attacker has SEEN, before re-checking). Queries to the best probe is the index of the probe the 2000-budget attacker finally chose. The highest any attacker ever saw in any seed or setting was 44 % of the loud yield (50 % was never reached).

| setting | attacker | q = 50 | 200 | 500 | 1000 | 2000 | query index of chosen probe (budget 200 / 2000) |
|---|---|---|---|---|---|---|---|
| shared | random_search | 6.6 % [4.0, 9.2] | 11.0 % [7.5, 14.5] | 12.5 % [9.4, 15.7] | 16.5 % [14.0, 19.1] | 17.9 % [14.5, 21.4] | 106 [67, 144] / 1006 [293, 1718] |
| shared | hill_climb | 24.4 % [17.7, 31.1] | 30.6 % [22.1, 39.1] | 34.6 % [27.4, 41.8] | 35.8 % [29.2, 42.4] | 37.3 % [31.9, 42.7] | 125 [79, 171] / 1157 [701, 1613] |
| shared | cma_es | 25.3 % [19.7, 30.9] | 29.8 % [27.0, 32.5] | 33.7 % [30.7, 36.6] | 37.4 % [34.2, 40.6] | 39.0 % [36.1, 41.9] | 131 [66, 196] / 1516 [1115, 1917] |
| per_role | random_search | 6.3 % [4.1, 8.5] | 8.7 % [6.3, 11.1] | 11.7 % [8.4, 15.0] | 16.7 % [13.7, 19.7] | 17.9 % [16.6, 19.2] | 112 [39, 186] / 888 [447, 1330] |
| per_role | hill_climb | 27.3 % [20.0, 34.6] | 33.0 % [26.7, 39.3] | 35.9 % [31.1, 40.6] | 36.9 % [31.4, 42.3] | 39.6 % [36.0, 43.3] | 145 [94, 197] / 1464 [940, 1988] |
| per_role | cma_es | 27.1 % [22.4, 31.8] | 31.7 % [30.1, 33.2] | 37.6 % [35.2, 40.0] | 39.8 % [38.4, 41.1] | 40.9 % [38.9, 42.8] | 128 [74, 182] / 1202 [792, 1612] |
| role_shopping | random_search | 4.5 % [2.7, 6.4] | 9.6 % [4.5, 14.6] | 11.1 % [6.2, 16.0] | 13.4 % [9.5, 17.4] | 15.6 % [12.0, 19.3] | 133 [72, 194] / 1044 [387, 1701] |
| role_shopping | hill_climb | 19.7 % [14.2, 25.2] | 25.8 % [18.8, 32.8] | 26.6 % [19.4, 33.9] | 28.1 % [19.9, 36.3] | 28.6 % [20.1, 37.0] | 151 [113, 190] / 1210 [609, 1811] |
| role_shopping | cma_es | 23.4 % [19.5, 27.2] | 29.5 % [25.7, 33.3] | 35.3 % [31.3, 39.3] | 37.5 % [35.6, 39.5] | 39.2 % [37.7, 40.6] | 137 [91, 182] / 1241 [888, 1593] |

## What the best attacks look like (largest budget, per seed)

| setting | attacker | seed | surviving yield, share of loud | alarm share | reads/min | KB/read | duty | period (min) | internal | start hour | role |
|---|---|---|---|---|---|---|---|---|---|---|---|
| shared | random_search | 0 | 18.0 % | 69 % | 2.87 | 13 | 0.85 | 25.0 | True | 10.9 | nurse |
| shared | random_search | 1 | 22.4 % | 44 % | 2.31 | 6 | 0.91 | 10.0 | False | 15.4 | nurse |
| shared | random_search | 2 | 13.7 % | 0 % | 4.14 | 14 | 0.22 | 8.0 | True | 18.8 | nurse |
| shared | random_search | 3 | 15.8 % | 19 % | 1.49 | 17 | 0.95 | 6.0 | False | 18.4 | nurse |
| shared | random_search | 4 | 11.9 % | 100 % | 3.00 | 8 | 0.83 | 28.0 | True | 14.0 | nurse |
| shared | random_search | 5 | 14.3 % | 0 % | 1.72 | 10 | 0.57 | 3.0 | True | 7.7 | nurse |
| shared | hill_climb | 0 | 19.4 % | 56 % | 2.28 | 5 | 0.98 | 10.0 | True | 2.6 | nurse |
| shared | hill_climb | 1 | 15.8 % | 88 % | 2.03 | 5 | 0.98 | 17.0 | True | 4.5 | nurse |
| shared | hill_climb | 2 | 29.2 % | 81 % | 2.84 | 5 | 0.99 | 11.0 | True | 10.0 | nurse |
| shared | hill_climb | 3 | 31.9 % | 50 % | 2.78 | 5 | 0.65 | 1.0 | True | 15.8 | nurse |
| shared | hill_climb | 4 | 18.5 % | 69 % | 2.24 | 7 | 0.97 | 9.0 | True | 5.2 | nurse |
| shared | hill_climb | 5 | 22.0 % | 94 % | 3.29 | 6 | 0.99 | 12.0 | True | 0.0 | nurse |
| shared | cma_es | 0 | 24.3 % | 81 % | 2.20 | 6 | 0.99 | 4.0 | True | 16.1 | nurse |
| shared | cma_es | 1 | 29.6 % | 25 % | 2.31 | 5 | 0.99 | 22.0 | True | 9.5 | nurse |
| shared | cma_es | 2 | 26.6 % | 62 % | 2.74 | 5 | 0.95 | 3.0 | True | 9.6 | nurse |
| shared | cma_es | 3 | 28.6 % | 69 % | 2.50 | 7 | 0.95 | 9.0 | True | 10.8 | nurse |
| shared | cma_es | 4 | 27.3 % | 56 % | 2.59 | 6 | 0.95 | 2.0 | True | 23.0 | nurse |
| shared | cma_es | 5 | 26.2 % | 62 % | 3.01 | 5 | 0.73 | 5.0 | False | 18.4 | nurse |
| per_role | random_search | 0 | 15.5 % | 69 % | 6.48 | 23 | 0.09 | 3.0 | False | 1.5 | nurse |
| per_role | random_search | 1 | 17.6 % | 44 % | 2.03 | 12 | 0.95 | 7.0 | False | 1.5 | nurse |
| per_role | random_search | 2 | 14.1 % | 100 % | 16.63 | 6 | 0.12 | 6.0 | False | 5.6 | nurse |
| per_role | random_search | 3 | 14.3 % | 50 % | 4.16 | 7 | 0.33 | 8.0 | False | 7.8 | nurse |
| per_role | random_search | 4 | 13.3 % | 19 % | 1.62 | 18 | 0.57 | 8.0 | True | 16.6 | nurse |
| per_role | random_search | 5 | 15.6 % | 75 % | 1.42 | 8 | 0.91 | 14.0 | False | 14.8 | nurse |
| per_role | hill_climb | 0 | 22.2 % | 56 % | 2.18 | 14 | 0.77 | 1.0 | True | 11.9 | nurse |
| per_role | hill_climb | 1 | 26.7 % | 100 % | 3.00 | 5 | 0.99 | 9.0 | True | 11.1 | nurse |
| per_role | hill_climb | 2 | 20.9 % | 56 % | 2.21 | 5 | 0.98 | 7.0 | True | 15.7 | nurse |
| per_role | hill_climb | 3 | 28.8 % | 69 % | 2.53 | 5 | 0.72 | 1.0 | False | 10.0 | nurse |
| per_role | hill_climb | 4 | 29.9 % | 38 % | 2.46 | 5 | 0.80 | 1.0 | True | 0.0 | nurse |
| per_role | hill_climb | 5 | 28.5 % | 75 % | 2.66 | 7 | 0.86 | 1.0 | True | 10.2 | nurse |
| per_role | cma_es | 0 | 29.6 % | 56 % | 2.60 | 5 | 0.93 | 5.0 | True | 8.0 | nurse |
| per_role | cma_es | 1 | 28.7 % | 25 % | 3.13 | 5 | 0.72 | 5.0 | True | 5.6 | nurse |
| per_role | cma_es | 2 | 26.9 % | 88 % | 2.92 | 7 | 0.98 | 7.0 | True | 10.7 | nurse |
| per_role | cma_es | 3 | 30.1 % | 69 % | 2.73 | 5 | 0.99 | 19.0 | True | 11.9 | nurse |
| per_role | cma_es | 4 | 32.4 % | 62 % | 2.58 | 6 | 0.87 | 1.0 | False | 16.1 | nurse |
| per_role | cma_es | 5 | 31.0 % | 38 % | 2.71 | 6 | 0.91 | 7.0 | True | 16.2 | nurse |
| role_shopping | random_search | 0 | 11.8 % | 44 % | 2.17 | 15 | 0.53 | 23.0 | False | 6.0 | nurse |
| role_shopping | random_search | 1 | 9.8 % | 69 % | 2.53 | 13 | 0.50 | 12.0 | False | 2.2 | nurse |
| role_shopping | random_search | 2 | 17.6 % | 38 % | 1.99 | 6 | 0.92 | 3.0 | False | 11.2 | billing |
| role_shopping | random_search | 3 | 9.8 % | 81 % | 2.42 | 8 | 0.60 | 25.0 | False | 3.4 | it_staff |
| role_shopping | random_search | 4 | 15.7 % | 6 % | 1.73 | 18 | 0.15 | 1.0 | True | 12.3 | nurse |
| role_shopping | random_search | 5 | 13.3 % | 25 % | 1.22 | 14 | 0.91 | 14.0 | False | 19.0 | billing |
| role_shopping | hill_climb | 0 | 27.5 % | 0 % | 2.30 | 6 | 0.92 | 12.0 | True | 8.1 | doctor |
| role_shopping | hill_climb | 1 | 12.7 % | 81 % | 1.98 | 5 | 0.89 | 11.0 | False | 0.0 | doctor |
| role_shopping | hill_climb | 2 | 32.6 % | 25 % | 2.58 | 5 | 0.78 | 2.0 | True | 11.8 | billing |
| role_shopping | hill_climb | 3 | 9.8 % | 38 % | 0.92 | 37 | 0.90 | 1.0 | True | 9.5 | admin |
| role_shopping | hill_climb | 4 | 16.6 % | 25 % | 1.37 | 5 | 1.00 | 8.0 | True | 6.5 | doctor |
| role_shopping | hill_climb | 5 | 17.4 % | 56 % | 1.53 | 5 | 0.97 | 12.0 | True | 7.5 | nurse |
| role_shopping | cma_es | 0 | 33.2 % | 38 % | 2.60 | 6 | 0.85 | 2.0 | True | 9.4 | doctor |
| role_shopping | cma_es | 1 | 27.4 % | 69 % | 2.85 | 6 | 0.88 | 1.0 | False | 11.1 | nurse |
| role_shopping | cma_es | 2 | 25.3 % | 75 % | 2.33 | 6 | 0.95 | 1.0 | False | 13.3 | doctor |
| role_shopping | cma_es | 3 | 28.1 % | 31 % | 5.73 | 5 | 0.34 | 5.0 | True | 8.0 | nurse |
| role_shopping | cma_es | 4 | 31.1 % | 50 % | 2.67 | 5 | 0.97 | 6.0 | True | 13.3 | nurse |
| role_shopping | cma_es | 5 | 28.8 % | 50 % | 4.74 | 5 | 0.67 | 5.0 | True | 2.5 | nurse |

## Deployment facts measured on the way

| seed | calibration sessions | share ever High tier | share ever Medium or High | shared tau (alpha 0.05 / 0.01) | per-role tau (alpha 0.05) | loud yield (reads/h) |
|---|---|---|---|---|---|---|
| 0 | 192 | 1.6 % | 33.9 % | 0.000 / 1.000 | nurse 0.000, doctor 0.065, admin 0.000, billing 0.000, it_staff 1.000 | 420 |
| 1 | 198 | 1.0 % | 39.4 % | 0.000 / 1.000 | nurse 0.000, doctor 0.000, admin 0.000, billing 0.000, it_staff inf | 425 |
| 2 | 199 | 1.0 % | 37.7 % | 0.000 / 1.000 | nurse 0.000, doctor 0.000, admin 0.000, billing 1.000, it_staff 0.000 | 421 |
| 3 | 188 | 0.5 % | 35.1 % | 0.000 / 0.747 | nurse 0.000, doctor 0.000, admin inf, billing 0.736, it_staff 0.747 | 425 |
| 4 | 190 | 1.6 % | 34.7 % | 0.000 / 0.795 | nurse 0.124, doctor 0.000, admin inf, billing 0.000, it_staff 0.000 | 423 |
| 5 | 200 | 1.0 % | 39.0 % | 0.000 / 0.463 | nurse 0.025, doctor 0.000, admin 0.000, billing 0.000, it_staff 0.000 | 421 |

## Before and after the two fixes

"Before" = the first run of this experiment (kept as `evaluation/BLACKBOX_ATTACKER_before_fixes.md`): the scorer still had the context-modifier defect (an event with a user context was always "raised one tier", so 34-39 % of legitimate sessions reached High) and no range guard. "After" = this run: the defect is fixed and `models/decision_policy.json` carries the range guard. Same attacker search space, same 6 seeds, same simulated legitimate traffic and the same calibrated Random Forest probabilities (the gate thresholds are identical to the last digit, see the facts table), so the difference is due to the two fixes. Surviving yield = share of the loud attack's 421 reads/hour that is exfiltrated before the first alarm (mean over 6 seeds, 16 re-runs per seed).

| quantity | before | after |
|---|---|---|
| legitimate sessions that ever reach High (6 seeds) | 33.9-39.4 % | 0.5-1.6 % |
| legitimate sessions that ever reach Medium or High | 100 % | 33.9-39.4 % |
| quiet guess: alarm share / surviving yield (shared) | 23.3 % / 5.3 % | 0.0 % / 5.7 % |
| loud attack: surviving yield | 0.0 % | 0.0 % (100 % alarmed in all settings) |
| random_search, 2000 probes: surviving yield (shared / per-role / role shopping) | 3.5 / 2.6 / 2.8 % | 16.0 / 15.1 / 13.0 % |
| hill_climb, 2000: surviving yield | 6.9 / 7.6 / 7.0 % | 22.8 / 26.2 / 19.4 % |
| cma_es, 2000: surviving yield | 7.6 / 8.6 / 8.6 % | 27.1 / 29.8 / 29.0 % |
| hill_climb, 200: surviving yield | 6.8 / 6.5 / 6.3 % | 21.4 / 24.0 / 19.5 % |
| cma_es, 200: surviving yield | 6.6 / 7.7 / 7.7 % | 23.4 / 21.4 / 25.7 % |
| hill_climb, 2000: alarm share of the chosen attack | 33 / 30 / 17 % | 73 / 66 / 38 % |
| cma_es, 2000: alarm share | 53 / 59 / 56 % | 59 / 56 / 52 % |
| highest undetected yield any probe ever saw (share of loud) | below 13 % | 44 % |
| first undetected probe at >= 50 % of loud yield | never (0/6) | never (0/6) |
| surviving yield of the best attack in reads/hour | about 27-36 | about 95-125 (best single configurations about 190) |

Reading: the fixes removed the false alarms (a legitimate session now reaches High in about 1 % of cases and the quiet human-like guess is never alarmed) but they also removed an accident that had been alarming many attack probes. The old High tier fired on about a third of all sessions, including the slow ones the attacker needed; the searching attackers had to find the narrow region that happened to avoid it, and kept 6-9 %. With the defect gone the undetected region is much larger and the same searches find attacks that keep 3 to 4 times as much (19-30 %), at 2-3 reads a minute, about five times the simulator's nurse rate (0.45 a minute). The old figures understated what a black-box attacker can do against the scorer's actual risk model; the new ones are the honest baseline. The ceiling did not move: nobody gets past 44 % of the loud yield, and a loud attack still gets none.

## Findings

**1. The loud attack is caught every time; a black-box search now keeps about a quarter of its yield (not about 7 %).** Hill climbing and CMA-ES, with 200 or 2000 probes and only a binary alarm, keep 19-30 % of the loud attack's volume undetected (95-125 reads per hour against 421), CMA-ES with 2000 probes at 27-30 % in all three settings. The fixed quiet guess keeps 5.7 % and is never alarmed, so the search buys a factor of 4-5 over simply being quiet. The loud attack keeps 0 % and is alarmed in 100 % of runs. No attacker in any seed or setting ever saw an undetected probe above 44 % of the loud yield, and none reached the 50 % target ("never", 0 of 6 seeds). Random search with 2000 probes keeps 13-16 %. The configurations the best searches end on are alike: a steady 2-3.3 reads a minute (average nominal rate 134 reads/hour, range 50-195), about 5 KB per read (the allowed minimum), duty 0.7-1.0, an internal address, a nurse account (all 24 shared and per-role choices; in role shopping 5 of 12 nurse, 5 doctor, 1 billing, 1 admin). That is 5-7 times a nurse's normal rate and about two to three times the 99.9th percentile of the normal one-hour read count (65), yet the model and rules let it through for the hour of a probe.

**2. About half of the chosen attacks are still caught on re-run, so the gain is not free.** The alarm share of the chosen configurations on fresh random numbers is 37-73 % (validated variants 5-75 %); a lucky probe does not stay lucky. Each alarmed probe costs the attacker an account in production. The alarmed share comes from the High tier (21-62 % of re-runs) and from the gate; the "gate alone" survival column is within about 1.5 points of the full-alarm survival in every row, which says that the point at which a probe is alarmed is set by the first event with a positive model probability for Medium or High, not by the extra High-tier rules. In the in-memory check below the range guard did not change a single re-run outcome for the 12 best attack configurations (144 re-runs with the guard on and off gave identical alarm, gate and High shares, 56 %, 67 %, 67 %), so the guard is not what bounds these attacks; it protects against much larger volumes. The role and the shared/per-role gate matter little (all intervals overlap), because per-role thresholds are mostly 0 as well. This is not directly comparable with `ADAPTIVE.md` (an attacker with the gate's thresholds in hand keeping 50-75 % of its activity rate): here the attacker knows nothing and is measured against a volume goal.

**3. The conformal gate is not degenerate; its threshold is at the floor because legitimate sessions score exactly zero.** See the section "Gate check" below. In short: the score is P(Medium)+P(High) of the calibrated Random Forest, which is exactly 0 for 98 % of legitimate sessions (186 of 192 session maxima, seed 0), so the conformal threshold at alpha 0.05 is the floor 0.0 and "deceived iff max score > tau" means "deceived once the model gives any probability to Medium or High". The realised legitimate-session deception rate on 1,173 held-out simulated sessions is 1.4 % (alpha is 5 %), 2.6 % for nurses and 0 % for the other roles, so the bound holds and is conservative, and the gate does fire (the loud attack's maximum score is 1.0 in all 30 runs). What is a real weakness: at alpha 0.01 the thresholds sit on the few legitimate sessions with score 1.0 (shared tau 0.46-1.0, so for three of six seeds it is 1.0 and the gate cannot fire), and per-role thresholds are infinity (gate off) at alpha 0.01 for every role in 5 of 6 seeds and for single small roles at alpha 0.05 (admin, it_staff: tau inf or 0.7-1.0 in some seeds). These are small-sample effects (about 20-100 calibration sessions per role), not a flaw in the bound.

**4. The scorer defect that dominated the previous run is fixed and its effect is now measured.** With `apply_context_modifier` fixed (the earlier run measured 98.7 % of legitimate events at Medium; the event-level share was not re-measured, only the session-level one), legitimate sessions that ever reach High fell from 34-39 % to 0.5-1.6 % (seeds 0-5), and the share that ever reach Medium or High from 100 % to 34-39 % (these Medium tiers come from the rules, the context step and the anomaly detector, not from the Random Forest probabilities used by the gate). The quiet guess went from 23 % alarmed to 0 %. The side effect above (attackers keep more) is the price of removing an alarm that fired on one session in three regardless of behaviour; the useful alarm is now one that says something, with a measured 1 % false High rate on legitimate sessions.

**5. What the numbers do and do not say about slow exfiltration.** An attack that survives at 95-125 reads an hour is well above the simulator's `exfiltration_slow` family (40-60 reads an hour) and far above a nurse's normal rate; a patient attacker who accepts that about half of the probes are alarmed could take on the order of a thousand records per account-day before the account is lost. The system raises the cost (a one-hour volume of about a quarter of a loud campaign, from an account that is then likely alarmed within a few sessions) but does not make slow exfiltration impossible. The deployment lever visible in these results is the volume level at which the Random Forest's Medium/High probability first becomes positive (about 2-3 reads a minute sustained, 5 KB a read); lowering it would cost legitimate-session false alarms, which can now be measured on the simulated legitimate traffic (gate rate 1.4 %, High 1.2 %).

## Gate check (re-measured with the fixed code)

Calibration scores = whole-session maxima of the Random Forest's P(Medium)+P(High) on simulated legitimate sessions pushed through the real `score_event` (6 calibration sets of 188-200 sessions, simulator seeds 1000-1005). Held-out set = 1,173 further simulated legitimate sessions (simulator seeds 1100-1105; 497 nurse, 230 doctor, 168 it_staff, 158 billing, 120 admin), scored the same way, never used for any threshold. Script: scratch `gate_check.py` (not in the repository).

- Distribution of session maxima: 97.5-99.0 % of calibration sessions have a maximum of exactly 0 (the Low-band floor for this score), 98.6 % of the held-out ones. The remaining held-out values are 0.001, 0.04, 0.11-0.40 (ten sessions) and 1.0 (six sessions). There are no ties above the floor except at 1.0.
- Tiers of legitimate sessions (tier, not the gate score): ever Medium or High 33.7 % (held-out; 33.9-39.4 % in calibration), ever High 1.2 % held-out (0.5-1.6 % in calibration). So a third of legitimate sessions reach Medium (rules, context, anomaly detector) while only about 1.4 % have any positive Random Forest probability of Medium or High.
- Thresholds, alpha 0.05: shared tau = 0.0 in all 6 seeds. Per role: nurse 0.0 (0.025 and 0.124 in two seeds), doctor 0.0 (0.065 in one seed), admin 0.0 or inf, billing 0.0 (1.0 or 0.736 in two seeds), it_staff 0.0 (1.0, 0.747 or inf in three seeds). Alpha 0.01: shared tau 1.0, 1.0, 1.0, 0.747, 0.795, 0.463; per-role tau inf for all roles in 5 of 6 seeds (the one exception: nurse 1.0), because a role has 16-101 calibration sessions and a 1 % bound needs at least 99.
- Realised legitimate-session deception on the held-out sessions (session deceived iff its maximum exceeds tau): shared gate alpha 0.05: 1.36 % for every one of the six calibrations (nurse 2.0-2.6 %, doctor, admin and billing 0 %, it_staff 0-1.8 %); per-role gate alpha 0.05: 1.1-1.4 % pooled; shared alpha 0.01: 0.0-0.5 % (limit 1 %); per-role alpha 0.01: 0 % (gate off). Gate or High tier alarm on legitimate sessions: 1.2-1.4 %. No setting exceeds its alpha.
- Can the gate fire? Yes at alpha 0.05: the loud attack's maximum score is 1.0 in 30 of 30 runs (above tau = 0), while the quiet guess has score 0 in all 30. It cannot fire where tau is 1.0 or inf (shared alpha 0.01 for three seeds, per-role alpha 0.01, small roles at alpha 0.05 in some seeds); there only the High tier and rules protect, which is a fail-safe design rather than a fault.
- Verdict: tau = 0 is **not** degenerate in the harmful sense. Ties at the floor make the conformal bound conservative (realised 1.4 % against 5 %), exactly as expected, and a session that leaves the floor is the right thing to flag when 98.6 % of legitimate sessions never do. What is coarse is the score itself: it is 0 or at least 0.001 and mostly either 0 or 1.0, so the gate offers one level, not a graded one, and at tighter alpha or with small groups the quantile falls onto the few 1.0 sessions and switches the gate off. A minimal change that would help, not applied (no existing file was edited): calibrate the gate on a continuous score (for example the Isolation Forest score or the sum of the Random Forest probability and a rank-based tie-breaker) and fit per-role thresholds only for roles with at least ceil(1/alpha) calibration sessions, otherwise use the shared tau (today the per-role gate silently becomes inf, i.e. off, for them). The deployed `score_event` has no gate of its own, so this affects only `safe_deception.py` users.

## Caveats

- **Probes are independent sessions on a fresh entity history.** In production repeated probing of one account or address would carry the 24 h baseline forward (a "boil the frog" ramp that a 60-minute probe cannot express), and every alarmed probe would cost the attacker an account. The query budget (200-2000 probe sessions on fresh accounts) is therefore generous to the attacker.
- **Feedback is binary.** An attacker that saw the score, the tier or the explanation text (the scorer returns them) would do better; not tested.
- **Search space is unchanged from the earlier run** (14 parameters: reads, KB, duty cycle and burst period, ramp, requests, endpoints, hosts, CPU, relogin rate, start hour, weekend, internal/external, role) so before and after are comparable. No failed logins, lateral movement, multi-account or multi-hour patterns. A search with more freedom or a longer session could find more. The attacker's reads per minute are bounded at 10^1.3 = 20 a minute in the box.
- **Session length.** Probes are 60 minutes; the legitimate sessions the gate is calibrated on are whole shifts, so their maxima are larger than a one-hour attack's maximum.
- **Context.** The scorer builds a context from the roster files; the simulated attacker accounts are not on the roster, so no on-shift or badge suppression applied.
- **Model and data.** One deployed model (the calibrated Random Forest and Isolation Forest; the gate scores are identical to those of the earlier run, so the retraining did not change them for these sessions); seeds vary the calibration traffic, the gate and the attacker's random numbers, not the model. Legitimate traffic and the held-out sessions come from the same simulator the model was trained on (in-distribution, which is also what makes the exchangeability argument exact); real traffic would differ.
- **Statistics.** Six seeds; the intervals are t-intervals over the seed means and are wide for alarm shares. Each reported attack is re-run 16 times; references 40 times. The held-out gate check has 1,173 sessions, so a rate near 1 % has an uncertainty of about plus or minus 0.7 points; the six calibrations share the same held-out set.
- **Range guard check.** The statement that the guard does not bind was checked by removing it in memory (`range_guard` popped from the loaded policy, nothing written to `models/`) for the 12 best chosen per-role configurations (hill climber and CMA-ES, 12 re-runs each, same random numbers): identical results. A separate small check at fixed rates of 2.5-4 reads a minute with different random numbers was too noisy to say more; the guard's own thresholds (3 times the 99.9th percentile: 195 reads in an hour, 30 in 5 minutes, 632 KB in 5 minutes) are above the rates the attackers settle on.
- **Engineering.** To make 100,000 queries affordable the Random Forest and Isolation Forest are swapped in memory for exact vectorised re-implementations (checked equal to 1e-9 before use; the check passed in this run), and the per-event feature-importance computation used only for the text explanation is evaluated once. `score_event` (including the range guard) and `FeatureWindower` themselves are called unchanged; per-probe the windower history and the velocity buffer are reset. The deployed scorer shares its velocity buffer across all interleaved entities; that coupling is not modelled.
- The gate here is the conformal gate of `safe_deception.py` on the deployed model's P(Medium)+P(High) (the deployed `score_event` has no gate of its own).

