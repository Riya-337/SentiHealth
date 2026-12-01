# Per-user deception budget on CERT r4.2 (time-ordered)

Per-role conformal gate, then at most B deceptions per user in any 30 days; flagged sessions beyond the budget go to a human analyst instead of decoys. Same data, detectors and protocol as `CERT_SESSIONS.md`. Mean of 5 seeds; rates pooled over seeds. 'Worst role' averages each role over seeds and takes the maximum; 'roles above alpha' counts role-seeds significantly above alpha with users as clusters (roles of 5+ users), and without clustering in brackets. 'Most deceptions, one user' is the largest number of deceived legitimate sessions any single user received in the evaluation period (2011-01 to 2011-05, about five months, so at most B x 5 under the budget), maximum over seeds. 'Legit escalated' is the share of legitimate sessions the gate flagged that the budget sends to an analyst instead (analyst workload).

## Detector: xgb

| alpha | rule | legit deceived | worst role | roles above alpha | most deceptions, one user | legit escalated | malicious deceived | malicious escalated to analyst |
|---|---|---|---|---|---|---|---|---|
| 0.05 | gate | 4.85 % | 18.09 % | 0 / 145 (59 / 195) | 474 | 0.00 % | 86.26 % | 0.00 % |
| 0.05 | B=5 | 1.20 % | 2.78 % | 0 / 145 (0 / 195) | 25 | 3.65 % | 10.47 % | 75.79 % |
| 0.05 | B=3 | 0.81 % | 1.74 % | 0 / 145 (0 / 195) | 15 | 4.04 % | 6.93 % | 79.34 % |
| 0.05 | B=2 | 0.58 % | 1.21 % | 0 / 145 (0 / 195) | 10 | 4.27 % | 4.49 % | 81.77 % |
| 0.05 | B=1 | 0.32 % | 0.63 % | 0 / 145 (0 / 195) | 5 | 4.53 % | 1.66 % | 84.60 % |
| 0.01 | gate | 1.01 % | 6.68 % | 0 / 145 (61 / 195) | 225 | 0.00 % | 66.32 % | 0.00 % |
| 0.01 | B=5 | 0.33 % | 2.18 % | 0 / 145 (3 / 195) | 24 | 0.69 % | 9.36 % | 56.95 % |
| 0.01 | B=3 | 0.23 % | 1.42 % | 0 / 145 (0 / 195) | 15 | 0.78 % | 6.48 % | 59.83 % |
| 0.01 | B=2 | 0.17 % | 1.00 % | 0 / 145 (0 / 195) | 10 | 0.85 % | 5.04 % | 61.27 % |
| 0.01 | B=1 | 0.09 % | 0.55 % | 0 / 145 (0 / 195) | 5 | 0.92 % | 2.49 % | 63.82 % |

## Detector: iforest

| alpha | rule | legit deceived | worst role | roles above alpha | most deceptions, one user | legit escalated | malicious deceived | malicious escalated to analyst |
|---|---|---|---|---|---|---|---|---|
| 0.05 | gate | 4.85 % | 5.98 % | 0 / 145 (0 / 195) | 339 | 0.00 % | 12.74 % | 0.00 % |
| 0.05 | B=5 | 1.94 % | 4.09 % | 0 / 145 (0 / 195) | 25 | 2.92 % | 8.14 % | 4.60 % |
| 0.05 | B=3 | 1.37 % | 2.77 % | 0 / 145 (0 / 195) | 15 | 3.49 % | 5.26 % | 7.48 % |
| 0.05 | B=2 | 1.01 % | 1.94 % | 0 / 145 (0 / 195) | 10 | 3.84 % | 3.93 % | 8.81 % |
| 0.05 | B=1 | 0.57 % | 1.02 % | 0 / 145 (0 / 195) | 5 | 4.28 % | 2.60 % | 10.14 % |
| 0.01 | gate | 0.96 % | 1.48 % | 0 / 145 (0 / 195) | 123 | 0.00 % | 3.43 % | 0.00 % |
| 0.01 | B=5 | 0.65 % | 1.42 % | 0 / 145 (0 / 195) | 21 | 0.30 % | 3.43 % | 0.00 % |
| 0.01 | B=3 | 0.50 % | 1.26 % | 0 / 145 (0 / 195) | 13 | 0.46 % | 2.66 % | 0.78 % |
| 0.01 | B=2 | 0.38 % | 1.07 % | 0 / 145 (0 / 195) | 9 | 0.57 % | 2.27 % | 1.16 % |
| 0.01 | B=1 | 0.23 % | 0.72 % | 0 / 145 (0 / 195) | 5 | 0.72 % | 1.27 % | 2.16 % |

