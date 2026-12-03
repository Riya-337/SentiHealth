# Adaptive attacker: the cost of avoiding the deception gate

Generated 2026-12-02T17:33:00+00:00. **Synthetic data**, 5 seeds, 28 days, 300 users per seed, 970 attack sessions in the evaluation period. The attacker knows the gate and its thresholds and scales its activity towards a legitimate role's average profile until no event is deceived. lambda* = share of its activity rate it can keep (1 = the original attack, 0 = average legitimate behaviour). See the docstring of ml/experiments/adaptive_attacker.py for the model and its limits.

## Detector: xgb

| alpha | gate | median lambda* | mean lambda* | sessions never deceived as they were (lambda* = 1) | sessions keeping >= 50 % |
|---|---|---|---|---|---|
| 0.05 | shared threshold | 0.65 | 0.48 | 4.0 % | 55.2 % |
| 0.05 | per-role, own role | 0.65 | 0.47 | 4.1 % | 53.4 % |
| 0.05 | per-role, role shopping | 0.65 | 0.52 | 5.1 % | 59.1 % |
| 0.01 | shared threshold | 0.80 | 0.63 | 7.6 % | 66.0 % |
| 0.01 | per-role, own role | 0.85 | 0.64 | 8.0 % | 67.2 % |
| 0.01 | per-role, role shopping | 0.90 | 0.70 | 16.0 % | 71.0 % |

Per attack family, alpha = 0.01, median lambda* (shared / per-role / role shopping):

| family | sessions | shared | per-role | role shopping |
|---|---|---|---|---|
| brute_force | 39 | 0.00 | 0.00 | 0.00 |
| brute_force_slow | 23 | 0.00 | 0.00 | 0.00 |
| credential_stuffing | 408 | 0.85 | 0.90 | 0.95 |
| ddos_mild | 101 | 0.45 | 0.45 | 0.45 |
| ddos_severe | 99 | 0.30 | 0.30 | 0.30 |
| exfiltration | 30 | 0.05 | 0.05 | 0.30 |
| exfiltration_slow | 189 | 0.90 | 0.90 | 0.95 |
| insider_offhours | 29 | 0.25 | 0.15 | 0.60 |
| normal | 1 | 1.00 | 1.00 | 1.00 |
| ransomware | 16 | 0.12 | 0.17 | 0.50 |
| recon | 35 | 1.00 | 1.00 | 1.00 |

Role an attacker would shop for at alpha = 0.01: admin, billing, it_staff (per seed: billing, it_staff, billing, it_staff, admin).

## Detector: iforest

| alpha | gate | median lambda* | mean lambda* | sessions never deceived as they were (lambda* = 1) | sessions keeping >= 50 % |
|---|---|---|---|---|---|
| 0.05 | shared threshold | 0.70 | 0.64 | 30.7 % | 66.1 % |
| 0.05 | per-role, own role | 0.65 | 0.63 | 30.6 % | 63.7 % |
| 0.05 | per-role, role shopping | 0.75 | 0.68 | 31.4 % | 71.0 % |
| 0.01 | shared threshold | 0.90 | 0.74 | 47.4 % | 76.9 % |
| 0.01 | per-role, own role | 0.95 | 0.75 | 48.1 % | 79.5 % |
| 0.01 | per-role, role shopping | 1.00 | 0.81 | 52.7 % | 87.1 % |

Per attack family, alpha = 0.01, median lambda* (shared / per-role / role shopping):

| family | sessions | shared | per-role | role shopping |
|---|---|---|---|---|
| brute_force | 39 | 0.00 | 0.00 | 0.00 |
| brute_force_slow | 23 | 0.10 | 0.10 | 0.10 |
| credential_stuffing | 408 | 0.60 | 0.65 | 0.80 |
| ddos_mild | 101 | 1.00 | 1.00 | 1.00 |
| ddos_severe | 99 | 1.00 | 1.00 | 1.00 |
| exfiltration | 30 | 0.23 | 0.25 | 0.43 |
| exfiltration_slow | 189 | 1.00 | 1.00 | 1.00 |
| insider_offhours | 29 | 1.00 | 1.00 | 1.00 |
| normal | 1 | 1.00 | 1.00 | 1.00 |
| ransomware | 16 | 0.40 | 0.40 | 0.47 |
| recon | 35 | 1.00 | 1.00 | 1.00 |

Role an attacker would shop for at alpha = 0.01: admin, billing, doctor, it_staff (per seed: doctor, it_staff, billing, doctor, admin).

## Reading the tables

- A low lambda* means the attacker must slow down to close to normal behaviour to stay undeceived: deception then costs it most of its speed.
- Role shopping shows the price of per-role thresholds: an attacker who controls an account of the most permissive role gets the most room.
- Interpolated feature vectors are not all reachable by real behaviour, so these costs are lower bounds on what a real attacker pays.
