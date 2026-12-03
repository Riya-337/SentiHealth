# Unsupervised layer: what the Isolation Forest adds

**Simulated data.** Test period rows: 49,329; held-out family (never seen in training): `credential_stuffing`. Thresholds come from validation normals. Variants are defined in `ml/experiments/unsupervised_layer.py`.

## Overall

| Variant | attack rows Medium+ | attack rows High | normal rows Medium+ | normal rows High | legit sessions Medium+ | legit sessions High |
|---|---|---|---|---|---|---|
| S0 supervised + rules | 0.809 | 0.230 | 0.0000 | 0.0000 | 0.012 | 0.012 |
| S1 deployed (dissent at 1 %) | 0.992 | 0.230 | 0.0259 | 0.0000 | 0.442 | 0.012 |
| S2 dissent at 0.5% | 0.975 | 0.230 | 0.0098 | 0.0000 | 0.320 | 0.012 |
| S2 dissent at 0.1% | 0.896 | 0.230 | 0.0010 | 0.0000 | 0.116 | 0.012 |
| S3 sustained >= 3 flags in 15 min -> High | 0.999 | 0.910 | 0.0370 | 0.0300 | 0.442 | 0.291 |
| S4 sustained >= 3 and (supervised or rule >= Medium) -> High | 0.992 | 0.778 | 0.0259 | 0.0000 | 0.442 | 0.012 |
| S3 sustained >= 5 flags in 15 min -> High | 0.999 | 0.857 | 0.0296 | 0.0177 | 0.442 | 0.233 |
| S4 sustained >= 5 and (supervised or rule >= Medium) -> High | 0.992 | 0.742 | 0.0259 | 0.0000 | 0.442 | 0.012 |
| S3 sustained >= 10 flags in 15 min -> High | 0.992 | 0.629 | 0.0260 | 0.0027 | 0.442 | 0.116 |
| S4 sustained >= 10 and (supervised or rule >= Medium) -> High | 0.992 | 0.571 | 0.0259 | 0.0000 | 0.442 | 0.012 |
| S5 threshold 1.0%: Medium at >= 2 flags, High at >= 3 with support | 0.951 | 0.778 | 0.0404 | 0.0000 | 0.366 | 0.012 |
| S5 threshold 1.0%: Medium at >= 3 flags, High at >= 5 with support | 0.942 | 0.742 | 0.0300 | 0.0000 | 0.291 | 0.012 |
| S5 threshold 0.5%: Medium at >= 2 flags, High at >= 3 with support | 0.943 | 0.774 | 0.0176 | 0.0000 | 0.273 | 0.012 |
| S5 threshold 0.5%: Medium at >= 3 flags, High at >= 5 with support | 0.933 | 0.735 | 0.0120 | 0.0000 | 0.227 | 0.012 |

## Campaign-level detection by family (Medium+ / High)

| Variant | brute_force | brute_force_slow | credential_stuffing | ddos_mild | ddos_severe | exfiltration | exfiltration_slow | insider_offhours | ransomware | recon |
|---|---|---|---|---|---|---|---|---|---|---|
| S0 supervised + rules | 1.00 / 1.00 (n=1) | 1.00 / 0.50 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 0.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 0.75 / 0.00 (n=4) | 1.00 / 1.00 (n=1) | 0.00 / 0.00 (n=4) |
| S1 deployed (dissent at 1 %) | 1.00 / 1.00 (n=1) | 1.00 / 0.50 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 0.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 0.00 (n=4) | 1.00 / 1.00 (n=1) | 1.00 / 0.00 (n=4) |
| S2 dissent at 0.5% | 1.00 / 1.00 (n=1) | 1.00 / 0.50 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 0.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 0.00 (n=4) | 1.00 / 1.00 (n=1) | 1.00 / 0.00 (n=4) |
| S2 dissent at 0.1% | 1.00 / 1.00 (n=1) | 1.00 / 0.50 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 0.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 0.75 / 0.00 (n=4) | 1.00 / 1.00 (n=1) | 0.75 / 0.00 (n=4) |
| S3 sustained >= 3 flags in 15 min -> High | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=4) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=4) |
| S4 sustained >= 3 and (supervised or rule >= Medium) -> High | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 0.75 (n=4) | 1.00 / 1.00 (n=1) | 1.00 / 0.00 (n=4) |
| S3 sustained >= 5 flags in 15 min -> High | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=4) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=4) |
| S4 sustained >= 5 and (supervised or rule >= Medium) -> High | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 0.75 (n=4) | 1.00 / 1.00 (n=1) | 1.00 / 0.00 (n=4) |
| S3 sustained >= 10 flags in 15 min -> High | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 0.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=4) | 1.00 / 1.00 (n=1) | 1.00 / 0.50 (n=4) |
| S4 sustained >= 10 and (supervised or rule >= Medium) -> High | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 0.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 0.75 (n=4) | 1.00 / 1.00 (n=1) | 1.00 / 0.00 (n=4) |
| S5 threshold 1.0%: Medium at >= 2 flags, High at >= 3 with support | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 0.75 (n=4) | 1.00 / 1.00 (n=1) | 1.00 / 0.00 (n=4) |
| S5 threshold 1.0%: Medium at >= 3 flags, High at >= 5 with support | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 0.75 (n=4) | 1.00 / 1.00 (n=1) | 1.00 / 0.00 (n=4) |
| S5 threshold 0.5%: Medium at >= 2 flags, High at >= 3 with support | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 0.75 (n=4) | 1.00 / 1.00 (n=1) | 1.00 / 0.00 (n=4) |
| S5 threshold 0.5%: Medium at >= 3 flags, High at >= 5 with support | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 1.00 (n=2) | 1.00 / 1.00 (n=1) | 1.00 / 0.75 (n=4) | 1.00 / 1.00 (n=1) | 1.00 / 0.00 (n=4) |

## How to read this

- Rows are entity-minutes and consecutive rows of one campaign are not independent; campaign-level numbers rest on few campaigns per family.
- A legitimate SESSION counts as a false alarm if any of its rows reaches the tier, so session rates are the ones an analyst feels.
- Everything is simulated by the same author as the detectors; see the README's limitations.
