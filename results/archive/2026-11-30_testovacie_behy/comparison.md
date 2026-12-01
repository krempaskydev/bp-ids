# Porovnanie pred / po ladeni pravidiel (kap. 5.3, 5.4)

Pred: 1 behov, po: 1 behov.

| Metrika | Pred ladenim | Po ladeni |
|---|---|---|
| TP (detekovane zakladne scenare) | 6.00 ± 0.00 | 6.00 ± 0.00 |
| FN | 0.00 ± 0.00 | 0.00 ± 0.00 |
| FP (10 s sloty s alertom v benignom okne) | 18.00 ± 0.00 | 6.00 ± 0.00 |
| TN (10 s sloty bez alertu) | 1.00 ± 0.00 | 13.00 ± 0.00 |
| Precision | 25.0 % ± 0.0 | 50.0 % ± 0.0 |
| Recall | 100.0 % ± 0.0 | 100.0 % ± 0.0 |
| F1-skore | 40.0 % ± 0.0 | 66.7 % ± 0.0 |
| FPR (miera falosnych poplachov) | 94.7 % ± 0.0 | 31.6 % ± 0.0 |
| Precision na urovni alertov | 96.4 % ± 0.0 | 98.6 % ± 0.0 |
| FP alerty spolu | 135.00 ± 0.00 | 34.00 ± 0.00 |
| FP alerty za minutu | 18.93 ± 0.00 | 3.04 ± 0.00 |

## Detekcia scenarov

| Scenar | Typ | Pred | Po |
|---|---|---|---|
| portscan | core | 1/1 | 1/1 |
| portscan_fast_control | core | 1/1 | 1/1 |
| portscan_low_and_slow | evasion | 0/1 | 1/1 |
| portscan_fragmented | evasion | 1/1 | 1/1 |
| dos_synflood | core | 1/1 | 1/1 |
| ssh_bruteforce | core | 1/1 | 1/1 |
| web_sqli | core | 1/1 | 1/1 |
| web_scan_nikto | core | 1/1 | 1/1 |
