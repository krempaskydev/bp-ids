# Porovnanie pred / po ladeni pravidiel (kap. 5.3, 5.4)

Pred: 3 behov, po: 3 behov.

| Metrika | Pred ladenim | Po ladeni |
|---|---|---|
| TP (detekovane zakladne scenare) | 6.00 ± 0.00 | 6.00 ± 0.00 |
| FN | 0.00 ± 0.00 | 0.00 ± 0.00 |
| FP (10 s sloty s alertom v benignom okne) | 17.00 ± 1.00 | 7.33 ± 0.58 |
| TN (10 s sloty bez alertu) | 2.00 ± 1.00 | 11.67 ± 0.58 |
| Precision | 26.1 % ± 1.1 | 45.1 % ± 1.9 |
| Recall | 100.0 % ± 0.0 | 100.0 % ± 0.0 |
| F1-skore | 41.4 % ± 1.4 | 62.1 % ± 1.8 |
| FPR (miera falosnych poplachov) | 89.5 % ± 5.3 | 38.6 % ± 3.0 |
| Precision na urovni alertov | 91.5 % ± 0.7 | 98.7 % ± 0.2 |
| FP alerty spolu | 210.67 ± 9.29 | 29.33 ± 3.06 |
| FP alerty za minutu | 18.72 ± 0.82 | 2.62 ± 0.27 |

## Detekcia scenarov

| Scenar | Typ | Pred | Po |
|---|---|---|---|
| portscan | core | 3/3 | 3/3 |
| portscan_fast_control | core | 3/3 | 3/3 |
| portscan_low_and_slow | evasion | 0/3 | 3/3 |
| portscan_fragmented | evasion | 3/3 | 3/3 |
| dos_synflood | core | 3/3 | 3/3 |
| ssh_bruteforce | core | 3/3 | 3/3 |
| web_sqli | core | 3/3 | 3/3 |
| web_scan_nikto | core | 3/3 | 3/3 |
