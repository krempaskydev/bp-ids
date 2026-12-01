# Agregovane vysledky - profil `after` (3 behov)

Hodnoty: priemer ± smerodajna odchylka cez behy.

## Scenare

| Scenar | Typ | Detekovane | Latencia (s) | Pocet alertov |
|---|---|---|---|---|
| baseline_benign | baseline | — | — | 7.33 ± 0.58 |
| portscan | core | 3/3 | 0.10 ± 0.00 | 48.33 ± 1.15 |
| portscan_fast_control | core | 3/3 | 0.09 ± 0.01 | 1.00 ± 0.00 |
| portscan_low_and_slow | evasion | 3/3 | 39.11 ± 0.01 | 1.00 ± 0.00 |
| portscan_fragmented | evasion | 3/3 | 0.10 ± 0.00 | 2.00 ± 0.00 |
| dos_synflood | core | 3/3 | 0.03 ± 0.00 | 1195.33 ± 53.38 |
| ssh_bruteforce | core | 3/3 | 0.31 ± 0.03 | 3.00 ± 0.00 |
| web_sqli | core | 3/3 | 0.15 ± 0.01 | 143.00 ± 0.00 |
| web_scan_nikto | core | 3/3 | 0.13 ± 0.01 | 756.67 ± 2.08 |

## Suhrnne metriky (zakladne scenare; evazne su vyhodnotene zvlast)

| Metrika | Hodnota |
|---|---|
| TP (detekovane zakladne scenare) | 6.00 ± 0.00 |
| FN | 0.00 ± 0.00 |
| FP (10 s sloty s alertom v benignom okne) | 7.33 ± 0.58 |
| TN (10 s sloty bez alertu) | 11.67 ± 0.58 |
| Precision | 45.1 % ± 1.9 |
| Recall | 100.0 % ± 0.0 |
| F1-skore | 62.1 % ± 1.8 |
| FPR (miera falosnych poplachov) | 38.6 % ± 3.0 |
| Precision na urovni alertov | 98.7 % ± 0.2 |
| FP alerty spolu | 29.33 ± 3.06 |
| FP alerty za minutu | 2.62 ± 0.27 |
