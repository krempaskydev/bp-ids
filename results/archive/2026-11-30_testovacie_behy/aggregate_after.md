# Agregovane vysledky - profil `after` (1 behov)

Hodnoty: priemer ± smerodajna odchylka cez behy.

## Scenare

| Scenar | Typ | Detekovane | Latencia (s) | Pocet alertov |
|---|---|---|---|---|
| baseline_benign | baseline | — | — | 13.00 ± 0.00 |
| portscan | core | 1/1 | 0.11 ± 0.00 | 48.00 ± 0.00 |
| portscan_fast_control | core | 1/1 | 0.08 ± 0.00 | 1.00 ± 0.00 |
| portscan_low_and_slow | evasion | 1/1 | 39.08 ± 0.00 | 1.00 ± 0.00 |
| portscan_fragmented | evasion | 1/1 | 0.10 ± 0.00 | 2.00 ± 0.00 |
| dos_synflood | core | 1/1 | 0.02 ± 0.00 | 1416.00 ± 0.00 |
| ssh_bruteforce | core | 1/1 | 0.32 ± 0.00 | 3.00 ± 0.00 |
| web_sqli | core | 1/1 | 0.16 ± 0.00 | 143.00 ± 0.00 |
| web_scan_nikto | core | 1/1 | 0.12 ± 0.00 | 757.00 ± 0.00 |

## Suhrnne metriky (zakladne scenare; evazne su vyhodnotene zvlast)

| Metrika | Hodnota |
|---|---|
| TP (detekovane zakladne scenare) | 6.00 ± 0.00 |
| FN | 0.00 ± 0.00 |
| FP (10 s sloty s alertom v benignom okne) | 6.00 ± 0.00 |
| TN (10 s sloty bez alertu) | 13.00 ± 0.00 |
| Precision | 50.0 % ± 0.0 |
| Recall | 100.0 % ± 0.0 |
| F1-skore | 66.7 % ± 0.0 |
| FPR (miera falosnych poplachov) | 31.6 % ± 0.0 |
| Precision na urovni alertov | 98.6 % ± 0.0 |
| FP alerty spolu | 34.00 ± 0.00 |
| FP alerty za minutu | 3.04 ± 0.00 |
