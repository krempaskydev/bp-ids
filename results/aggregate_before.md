# Agregovane vysledky - profil `before` (3 behov)

Hodnoty: priemer ± smerodajna odchylka cez behy.

## Scenare

| Scenar | Typ | Detekovane | Latencia (s) | Pocet alertov |
|---|---|---|---|---|
| baseline_benign | baseline | — | — | 57.00 ± 9.54 |
| portscan | core | 3/3 | 0.09 ± 0.01 | 48.33 ± 0.58 |
| portscan_fast_control | core | 3/3 | 0.09 ± 0.01 | 1.00 ± 0.00 |
| portscan_low_and_slow | evasion | 0/3 | N/A | 0.00 ± 0.00 |
| portscan_fragmented | evasion | 3/3 | 0.10 ± 0.01 | 1.00 ± 0.00 |
| dos_synflood | core | 3/3 | 0.03 ± 0.00 | 1311.67 ± 108.81 |
| ssh_bruteforce | core | 3/3 | 0.35 ± 0.00 | 4.00 ± 0.00 |
| web_sqli | core | 3/3 | 0.16 ± 0.01 | 142.00 ± 0.00 |
| web_scan_nikto | core | 3/3 | 0.13 ± 0.00 | 762.00 ± 3.46 |

## Suhrnne metriky (zakladne scenare; evazne su vyhodnotene zvlast)

| Metrika | Hodnota |
|---|---|
| TP (detekovane zakladne scenare) | 6.00 ± 0.00 |
| FN | 0.00 ± 0.00 |
| FP (10 s sloty s alertom v benignom okne) | 17.00 ± 1.00 |
| TN (10 s sloty bez alertu) | 2.00 ± 1.00 |
| Precision | 26.1 % ± 1.1 |
| Recall | 100.0 % ± 0.0 |
| F1-skore | 41.4 % ± 1.4 |
| FPR (miera falosnych poplachov) | 89.5 % ± 5.3 |
| Precision na urovni alertov | 91.5 % ± 0.7 |
| FP alerty spolu | 210.67 ± 9.29 |
| FP alerty za minutu | 18.72 ± 0.82 |
