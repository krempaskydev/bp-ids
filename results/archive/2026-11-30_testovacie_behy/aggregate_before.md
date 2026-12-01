# Agregovane vysledky - profil `before` (1 behov)

Hodnoty: priemer ± smerodajna odchylka cez behy.

## Scenare

| Scenar | Typ | Detekovane | Latencia (s) | Pocet alertov |
|---|---|---|---|---|
| baseline_benign | baseline | — | — | 57.00 ± 0.00 |
| portscan | core | 1/1 | 0.12 ± 0.00 | 45.00 ± 0.00 |
| portscan_fast_control | core | 1/1 | 0.09 ± 0.00 | 1.00 ± 0.00 |
| portscan_low_and_slow | evasion | 0/1 | N/A | 0.00 ± 0.00 |
| portscan_fragmented | evasion | 1/1 | 0.09 ± 0.00 | 1.00 ± 0.00 |
| dos_synflood | core | 1/1 | 0.03 ± 0.00 | 1445.00 ± 0.00 |
| ssh_bruteforce | core | 1/1 | 0.32 ± 0.00 | 4.00 ± 0.00 |
| web_sqli | core | 1/1 | 0.17 ± 0.00 | 1307.00 ± 0.00 |
| web_scan_nikto | core | 1/1 | 0.12 ± 0.00 | 762.00 ± 0.00 |

## Suhrnne metriky (zakladne scenare; evazne su vyhodnotene zvlast)

| Metrika | Hodnota |
|---|---|
| TP (detekovane zakladne scenare) | 6.00 ± 0.00 |
| FN | 0.00 ± 0.00 |
| FP (10 s sloty s alertom v benignom okne) | 18.00 ± 0.00 |
| TN (10 s sloty bez alertu) | 1.00 ± 0.00 |
| Precision | 25.0 % ± 0.0 |
| Recall | 100.0 % ± 0.0 |
| F1-skore | 40.0 % ± 0.0 |
| FPR (miera falosnych poplachov) | 94.7 % ± 0.0 |
| Precision na urovni alertov | 96.4 % ± 0.0 |
| FP alerty spolu | 135.00 ± 0.00 |
| FP alerty za minutu | 18.93 ± 0.00 |
