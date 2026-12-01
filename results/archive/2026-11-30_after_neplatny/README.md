# Neplatný beh after_r1_20261130T194055Z (nezaradiť do výsledkov)

Beh bol spustený so starou verziou `scripts/attacks/run_all.sh`, ktorá mala
medzi všetkými scenármi pauzu 10 s.

Pravidlo sid 9000003 (`threshold:type both, track by_src, count 10, seconds 120`)
sa spustilo počas scenára `portscan` o 19:44:20 UTC. Typ `both` povolí najviac
1 alert za 120 s z jednej zdrojovej IP, takže low-and-slow scan
(19:44:51 – 19:46:15 UTC) od toho istého útočníka bol potlačený a vyhodnotený
ako nedetekovaný. Scenáre teda neboli navzájom nezávislé.

Oprava: pred scenármi 6 a 7 je pauza 130 s (dlhšia ako najdlhšie prahové okno).
Opakovaný beh s opravou: `results/runs/after_r1_20261130T200159Z`
(low-and-slow detekovaný, latencia 39 s).

Metodický záver pre kap. 3.6: pauza medzi scenármi od toho istého útočníka
musí byť dlhšia ako najdlhšie časové okno prahových pravidiel.
