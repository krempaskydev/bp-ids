#!/usr/bin/env bash
# Spusti vsetky testovacie scenare za sebou (v attacker kontajneri) a zaznamena
# presne casy do $RUN_DIR/attack_log.jsonl (ground truth pre evaluate.py).
#
# Benigna prevadzka NIE je sucastou tohto skriptu - bezi paralelne na pozadi
# v kontajneri "client" (spusta ju scripts/run_experiment.sh na hostitelovi).
# Medzi scenarmi je pauza PAUSE sekund, aby sa casove okna jednoznacne
# odlisili (musi byt > GRACE_SECONDS v evaluate.py).
#
# Pouzitie (normalne cez scripts/run_experiment.sh):
#   docker exec -e RUN_DIR=/results/runs/<id> attacker bash /scripts/attacks/run_all.sh
set -e

export RUN_DIR="${RUN_DIR:-/results/runs/manual_$(date -u +%Y%m%dT%H%M%SZ)}"
PAUSE="${PAUSE:-10}"
# Pauza pred eváznymi scenármi 6 a 7 musí byť dlhšia ako najdlhšie prahové
# okno vlastných pravidiel (sid 9000003: 120 s). "threshold:type both" povolí
# najviac 1 alert za okno z jednej zdrojovej IP - bez tejto pauzy by alert
# vyvolaný predchádzajúcim scenárom (portscan, kontrolný scan) potlačil
# detekciu nasledujúceho scenára a scenáre by neboli nezávislé.
# (Namerané v behu after_r1_20261130T194055Z: 9000003 sa spustilo počas
# portscanu o 19:44:20 a low-and-slow scan 19:44:51-19:46:15 bol potlačený.)
PAUSE_LONG="${PAUSE_LONG:-130}"
mkdir -p "$RUN_DIR"
chmod 777 "$RUN_DIR"           # aby evaluate.py na hostitelovi (bez root) mohol zapisovat
: > "$RUN_DIR/attack_log.jsonl"

# step <popis> <skript> [pauza_po_scenari]
step() {
    echo "############################################"
    echo "# $1"
    echo "############################################"
    "$2"
    sleep "${3:-$PAUSE}"
}

step "0.  Baseline (cista benigna prevadzka - FP/TN)"        /scripts/attacks/00_baseline.sh
step "1.  Port scan so zistovanim sluzieb a OS (recon)"     /scripts/attacks/01_portscan.sh
step "6a. Kontrolny rychly scan (k scenaru 6)"              /scripts/attacks/06a_portscan_fast_control.sh "$PAUSE_LONG"
step "6.  Low-and-slow port scan (evazia - cas)"            /scripts/attacks/06_portscan_slow.sh "$PAUSE_LONG"
step "7.  Fragmentovany port scan (evazia - protokol)"      /scripts/attacks/07_portscan_fragmented.sh
step "2.  DoS - SYN flood"                                  /scripts/attacks/02_dos_synflood.sh
step "3.  SSH brute-force"                                  /scripts/attacks/03_ssh_bruteforce.sh
step "4.  Web SQL injection (DVWA)"                         /scripts/attacks/04_web_sqli.sh
step "5.  Web vulnerability scan (nikto)"                   /scripts/attacks/05_web_scan_nikto.sh

echo ""
echo "Vsetky scenare dokoncene. Ground truth: $RUN_DIR/attack_log.jsonl"
