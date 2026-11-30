# Osnova bakalárskej práce

**Názov:** Návrh a implementácia systému na detekciu prienikov (IDS) v lokálnej počítačovej sieti

## Úvod

**Aktuálnosť témy:** rastúci počet útokov na lokálne siete a serverové služby, povinnosti detekcie a riešenia kybernetických bezpečnostných incidentov podľa zákona č. 69/2018 Z. z., IDS ako základný prvok monitorovania siete.

**Hlavný cieľ:** Navrhnúť a implementovať systém na detekciu prienikov v izolovanej lokálnej sieti a overiť jeho účinnosť pri detekcii vybraných typov útokov.

**Čiastkové ciele:**
1. Analyzovať a porovnať vybrané IDS nástroje a zdôvodniť výber nástroja pre praktickú časť.
2. Navrhnúť testovaciu topológiu, umiestnenie senzora a sadu detekčných pravidiel vrátane vlastných pravidiel.
3. Implementovať riešenie vo virtualizovanom prostredí vrátane zberu a zobrazenia alertov.
4. Otestovať riešenie na definovaných scenároch a vyhodnotiť ho pomocou metrík detekcie vrátane odolnosti voči evázii.

**Metódy práce:** analýza odbornej literatúry a dokumentácie, porovnávacia analýza nástrojov podľa kritérií, návrh a implementácia testovacieho prostredia, experiment (opakované spúšťanie útočných scenárov na pozadí benígnej prevádzky), kvantitatívne vyhodnotenie metrík detekcie.

**Štruktúra práce:** stručný opis obsahu kapitol 1 až 5.

## 1 Teoretické východiská

### 1.1 Bezpečnosť počítačových sietí
- Základné pojmy: hrozba, zraniteľnosť, riziko, bezpečnostný incident
- Dôvernosť, integrita a dostupnosť informácií (triáda CIA)

### 1.2 Typy sieťových útokov

#### 1.2.1 Prieskum siete
- Ciele a princíp prieskumu siete
- Aktívny a pasívny prieskum
- Zisťovanie dostupných zariadení, otvorených portov a prevádzkovaných služieb
- Vzťah prieskumu k taktikám Reconnaissance (TA0043) a Discovery (TA0007) v MITRE ATT&CK

#### 1.2.2 Útoky typu DoS a DDoS
- Princíp útokov typu Denial of Service
- SYN flood a zahltenie polootvorených TCP spojení
- Rozdiel medzi DoS a DDoS
- Možnosti zmierňovania a základné princípy detekcie
- Vzťah k taktike Impact (TA0040), technika Network Denial of Service (T1498)

#### 1.2.3 Útoky na autentifikáciu
- Ciele a typy útokov na prihlasovacie údaje
- Brute-force a slovníkové útoky
- Riziká slabých alebo opakovane používaných hesiel
- Vzťah k taktike Credential Access (TA0006) v MITRE ATT&CK

#### 1.2.4 Útoky na webové aplikácie
- Bežné princípy a ciele útokov na webové aplikácie
- SQL injection: príčina, princíp a možné dôsledky
- Ďalšie typy zneužitia zraniteľností webových aplikácií
- Všeobecné princípy detekcie a prevencie
- Vzťah k taktike Initial Access (TA0001), technika Exploit Public-Facing Application (T1190)

#### 1.2.5 Ďalšie sieťové hrozby (stručne)
- Útoky typu MITM: ARP spoofing a DNS spoofing
- Malware a komunikácia s riadiacim serverom (C2)

### 1.3 Systémy IDS a IPS
- Rozdiel medzi IDS a IPS
- Signatúrna, anomálna a hybridná detekcia
- NIDS, HIDS a hybridné riešenia
- Umiestnenie senzora: SPAN port, sieťový TAP, inline režim
- True positive, true negative, false positive a false negative
- Logovanie, alerting a základné metriky detekcie

### 1.4 Techniky obchádzania IDS
- Časové rozloženie útoku (low-and-slow)
- Fragmentácia paketov a manipulácia s prevádzkou na úrovni protokolov
- Obfuskácia a zmena signatúr útoku
- False negative ako dôsledok evázie

### 1.5 Normy a legislatíva (stručne)
- NIST SP 800-94: odporúčania pre návrh, nasadenie a prevádzku IDPS
- ISO/IEC 27001:2022 a ISO/IEC 27002:2022, najmä opatrenia 8.16 Monitoring activities a 8.20 Networks security
- ISO/IEC 27033: bezpečnosť sietí
- Zákon č. 69/2018 Z. z. o kybernetickej bezpečnosti: požiadavky na detekciu a riešenie kybernetických bezpečnostných incidentov
- Etické a právne aspekty testovania: Trestný zákon č. 300/2005 Z. z., § 247 až 247d (neoprávnený prístup do počítačového systému a súvisiace trestné činy)
- Ochrana osobných údajov: IDS zachytáva prevádzku, ktorá môže obsahovať osobné údaje (GDPR, zákon č. 18/2018 Z. z.)

## 2 Analýza existujúcich riešení

### 2.1 Charakteristika vybraných nástrojov
- Vybrané nástroje: Snort, Suricata, Zeek, Wazuh/OSSEC
- Účel a typ nástroja, spôsob detekcie, hlavné funkcie, výstupy, možnosti nasadenia a obmedzenia
- Výslovné zaradenie podľa typu: Snort a Suricata sú signatúrne NIDS, Zeek je nástroj na monitorovanie a analýzu sieťovej prevádzky, Wazuh/OSSEC je HIDS so SIEM funkciami

### 2.2 Porovnanie podľa kritérií
- Keďže nástroje nie sú rovnakého typu, porovnanie hodnotí ich vhodnosť pre cieľ práce, nie priamy súboj rovnocenných produktov
- Voľba a zdôvodnenie kritérií, porovnávacia tabuľka:

| Kritérium | Čo porovnávať |
|---|---|
| Typ nástroja a monitorovania | Signatúrne NIDS, nástroj na monitorovanie siete, HIDS/SIEM; sieťová prevádzka alebo koncové zariadenia |
| Hlavný účel | Detekcia, prevencia, analýza prevádzky, správa bezpečnostných udalostí |
| Spôsob detekcie | Signatúry, pravidlá, anomálie, korelácia udalostí |
| Výkon a škálovateľnosť | Viacvláknové spracovanie, priepustnosť, vhodnosť pre veľkosť testovaného prostredia |
| Dostupnosť sád pravidiel | Dostupnosť a podmienky používania pravidiel (ET Open, Snort Community/Registered rules) |
| Licencia a náklady | Open source / komerčná / kombinovaný model, dostupnosť komunitnej verzie, nároky na infraštruktúru |
| Reakcia na hrozbu | Upozornenie, zaznamenanie udalosti, blokovanie alebo aktívna reakcia |
| Výstupy a analýza | Upozornenia, logy, protokolové záznamy, formát a možnosti exportu |
| Náročnosť nasadenia a správy | Inštalácia, konfigurácia, ladenie pravidiel, požiadavky na správcu |
| Integrácia | Prepojenie s dashboardom, SIEM alebo ďalšími bezpečnostnými nástrojmi |
| Vhodnosť pre cieľ práce | Pokrytie testovacích scenárov a výskumnej otázky |

### 2.3 Výber nástroja a zdôvodnenie
- Výber nástroja Suricata na základe porovnania v kapitole 2.2

## 3 Návrh riešenia

### 3.1 Topológia testovacej siete
- Izolovaná sieť s útočníkom, legitímnym klientom a chránenými servermi (cieľ sieťových a webových útokov)
- Vymedzenie chránenej siete (HOME_NET) a vonkajšej siete (EXTERNAL_NET)

### 3.2 Umiestnenie senzora
- Pasívne sledovanie prevádzky na sieťovom moste (obdoba SPAN portu), zdôvodnenie oproti TAP a inline režimu

### 3.3 Návrh logovania, alertingu a vizualizácie
- Formát EVE JSON, rotácia logov, nástroj na prehliadanie alertov

### 3.4 Návrh pravidiel (hotové sady a vlastné pravidlá)
- Hotová sada pravidiel ET Open
- Vlastné pravidlá s prahovými hodnotami (hlavný vlastný prínos):
  - SSH brute-force: počet nových spojení na port 22 z jedného zdroja za časové okno
  - SYN flood: počet SYN paketov na služby chráneného servera za sekundu
  - rýchle opakované TCP spojenia z jedného zdroja (rýchly port scan)
  - pokusy o spojenie na nepoužívané porty (detekcia spomaleného skenovania)
  - politikové pravidlo: prístup zvonka na zraniteľné testovacie rozhranie webovej aplikácie
- Ladenie pravidiel: potlačenie informačných signatúr bez bezpečnostnej hodnoty, úprava prahov (stav pred a po)

### 3.5 Testovacie scenáre
1. Scenár 1: Nmap SYN scan so zisťovaním služieb a OS (prieskum – Active Scanning T1595, Network Service Discovery T1046)
2. Scenár 2: SYN flood – hping3 (Impact – Network Denial of Service, T1498)
3. Scenár 3: SSH brute-force – Hydra (Credential Access – Brute Force, T1110)
4. Scenár 4: SQL injection – sqlmap proti DVWA (Initial Access – Exploit Public-Facing Application, T1190)
5. Scenár 5: sken webových zraniteľností – Nikto (prieskum – Active Scanning, T1595)
6. Scenár 6: low-and-slow port scan – evázny scenár (nadväzuje na kap. 1.4), s kontrolným scanom bez spomalenia
7. Scenár 7: port scan s fragmentáciou paketov (nmap -f) – evázny scenár (nadväzuje na kap. 1.4)

### 3.6 Metodika vyhodnotenia
- Bežná (benígna) prevádzka na pozadí počas celého experimentu: web, DNS, SSH prihlásenia, prenos súborov z legitímneho klienta. Bez nej sa nedajú merať false positives ani precision.
- Ground truth: evidencia času začiatku a konca, zdrojovej IP a typu každého útoku (log z automatizačného skriptu v kap. 4.5), podľa ktorej sa alerty zaradia ako TP/FP/FN/TN.
- Metriky: TP, FP, FN, TN, precision, recall, F1-skóre, latencia detekcie (čas od začiatku útoku po prvý alert).
- Opakovateľnosť: každý scenár spustiť viackrát (napr. 3×) za rovnakých podmienok.
- Kritériá úspešnosti: detekcia všetkých neevázných scenárov, čo najnižší počet FP po ladení pravidiel, vyhodnotenie evázných scenárov zvlášť.

## 4 Implementácia navrhnutého riešenia

### 4.1 Virtualizačné prostredie
- Zdôvodnenie kontajnerovej virtualizácie (Docker) namiesto plných virtuálnych strojov: nároky na diskový priestor a výkon, rýchle opakovanie experimentov
- Role v prostredí: útočník, legitímny klient, obete (server so službami, webová aplikácia DVWA), senzor IDS, nástroj na prehliadanie alertov
- Realizácia sieťovej topológie

### 4.2 Inštalácia a konfigurácia IDS
- Inštalácia zvoleného IDS
- Konfigurácia sieťového rozhrania a sietí HOME_NET/EXTERNAL_NET
- Konfigurácia a overenie funkčnosti IDS

### 4.3 Nasadenie a tvorba pravidiel
- Nasadenie a aktualizácia sady ET Open
- Tvorba vlastných prahových pravidiel (SSH brute-force, SYN flood, skenovanie) a politikového pravidla
- Konfigurácia detekcie eváznych techník
- Profily pravidiel pred a po ladení

### 4.4 Zber logov a vizualizácia
- Konfigurácia výstupu IDS vo formáte EVE JSON a rotácie logov
- Inštalácia a konfigurácia EveBox, prehliadanie a správa detekovaných alertov
- Zdôvodnenie výberu EveBox oproti ELK Stack alebo Wazuh dashboard (nenáročné nasadenie v obmedzenom prostredí)

### 4.5 Automatizácia testovacích scenárov
- Skripty na spúšťanie scenárov a generovanie benígnej prevádzky
- Záznam ground truth (časy, IP adresy, typ útoku)
- Automatizované vyhodnotenie a opakovanie behov

## 5 Testovanie a vyhodnotenie

### 5.1 Priebeh a výsledky jednotlivých scenárov
- Pre každý scenár: priebeh útoku, počet a typ alertov, najčastejšie signatúry, latencia detekcie
- Ukážky alertov v EveBox a v EVE JSON

### 5.2 Vyhodnotenie metrík (súhrnná tabuľka)
- TP, FP, FN, TN, precision, recall, F1-skóre, latencia ako priemer ± smerodajná odchýlka z opakovaných behov
- Porovnanie s kritériami úspešnosti z kap. 3.6

### 5.3 Ladenie pravidiel (stav pred a po)
- Analýza false positives z benígnej prevádzky a zdôvodnenie každej úpravy
- Porovnanie metrík pred a po ladení

### 5.4 Výsledky eváznych scenárov
- Low-and-slow scan v porovnaní s kontrolným scanom bez spomalenia
- Fragmentovaný scan
- Ktoré pravidlá útok zachytili, ktoré obišiel a prečo

### 5.5 Diskusia a limity riešenia
- Limity signatúrnej a prahovej detekcie, binárny charakter recall na úrovni scenárov
- Syntetická benígna prevádzka, izolácia kontajnerov oproti virtuálnym strojom
- Limity EveBox (bez plnohodnotných dashboardov), možnosť rozšírenia o ELK Stack alebo Wazuh dashboard

## Záver
- Zhodnotenie splnenia hlavného cieľa a každého čiastkového cieľa
- Možnosti ďalšieho rozvoja

## Zoznam použitej literatúry

## Prílohy
- Konfiguračné súbory, vlastné pravidlá, skripty (repozitár projektu)
- Ukážky logov (EVE JSON)
- Snímky obrazovky z EveBox

## Predpokladaný rozsah kapitol (spolu 30 – 40 normostrán)

| Časť | Normostrany | Podiel |
|---|---|---|
| Úvod | 1 – 2 | ~5 % |
| 1 Teoretické východiská | 9 – 11 | ~30 % |
| 2 Analýza existujúcich riešení | 4 – 5 | 10 – 15 % |
| 3 Návrh riešenia | 6 – 7 | |
| 4 Implementácia navrhnutého riešenia | 6 – 7 | spolu ≥ 50 % |
| 5 Testovanie a vyhodnotenie | 6 – 8 | |
| Záver | 1 – 2 | ~5 % |
