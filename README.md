# MikroTik verze: plugin pro UISP

UISP u cizích zařízení nezná verzi firmwaru. Plugin ji přečte přímo z MikroTiku (RouterOS API, port 8728)
a zapíše k zařízení do pole **Custom OS name**, např. `RouterOS 7.24.5`.

- Na MikroTicích jen čte (`/system/resource/print`), funguje na RouterOS 6.43 a novějším.
- V UISP nastaví jen to jedno pole. Ručně vyplněný OS nepřepíše.
- Zápis jde stejnou cestou jako ruční úprava cizího zařízení v UISP (`PUT /devices/blackboxes/{id}/config`), a ta má
  vedlejší účinky: při prvním zápisu UISP přečísluje rozhraní od nuly (spoje se posunou s nimi), posune datum vytvoření
  a vypne příznak `canUpgrade`. Neschválená zařízení a zařízení s vlastním názvem plugin proto přeskakuje.
- Kdo přihlášení odmítne, tomu se heslo znovu neposílá. Nový pokus nastane po změně přihlašovacích údajů,
  nebo když je IP uvedená v „Jen tyto IP“.
- Verze je v UISP jen text: na zastaralou neupozorní a aktualizaci nenabídne.

## Instalace

1. Vytvoř ZIP: `cd src && python3 -m zipfile -c ../mikrotik-verze.zip main.php manifest.json`
2. V UISP ho nahraj v **System → Plugins**.
3. Vyplň NMS API token (role Admin, vlastní token jen pro plugin), uživatele a heslo na MikroTiku.
4. Do „Jen tyto IP“ dej jedno zařízení a spusť ručně bez zápisu. Výsledek je v logu pluginu.
5. Zapni „Zapisovat do UISP“, ověř totéž zařízení, pak omezení na IP smaž a nastav spouštění, např. po 6 hodinách.

## Bezpečnost

- Na MikroTiku použij účet jen pro čtení (policy `read,api`), nikdy `admin`.
- Heslo i token leží v UISP čitelně v `data/config.json` a vidí je každý, kdo smí spravovat pluginy.
- API na portu 8728 není šifrované. Plugin heslo posílá jen na vnitřní adresy (RFC 1918) cizích zařízení evidovaných v UISP.

## Test

`./test.sh` (Linux, PHP, Python 3, curl) spustí plugin proti napodobenému UISP a MikroTiku v oddělené síti.

Ověřeno proti kódu UISP 3.1.73 / CRM 4.6.20.
