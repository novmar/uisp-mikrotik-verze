<?php

declare(strict_types=1);

// Verze RouterOS z MikroTiků -> pole "Custom OS name" (systemName) u cizích zařízení v UISP.
// Na MikroTicích jen čte (/system/resource/print). V UISP mění systemName; vedlejší účinky zápisu viz README.

const PORT = 8728;
const LIMIT_S = 5;
const SOUBEZNE = 50;

function zapisLog(string $radek): void
{
    file_put_contents(__DIR__ . '/data/plugin.log', $radek . "\n", FILE_APPEND);
}

/** Volání NMS API; při chybě výjimka s kódem HTTP. */
function nms(string $url, string $token, string $metoda, string $cesta, ?array $telo = null): array
{
    $c = curl_init(rtrim($url, '/') . '/api/v2.1' . $cesta);
    curl_setopt_array($c, [
        CURLOPT_CUSTOMREQUEST => $metoda,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 60,
        CURLOPT_HTTPHEADER => ['x-auth-token: ' . $token, 'Content-Type: application/json'],
    ]);
    if ($telo !== null) {
        curl_setopt($c, CURLOPT_POSTFIELDS, json_encode($telo, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION));
    }
    $odpoved = curl_exec($c);
    $kod = (int) curl_getinfo($c, CURLINFO_HTTP_CODE);
    if ($odpoved === false || $kod !== 200) {
        throw new RuntimeException("$metoda $cesta: HTTP $kod " . mb_substr((string) $odpoved, 0, 200), $kod);
    }

    return json_decode($odpoved, true, 512, JSON_THROW_ON_ERROR);
}

/** Které IP mají otevřený port API. Souběžně, ať vypnuté kusy nezdržují. */
function otevrene(array $ips, int $port = PORT): array
{
    $ok = [];
    foreach (array_chunk($ips, SOUBEZNE) as $davka) {
        $cekaji = [];
        foreach ($davka as $ip) {
            $s = @stream_socket_client("tcp://$ip:$port", $e, $m, LIMIT_S, STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT);
            if ($s !== false) {
                $cekaji[$ip] = $s;
            }
        }
        $konec = microtime(true) + LIMIT_S;
        while ($cekaji && ($zbyva = $konec - microtime(true)) > 0) {
            $r = $x = null;
            $w = $cekaji;
            if (! stream_select($r, $w, $x, 0, (int) min(200000, $zbyva * 1e6))) {
                continue;
            }
            foreach ($w as $ip => $s) {
                if (stream_socket_get_name($s, true) !== false) { // bez protistrany = spojení odmítnuto
                    $ok[] = $ip;
                }
                fclose($s);
                unset($cekaji[$ip]);
            }
        }
        array_map('fclose', $cekaji);
    }

    return $ok;
}

/** Jedna věta RouterOS API: slova s délkovou předponou, ukončená prázdným slovem. */
function posliVetu($s, array $slova): void
{
    $data = '';
    foreach ($slova as $w) {
        $n = strlen($w);
        if ($n >= 0x4000) {
            throw new RuntimeException('příliš dlouhé slovo');
        }
        $data .= ($n < 0x80 ? chr($n) : pack('n', $n | 0x8000)) . $w;
    }
    if (fwrite($s, $data . "\0") !== strlen($data) + 1) {
        throw new RuntimeException('spojení přerušeno');
    }
}

function ctiBajty($s, int $n): string
{
    $b = '';
    while (strlen($b) < $n) {
        $d = fread($s, $n - strlen($b));
        if ($d === false || $d === '') {
            throw new RuntimeException('spojení přerušeno nebo vypršel čas');
        }
        $b .= $d;
    }

    return $b;
}

function ctiVetu($s): array
{
    $slova = [];
    while (true) {
        $n = ord(ctiBajty($s, 1));
        if ($n >= 0xC0) { // slovo nad 16 kB sem nepatří, protistrana není RouterOS
            throw new DomainException('nečekaná odpověď');
        }
        if ($n >= 0x80) {
            $n = (($n & 0x3F) << 8) | ord(ctiBajty($s, 1));
        }
        if ($n === 0) {
            return $slova;
        }
        $slova[] = ctiBajty($s, $n);
    }
}

function prikaz($s, array $slova): array
{
    posliVetu($s, $slova);
    $data = [];
    $chyba = null;
    do {
        $v = ctiVetu($s);
        $typ = $v[0] ?? '';
        foreach (array_slice($v, 1) as $w) {
            if (preg_match('/^=([^=]+)=(.*)$/s', $w, $m)) {
                $data[$m[1]] = $m[2];
            }
        }
        if ($typ === '!trap' || $typ === '!fatal') {
            $chyba = $data['message'] ?? $v[1] ?? 'chyba';
        }
    } while ($typ !== '!done' && $typ !== '!fatal');
    if ($chyba !== null) {
        throw new DomainException($chyba);
    }

    return $data;
}

/** Verze RouterOS, např. "7.24.5". */
function verze(string $ip, string $uzivatel, string $heslo, int $port = PORT): string
{
    $s = @stream_socket_client("tcp://$ip:$port", $e, $m, LIMIT_S);
    if ($s === false) {
        throw new RuntimeException($m ?: 'nespojeno');
    }
    stream_set_timeout($s, LIMIT_S);
    try {
        prikaz($s, ['/login', "=name=$uzivatel", "=password=$heslo"]);
        $v = prikaz($s, ['/system/resource/print', '=.proplist=version'])['version'] ?? '';
    } finally {
        fclose($s);
    }
    if (! preg_match('/^\d+\.\d+[\w.]*/', $v, $m)) {
        throw new RuntimeException('verze nejde přečíst');
    }

    return $m[0];
}

function beh(): void
{
    file_put_contents(__DIR__ . '/data/plugin.log', ''); // log jen z posledního běhu
    $cfg = json_decode((string) file_get_contents(__DIR__ . '/data/config.json'), true) ?: [];
    $url = (json_decode((string) file_get_contents(__DIR__ . '/ucrm.json'), true) ?: [])['unmsLocalUrl'] ?? '';
    [$token, $uzivatel, $heslo] = [trim($cfg['nmsToken'] ?? ''), trim($cfg['uzivatel'] ?? ''), $cfg['heslo'] ?? ''];
    if ($url === '' || $token === '' || $uzivatel === '' || $heslo === '') {
        zapisLog('Chybí nastavení pluginu.');

        return;
    }
    $zapisovat = (bool) ($cfg['zapisovat'] ?? false);
    $jen = preg_split('/[\s,;]+/', $cfg['jenIp'] ?? '', -1, PREG_SPLIT_NO_EMPTY);
    zapisLog(date('Y-m-d H:i:s') . ($zapisovat ? ' Zápis do UISP zapnutý.' : ' Zkušební běh, do UISP se nezapisuje.'));

    $zarizeni = [];
    foreach (nms($url, $token, 'GET', '/devices') as $d) {
        $ip = explode('/', $d['ipAddress'] ?? '')[0];
        // heslo se posílá jen do vnitřní sítě
        $vnitrni = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ! filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE);
        $i = $d['identification'];
        if (($i['type'] ?? '') !== 'blackBox' || ! $vnitrni || ($jen && ! in_array($ip, $jen, true))) {
            continue;
        }
        // Zápis nahrazuje celý záznam: neschválené zařízení by schválil a vlastní název (UISP ho v config nevrací) smazal.
        if (! ($i['authorized'] ?? false) || ($i['name'] ?? null) !== ($i['hostname'] ?? null)) {
            zapisLog("$ip: přeskočeno, neschválené nebo s vlastním názvem v UISP");
            continue;
        }
        $zarizeni[$ip][] = $i['id'];
    }
    // Kdo přihlášení odmítl, tomu se heslo znovu neposílá (cizí správa, omezení na jinou adresu).
    // Nový pokus až po změně přihlašovacích údajů, nebo když je IP v "Jen tyto IP".
    $soubor = __DIR__ . '/data/odmitnute.json';
    $otisk = hash('sha256', "$uzivatel\0$heslo");
    $pamet = is_file($soubor) ? json_decode((string) file_get_contents($soubor), true) : [];
    $odmitnute = ($pamet['otisk'] ?? '') === $otisk ? $pamet['ip'] : [];
    $zkusit = array_map('strval', array_keys($zarizeni));
    $preskoceno = $jen ? [] : array_intersect($zkusit, $odmitnute);
    $odpovidaji = otevrene(array_values(array_diff($zkusit, $preskoceno)));
    $n = ['zapsáno' => 0, 'beze změny' => 0, 'ruční název ponechán' => 0, 'chyba' => 0];
    foreach ($odpovidaji as $ip) {
        try {
            try {
                $os = 'RouterOS ' . verze($ip, $uzivatel, $heslo);
                $odmitnute = array_diff($odmitnute, [$ip]);
            } catch (DomainException $e) {
                $odmitnute[] = $ip;
                throw $e;
            }
            foreach ($zarizeni[$ip] as $id) {
                $c = nms($url, $token, 'GET', "/devices/blackboxes/$id/config");
                $ted = (string) ($c['systemName'] ?? '');
                if ($ted === $os) {
                    $n['beze změny']++;
                } elseif ($ted !== '' && ! str_starts_with($ted, 'RouterOS')) {
                    $n['ruční název ponechán']++;
                    zapisLog("$ip: $os, v UISP je ručně \"$ted\"");
                } else {
                    if ($zapisovat) {
                        nms($url, $token, 'PUT', "/devices/blackboxes/$id/config", ['systemName' => mb_substr($os, 0, 30)] + $c);
                        $n['zapsáno']++;
                    }
                    zapisLog("$ip: " . ($ted === '' ? '' : "$ted -> ") . $os);
                }
            }
        } catch (Throwable $e) {
            if (in_array($e->getCode(), [401, 403], true)) {
                throw $e; // vadný token: nemá smysl zkoušet další
            }
            $n['chyba']++;
            zapisLog("$ip: " . $e->getMessage());
        }
    }
    file_put_contents($soubor, json_encode(['otisk' => $otisk, 'ip' => array_values(array_unique($odmitnute))]));
    if ($preskoceno) {
        zapisLog('Přihlášení dřív odmítly, přeskočeno: ' . implode(', ', $preskoceno));
    }
    zapisLog(sprintf('Cizích zařízení %d, s otevřeným API %d.', count($zarizeni), count($odpovidaji)));
    foreach ($n as $k => $v) {
        zapisLog("$k: $v");
    }
}

if (! defined('TEST')) {
    try {
        beh();
    } catch (Throwable $e) {
        zapisLog('Konec s chybou: ' . $e->getMessage());
    }
}
