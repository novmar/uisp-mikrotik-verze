#!/bin/bash
# Prožene plugin přes napodobené UISP a MikroTik. Běží v oddělené síti, nic venku nevolá.
set -eu
cd "$(dirname "$0")"
[ "${1:-}" = uvnitr ] || exec unshare -rn "$0" uvnitr
ip link set lo up
for i in 1 2 3 4 5 6 7; do ip addr add 10.99.0.$i/32 dev lo; done
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$T"' EXIT
cp src/main.php "$T"; mkdir "$T/data"
echo '{"unmsLocalUrl":"http://10.99.0.1:8081/nms/"}' > "$T/ucrm.json"
cat > "$T/napodobeni.py" <<'EOF'
import json, socketserver, threading, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
D = {f'id{i}': {'deviceId': f'id{i}', 'hostname': f'h{i}', 'siteId': 's', 'ipAddress': f'10.99.0.{i}', 'systemName': n, 'snmpCommunity': 'x',
     'pingEnabled': True, 'deviceRole': 'router', 'interfaces': [], 'note': 'pozn'} for i, n in [(2, None), (3, 'RouterOS 6.48.6'), (4, 'Windows'), (5, None), (6, None)]}
PUT = []; LOGIN = []
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, k, d):
        b = json.dumps(d).encode(); self.send_response(k); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def ok(self): return self.headers.get('x-auth-token') == 'tok'
    def do_GET(self):
        if self.path == '/vysledek': return self.out(200, {'zarizeni': D, 'put': PUT, 'login': LOGIN})
        if not self.ok(): return self.out(401, {})
        if self.path.endswith('/devices'):
            l = [{'identification': {'id': k, 'type': 'blackBox', 'authorized': True, 'name': 'h', 'hostname': 'h'}, 'ipAddress': v['ipAddress'] + '/24'} for k, v in D.items()]
            l += [{'identification': {'id': 'id6', 'type': 'blackBox', 'authorized': a, 'name': n, 'hostname': 'h'}, 'ipAddress': '10.99.0.7'} for a, n in [(False, 'h'), (True, 'vlastní')]]
            return self.out(200, l + [{'identification': {'id': 'ubnt', 'type': 'airMax'}, 'ipAddress': '10.99.0.2'}, {'identification': {'id': 'ven', 'type': 'blackBox', 'authorized': True, 'name': 'h', 'hostname': 'h'}, 'ipAddress': '8.8.8.8'}])
        self.out(200, D[self.path.split('/')[-2]])
    def do_PUT(self):
        if not self.ok(): return self.out(401, {})
        k = self.path.split('/')[-2]; b = json.loads(self.rfile.read(int(self.headers['Content-Length']))); PUT.append(k); D[k] = b; self.out(200, b)
def slovo(w): w = w.encode(); n = len(w); return (bytes([n]) if n < 128 else (n | 0x8000).to_bytes(2, 'big')) + w
def veta(*w): return b''.join(map(slovo, w)) + b'\0'
class R(socketserver.StreamRequestHandler):
    def cti(self):
        v = []
        while (n := self.rfile.read(1)) and n[0]:
            n = n[0]
            if n >= 128: n = (n & 63) << 8 | self.rfile.read(1)[0]
            v.append(self.rfile.read(n).decode())
        return v
    def handle(self):
        ip = self.server.server_address[0]
        v = self.cti()
        if not v: return  # jen zkouška, jestli je port otevřený
        LOGIN.append(ip)
        if v[0] != '/login' or '=password=' + 'h' * 200 not in v or ip == '10.99.0.5':
            self.wfile.write(veta('!trap', '=message=invalid user name or password (6)') + veta('!done')); return
        self.wfile.write(veta('!done')); assert self.cti()[0] == '/system/resource/print'
        self.wfile.write(veta('!re', '=version=7.24.5 (stable)', '=x=' + 'y' * 300) + veta('!done'))
class S(socketserver.ThreadingTCPServer): allow_reuse_address = True; daemon_threads = True
for i in (2, 3, 4, 5, 7): threading.Thread(target=S((f'10.99.0.{i}', 8728), R).serve_forever, daemon=True).start()   # .6 API nemá
ThreadingHTTPServer(('10.99.0.1', 8081), H).serve_forever()
EOF
python3 "$T/napodobeni.py" & sleep 1
nastav() { php -r 'echo json_encode(["nmsToken"=>$argv[1],"uzivatel"=>"prom-ro","heslo"=>str_repeat("h",200),"zapisovat"=>(bool)$argv[2],"jenIp"=>$argv[3]]);' "$1" "$2" "$3" > "$T/data/config.json"; }
over() { curl -s http://10.99.0.1:8081/vysledek | python3 -c "import json,sys; r=json.load(sys.stdin); d=r['zarizeni']; assert $1, r"; echo "ok: $2"; }
nastav tok 0 '';           php "$T/main.php"; over "r['put']==[]" 'zkušební běh nezapisuje'
nastav spatny 1 '';        php "$T/main.php"; over "r['put']==[]" 'vadný token nic nezapíše'; grep -q 'HTTP 401' "$T/data/plugin.log"
nastav tok 1 10.99.0.2;    php "$T/main.php"; over "r['put']==['id2'] and d['id2']['systemName']=='RouterOS 7.24.5'" 'omezení na jednu IP'
nastav tok 1 '';           php "$T/main.php"; over "r['put']==['id2','id3'] and d['id3']['systemName']=='RouterOS 7.24.5'" 'stará verze se přepíše, hotová ne'
over "d['id4']['systemName']=='Windows' and d['id5']['systemName'] is None" 'ruční název a odmítnuté přihlášení beze změny'
over "all(v['note']=='pozn' and v['snmpCommunity']=='x' and v['pingEnabled'] is True and len(v)==10 for v in d.values())" 'ostatní pole zůstala'
over "r['login'].count('10.99.0.5')==1" 'kdo přihlášení odmítl, tomu se heslo znovu neposílá'
nastav tok 1 10.99.0.5;    php "$T/main.php"; over "r['login'].count('10.99.0.5')==2" 'výslovně zadaná IP se zkusí znovu'
nastav tok 1 '';           php "$T/main.php"; over "r['login'].count('10.99.0.5')==2 and r['login'].count('10.99.0.2')>=3" 'a pak zase přeskočí, ostatní čte dál'
over "'10.99.0.7' not in r['login'] and 'id6' not in r['put']" 'neschválené a s vlastním názvem přeskočí'
cat "$T/data/plugin.log"
