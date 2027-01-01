from __future__ import annotations

import base64
import importlib.util
import io
import ipaddress
import json
import logging
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import traceback
import uuid
from pathlib import Path

def startup_log(message: str) -> None:
    """Print and save startup status beside the EXE so failures are diagnosable."""
    try:
        executable = Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve()
        log_path = executable.parent / "Jarvis_PC_startup.log"
        with log_path.open("a", encoding="utf-8") as log:
            log.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {message.rstrip()}\n")
    except Exception:
        pass
    try:
        print(message, flush=True)
    except Exception:
        pass


startup_log("Jarvis PC yardımcı programı başlatılıyor.")

if __name__ == "__main__" and os.name == "nt" and not getattr(sys, "frozen", False):
    required_packages = {
        "flask": "Flask>=3.0,<4",
        "qrcode": "qrcode[pil]>=7.4,<9",
        "pyautogui": "PyAutoGUI>=0.9.54,<1",
        "pyperclip": "pyperclip>=1.8,<2",
    }
    missing_packages = [package for module, package in required_packages.items() if importlib.util.find_spec(module) is None]
    if missing_packages:
        print("Jarvis PC için gerekli bileşenler ilk kez kuruluyor; internet bağlantısı gerekli.")
        try:
            subprocess.run([sys.executable, "-m", "pip", "--version"], check=True, stdout=subprocess.DEVNULL)
        except Exception:
            subprocess.run([sys.executable, "-m", "ensurepip", "--upgrade"], check=True)
        pip_command = [sys.executable, "-m", "pip", "install"]
        if sys.prefix == sys.base_prefix:
            pip_command.append("--user")
        subprocess.run(pip_command + missing_packages, check=True)
        os.execv(sys.executable, [sys.executable, *sys.argv])

try:
    from flask import Flask, abort, jsonify, make_response, redirect, request, send_file
    import qrcode
except Exception:
    error_details = traceback.format_exc()
    startup_log("Gerekli bileşenler yüklenemedi:\n" + error_details)
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, "Jarvis PC başlatılamadı. Jarvis_PC_startup.log dosyasını kontrol edin.", "Jarvis PC", 0x10)
        except Exception:
            pass
    raise

logging.getLogger("werkzeug").setLevel(logging.ERROR)

try:
    import pyautogui
except Exception as exc:  # The PC needs an interactive desktop session.
    pyautogui = None
    PYAUTOGUI_ERROR = str(exc)
else:
    PYAUTOGUI_ERROR = ""

try:
    import pyperclip
except Exception:
    pyperclip = None

if getattr(sys, "frozen", False):
    APP_DIR = Path(sys.executable).resolve().parent
    RESOURCE_DIR = Path(getattr(sys, "_MEIPASS", APP_DIR))
else:
    APP_DIR = Path(__file__).resolve().parent
    RESOURCE_DIR = APP_DIR
WORKSPACE = APP_DIR / "JarvisWorkspace"
WORKSPACE.mkdir(exist_ok=True)
HOST = "0.0.0.0"
PORT = 8765
PAIR_TTL = 15 * 60
SESSION_TTL = 60 * 60
MAX_FILE_BYTES = 3 * 1024 * 1024

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
lock = threading.RLock()
pair_token = secrets.token_urlsafe(32)
pair_deadline = time.time() + PAIR_TTL
pending_pair = None
rejected_pairs: set[str] = set()
active_session = None
pending_power_deadline = 0
pending_command = None


def local_ip() -> str:
    """Find the private IPv4 address used for the current LAN route."""
    candidates = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("192.0.2.1", 9))
        candidates.append(sock.getsockname()[0])
        sock.close()
    except OSError:
        pass
    try:
        candidates.extend(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass
    for value in candidates:
        try:
            ip = ipaddress.ip_address(value)
            if ip.version == 4 and ip.is_private and not ip.is_loopback:
                return value
        except ValueError:
            continue
    return "127.0.0.1"


LAN_IP = local_ip()
PAIR_URL = f"http://{LAN_IP}:{PORT}/phone?pair={pair_token}"


def is_loopback_request() -> bool:
    address = request.remote_addr or ""
    return address in {"127.0.0.1", "::1"} or address.startswith("127.")


def admin_only() -> None:
    if not is_loopback_request():
        abort(403, "PC approval pages are available only on this computer.")


def token_from_request() -> str:
    body = request.get_json(silent=True) or {}
    return request.args.get("token", "") or request.headers.get("X-Jarvis-Session", "") or str(body.get("token", ""))


def session_ok() -> bool:
    global active_session
    with lock:
        if not active_session or time.time() > active_session["expires"]:
            active_session = None
            return False
        supplied = token_from_request()
        return bool(supplied) and secrets.compare_digest(supplied, active_session["token"])


def require_session() -> None:
    if not session_ok():
        abort(401, "Session expired or not paired. Restart the helper and scan a fresh QR.")


def require_desktop() -> None:
    if pyautogui is None:
        abort(503, "Windows screen/input libraries are unavailable: " + PYAUTOGUI_ERROR)


@app.after_request
def harden_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Security-Policy"] = "default-src 'self' data:; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self' https: http:; frame-ancestors 'none'"
    return response


ADMIN_HTML = r'''<!doctype html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Jarvis PC — Güvenli eşleştirme</title>
<style>
*{box-sizing:border-box}body{margin:0;padding:28px;background:#07111b;color:#eaf6fc;font:16px system-ui;max-width:960px;margin:auto}h1{color:#62e7ff}a,button{color:#dffaff}a{word-break:break-all}.grid{display:grid;grid-template-columns:260px 1fr;gap:24px;align-items:start}.card{background:#10212c;border:1px solid #286176;border-radius:16px;padding:20px;margin:14px 0}.qr{width:220px;height:220px;background:white;padding:8px;border-radius:8px}.warn{border-color:#8c6530;color:#ffe1a3}.ok{color:#9af0b0}.pending{border-color:#8c6530}.btn{background:#123e50;border:1px solid #4fd4ef;padding:12px 16px;border-radius:9px;font-weight:700;cursor:pointer;margin:4px}.danger{background:#5a1c27;border-color:#a84858}.small{color:#9ab1bd;font-size:13px;line-height:1.5}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#08141e;padding:12px;border-radius:8px}@media(max-width:640px){.grid{grid-template-columns:1fr}}
</style><body>
<h1>JARVIS · Windows PC eşleştirme</h1>
<div class="grid"><section class="card"><h2>Telefonu bağla</h2><img class="qr" src="{{QR}}" alt="Tek kullanımlık Jarvis eşleştirme QR kodu"><p class="small">Telefon ve PC aynı güvenilir Wi‑Fi ağında olsun. QR 15 dakika geçerli; herkese açık veya misafir Wi‑Fi’de kullanma.</p><p><a id="phoneLink" href="{{PHONE_URL}}">Bağlantı adresini aç</a></p><button class="btn" onclick="copyPhoneLink()">Bağlantı adresini kopyala</button><span id="copyStatus" class="small"></span></section>
<section><div class="card warn"><strong>Güvenlik notu</strong><p>Bu yerel yardımcı ekranı aynı Wi‑Fi üzerinden HTTP kullanır; trafik şifrelenmez. Yalnızca güvendiğin ev ağında kullan, oturum bitince PC’de bu pencereyi kapat. İnternete/public ağa açma.</p><p>Telefon ekranı görebilir ve klavye/fare girdisi gönderebilir. Her yeni telefon isteğini PC’den ayrıca onaylaman gerekir. AI komutları kendiliğinden çalıştırılmaz.</p></div>
<div class="card"><h2>Oturum durumu</h2><div id="status">Kontrol ediliyor…</div><p id="actions"></p></div>
<div class="card warn"><h2>PC onayı bekleyen PowerShell komutu</h2><div id="commandBox">Bekleyen komut yok.</div><p class="small">Tam komutu okuyup ne yaptığını anladığında onayla. Çalıştırma Windows hesabının yetkilerini kullanır.</p></div>
<div class="card"><h2>Jarvis’i PC’de aç</h2><p>Bu bilgisayardaki aynı Jarvis sohbetini görmek ve telefondan kontrol etmek için önce Jarvis’i aşağıdaki düğmeyle aç, API sağlayıcısını PC tarayıcısında bağla; sonra QR’yi okut.</p><a class="btn" href="/jarvis" target="_blank" rel="noopener">PC’de Jarvis’i aç</a><p class="small">Jarvis.html içinde oluşturulan dosyalar <code>JarvisWorkspace</code> klasörüne kaydedilir. Bu helper klasöründeki sabit dosyaları değiştirmez.</p></div></section></div>
<script>
async function api(path,body){const r=await fetch(path,{method:body?'POST':'GET',headers:{'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined,cache:'no-store'});return r.json()}
async function copyPhoneLink(){const link=document.getElementById('phoneLink').href;const status=document.getElementById('copyStatus');try{await navigator.clipboard.writeText(link);status.textContent=' Kopyalandı; telefondaki Jarvis ayarlarına yapıştır.'}catch(e){status.textContent=' Bağlantıyı basılı tutup kopyala: '+link}}
async function refresh(){try{const d=await api('/admin/status');const box=document.getElementById('status'),actions=document.getElementById('actions');if(d.pending){box.innerHTML='<div class="pending card"><b>Telefondan eşleştirme isteği</b><p>Adres: '+d.pending.ip+'</p><p>Bu isteği yalnızca sen başlattıysan izin ver.</p><button class="btn" onclick="approve(\''+d.pending.id+'\')">Bu telefona izin ver</button><button class="btn danger" onclick="deny(\''+d.pending.id+'\')">Reddet</button></div>'}else if(d.connected){box.innerHTML='<p class="ok"><b>Telefon bağlı</b> · '+d.connected.ip+'</p><p>Oturum '+d.connected.minutes+' dakika içinde sona erer.</p>';actions.innerHTML='<button class="btn danger" onclick="endSession()">Oturumu kapat</button>'}else{box.innerHTML='<p>Henüz bağlı telefon yok. QR okutulunca istek burada görünür.</p>';actions.innerHTML=''}renderCommand(d.pendingCommand)}catch(e){document.getElementById('status').textContent='Yerel yardımcıya bağlanılamadı.'}}
function renderCommand(item){const box=document.getElementById('commandBox');box.replaceChildren();if(!item){box.textContent='Bekleyen komut yok.';return}const label=document.createElement('p');label.textContent='İstek sahibi IP: '+item.ip+' · Komutu dikkatle incele:';const code=document.createElement('pre');code.textContent=item.command;const approveButton=document.createElement('button');approveButton.className='btn';approveButton.textContent='Komutu çalıştır';approveButton.onclick=()=>decideCommand(item.id,true);const denyButton=document.createElement('button');denyButton.className='btn danger';denyButton.textContent='Reddet';denyButton.onclick=()=>decideCommand(item.id,false);box.append(label,code,approveButton,denyButton)}
async function approve(id){await api('/admin/approve',{id});refresh()}async function deny(id){await api('/admin/deny',{id});refresh()}async function endSession(){if(confirm('Telefon bağlantısını hemen kes?')){await api('/admin/end',{});refresh()}}async function decideCommand(id,approve){if(approve&&!confirm('Tam PowerShell komutunu okuduğunu ve çalıştırmayı istediğini onaylıyor musun?'))return;const box=document.getElementById('commandBox');box.textContent=approve?'Komut çalışıyor…':'İstek reddediliyor…';try{await api('/admin/command/decision',{id,approve});refresh()}catch(e){box.textContent='İşlem başarısız: '+e.message}}
refresh();setInterval(refresh,1000);
</script></body></html>'''

PHONE_HTML = r'''<!doctype html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no"><title>Jarvis PC uzaktan kumanda</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#050b11;color:#e5f5fb;font:15px system-ui;min-height:100vh;display:flex;flex-direction:column}.top{padding:10px 14px;background:#0c1b26;display:flex;justify-content:space-between;align-items:center}.cyan{color:#5de5ff;font-weight:800}.status{font-size:12px;color:#aad4df}.screen{flex:1;overflow:auto;background:#000;display:grid;place-items:start center;min-height:35vh}img{display:block;width:100%;height:auto;touch-action:none;user-select:none;-webkit-user-drag:none}.controls{padding:10px;background:#0b1721;border-top:1px solid #244452;display:grid;gap:8px}.row{display:flex;gap:6px;flex-wrap:wrap}.row>*{flex:1}.btn{min-height:42px;border:1px solid #34778a;border-radius:9px;background:#102d3a;color:#e3f8ff;font-weight:700;padding:8px}.danger{background:#4a1b25;border-color:#91404d}.entry{display:flex;gap:6px}.entry input{min-width:0;flex:1;border-radius:8px;padding:10px;border:1px solid #35606f;background:#07121a;color:white;font-size:16px}.log{font-size:12px;color:#aac0ca;white-space:pre-wrap;max-height:75px;overflow:auto}.hide{display:none!important}.warn{color:#ffd78a;font-size:11px;line-height:1.35}
</style><body><div class="top"><span class="cyan">JARVIS · PC</span><span id="status" class="status">QR kontrol ediliyor…</span></div><div id="screen" class="screen"><div id="pairing" style="padding:30px;text-align:center">QR eşleştirme isteği hazırlanıyor…</div><img id="view" class="hide" alt="PC ekranı"></div><div id="controls" class="controls hide">
<div class="warn">Bu ekran, aynı Wi‑Fi’deki PC görüntüsünü ve girdilerini taşır. Yalnızca güvendiğin ağda kullan. Üstteki PC’deki Jarvis sohbetini aynen görürsün.</div>
<div class="row"><button class="btn" onclick="wakeScreen()">Ekranı uyandır</button></div>
<div class="entry"><input id="text" placeholder="PC’de etkin pencereye yaz…" autocomplete="off"><button class="btn" onclick="typeText()">Yaz</button></div>
<div class="row"><button class="btn" onclick="key('ENTER')">Enter</button><button class="btn" onclick="key('TAB')">Tab</button><button class="btn" onclick="key('ESC')">Esc</button><button class="btn" onclick="key('CTRL+S')">Ctrl+S</button><button class="btn" onclick="key('ALT+TAB')">Alt+Tab</button></div>
<div class="row"><button class="btn" onclick="scroll(-4)">Yukarı kaydır</button><button class="btn" onclick="scroll(4)">Aşağı kaydır</button><button class="btn" onclick="key('CTRL+C')">Ctrl+C</button><button class="btn" onclick="key('CTRL+V')">Ctrl+V</button></div>
<div class="entry"><input id="command" placeholder="PowerShell komutu (her biri onay ister)" autocomplete="off"><button class="btn" onclick="runCommand()">Komutu iste</button></div><div class="log" id="commandStatus"></div>
<div class="row"><button class="btn" onclick="power('shutdown')">PC’yi kapat…</button><button class="btn" onclick="power('restart')">Yeniden başlat…</button><button class="btn" onclick="power('cancel')">Kapatmayı iptal et</button></div>
<div class="row"><button class="btn danger" onclick="endSession()">Bağlantıyı kes</button></div>
<div class="warn">AI komutları kendi kendine çalıştırmaz. Komut alanında tam komutu görüp onaylarsın; ardından PC ekranındaki yerel yönetici penceresinde ayrıca izin gerekir. Komutlar Windows hesabının yetkileriyle çalışır; JarvisWorkspace dışındaki değişiklikleri de yapabilir.</div>
</div>
<script>
const qs=new URLSearchParams(location.search);let pair=qs.get('pair')||'',requestId='',token=sessionStorage.getItem('jarvisPcSession')||'',dims={w:1920,h:1080},pollTimer=null,screenTimer=null;
const $=id=>document.getElementById(id);const status=$('status');
async function post(path,data){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-Jarvis-Session':token},body:JSON.stringify(data),cache:'no-store'});const d=await r.json().catch(()=>({error:'Yanıt okunamadı'}));if(!r.ok)throw Error(d.error||('HTTP '+r.status));return d}
async function get(path){const r=await fetch(path,{headers:{'X-Jarvis-Session':token},cache:'no-store'});const d=await r.json().catch(()=>({error:'Yanıt okunamadı'}));if(!r.ok)throw Error(d.error||('HTTP '+r.status));return d}
function showRemote(){ $('pairing').classList.add('hide');$('view').classList.remove('hide');$('controls').classList.remove('hide');history.replaceState({},'',location.pathname);status.textContent='PC’ye bağlı';get('/api/info?token='+encodeURIComponent(token)).then(d=>dims={w:d.width,h:d.height}).catch(()=>{});screenTimer=setInterval(()=>{$('view').src='/api/screen?token='+encodeURIComponent(token)+'&t='+Date.now()},750);$('view').src='/api/screen?token='+encodeURIComponent(token)+'&t='+Date.now()}
async function pairStart(){if(token){try{await get('/api/info?token='+encodeURIComponent(token));showRemote();return}catch{sessionStorage.removeItem('jarvisPcSession');token=''}}if(!pair){status.textContent='QR gerekli';$('pairing').textContent='Bu sayfayı PC’deki tek kullanımlık QR koduyla aç.';return}try{const d=await post('/api/pair/request',{pair});requestId=d.id;status.textContent='PC onayı bekleniyor';$('pairing').textContent='PC ekranındaki yönetici penceresinde “Bu telefona izin ver” seçilmesini bekliyorum…';pollTimer=setInterval(pairPoll,1000)}catch(e){status.textContent='Eşleştirme başarısız';$('pairing').textContent=e.message}}
async function pairPoll(){try{const d=await get('/api/pair/status?pair='+encodeURIComponent(pair)+'&id='+encodeURIComponent(requestId));if(d.status==='approved'){clearInterval(pollTimer);token=d.token;sessionStorage.setItem('jarvisPcSession',token);pair='';showRemote()}else if(d.status==='denied'){clearInterval(pollTimer);status.textContent='İstek reddedildi';$('pairing').textContent='PC’de istek reddedildi. Yeni QR için yardımcıyı yeniden başlat.'}}catch(e){clearInterval(pollTimer);status.textContent='Eşleştirme hatası';$('pairing').textContent=e.message}}
async function typeText(){const input=$('text');if(!input.value)return;try{await post('/api/control',{action:'type',text:input.value});input.value=''}catch(e){status.textContent=e.message}}
async function wakeScreen(){try{await post('/api/control',{action:'wake'});status.textContent='Ekranı uyandırma isteği gönderildi'}catch(e){status.textContent=e.message}}
async function key(value){try{await post('/api/control',{action:'key',key:value})}catch(e){status.textContent=e.message}}
async function scroll(amount){try{await post('/api/control',{action:'scroll',amount})}catch(e){status.textContent=e.message}}
$('view').addEventListener('pointerup',async e=>{const r=e.currentTarget.getBoundingClientRect();if(!r.width||!r.height)return;const x=Math.round((e.clientX-r.left)*dims.w/r.width),y=Math.round((e.clientY-r.top)*dims.h/r.height);try{await post('/api/control',{action:'click',x,y})}catch(err){status.textContent=err.message}});
async function runCommand(){const input=$('command'),command=input.value.trim();if(!command)return;if(!confirm('Bu tam PowerShell komutunu PC’de çalıştırma isteği gönderilsin mi?\n\n'+command))return;try{const d=await post('/api/command/request',{command});$('commandStatus').textContent='PC’deki yerel ekrandan bu komutu ayrıca onaylaman bekleniyor. İstek: '+d.id;const id=d.id;const timer=setInterval(async()=>{try{const s=await get('/api/command/status?token='+encodeURIComponent(token)+'&id='+encodeURIComponent(id));if(s.status==='done'||s.status==='denied'){clearInterval(timer);$('commandStatus').textContent=s.status==='done'?'Komut tamamlandı:\n'+(s.output||'(çıktı yok)'):'Komut PC’de reddedildi.'}}catch(e){clearInterval(timer);$('commandStatus').textContent=e.message}},1000);input.value=''}catch(e){$('commandStatus').textContent=e.message}}
async function power(action){if(action==='cancel'){try{const d=await post('/api/power',{action,confirmed:true});status.textContent=d.message}catch(e){status.textContent=e.message}return}const word=action==='shutdown'?'KAPAT':'YENİDEN BAŞLAT';if(!confirm('PC '+(action==='shutdown'?'15 saniye sonra kapatılacak.':'15 saniye sonra yeniden başlayacak.')+' Emin misin?'))return;if(prompt('Devam etmek için '+word+' yaz:')!==word)return;try{const d=await post('/api/power',{action,confirmed:true});status.textContent=d.message}catch(e){status.textContent=e.message}}
async function endSession(){if(!confirm('Bu telefonun PC erişimini kapat?'))return;try{await post('/api/end',{});}catch{}clearInterval(screenTimer);sessionStorage.removeItem('jarvisPcSession');token='';location.reload()}
pairStart();
</script></body></html>'''


def qr_data_uri(url: str) -> str:
    qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=7, border=3)
    qr.add_data(url)
    qr.make(fit=True)
    image = qr.make_image(fill_color="#07111b", back_color="white")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")


@app.get("/")
def root():
    return redirect("/admin" if is_loopback_request() else "/phone")


@app.get("/admin")
def admin_page():
    admin_only()
    html = ADMIN_HTML.replace("{{QR}}", qr_data_uri(PAIR_URL)).replace("{{PHONE_URL}}", PAIR_URL)
    return make_response(html)


@app.get("/admin/status")
def admin_status():
    admin_only()
    with lock:
        pending = None if not pending_pair else {"id": pending_pair["id"], "ip": pending_pair["ip"]}
        connected = None
        if active_session and time.time() < active_session["expires"]:
            connected = {"ip": active_session["ip"], "minutes": max(1, int((active_session["expires"] - time.time()) / 60))}
        command = None
        if pending_command and pending_command["status"] == "pending":
            command = {"id": pending_command["id"], "command": pending_command["command"], "ip": pending_command["ip"]}
    return jsonify({"pending": pending, "connected": connected, "pendingCommand": command, "workspace": str(WORKSPACE)})


@app.post("/admin/approve")
def admin_approve():
    global pending_pair, active_session
    admin_only()
    data = request.get_json(silent=True) or {}
    with lock:
        if not pending_pair or pending_pair["id"] != str(data.get("id", "")):
            return jsonify({"error": "No matching pairing request."}), 404
        active_session = {"token": secrets.token_urlsafe(32), "request_id": pending_pair["id"], "ip": pending_pair["ip"], "expires": time.time() + SESSION_TTL}
        pending_pair = None
    return jsonify({"ok": True})


@app.post("/admin/deny")
def admin_deny():
    global pending_pair
    admin_only()
    data = request.get_json(silent=True) or {}
    with lock:
        if pending_pair and pending_pair["id"] == str(data.get("id", "")):
            rejected_pairs.add(pending_pair["id"])
            pending_pair = None
    return jsonify({"ok": True})


@app.post("/admin/end")
def admin_end():
    global active_session, pending_pair
    admin_only()
    with lock:
        active_session = None
        pending_pair = None
    return jsonify({"ok": True})


@app.get("/phone")
def phone_page():
    return make_response(PHONE_HTML)


@app.get("/jarvis")
def jarvis_page():
    admin_only()
    page = RESOURCE_DIR / "Jarvis.html"
    if not page.exists():
        abort(404, "Jarvis.html missing from the helper folder.")
    return send_file(page, mimetype="text/html")


@app.post("/api/pair/request")
def pair_request():
    global pending_pair
    data = request.get_json(silent=True) or {}
    supplied = str(data.get("pair", ""))
    with lock:
        if time.time() > pair_deadline or not secrets.compare_digest(supplied, pair_token):
            return jsonify({"error": "QR code expired or invalid. Restart the PC helper."}), 401
        if active_session and time.time() < active_session["expires"]:
            return jsonify({"error": "A phone is already connected. End it on the PC first."}), 409
        if pending_pair:
            return jsonify({"error": "A pairing request is already waiting for approval."}), 409
        request_id = uuid.uuid4().hex
        pending_pair = {"id": request_id, "ip": request.remote_addr or "unknown", "created": time.time()}
    return jsonify({"id": request_id, "status": "pending"})


@app.get("/api/pair/status")
def pair_status():
    supplied = request.args.get("pair", "")
    request_id = request.args.get("id", "")
    if time.time() > pair_deadline or not secrets.compare_digest(supplied, pair_token):
        return jsonify({"error": "QR code expired."}), 401
    with lock:
        if active_session and active_session["request_id"] == request_id and time.time() < active_session["expires"]:
            return jsonify({"status": "approved", "token": active_session["token"]})
        if pending_pair and pending_pair["id"] == request_id:
            return jsonify({"status": "pending"})
        if request_id in rejected_pairs:
            return jsonify({"status": "denied"})
    return jsonify({"status": "unknown"}), 404


@app.get("/api/info")
def api_info():
    require_session()
    try:
        require_desktop()
        width, height = pyautogui.size()
    except Exception as exc:
        return jsonify({"error": str(exc)}), 503
    return jsonify({"width": int(width), "height": int(height), "workspace": "JarvisWorkspace"})


@app.get("/api/screen")
def api_screen():
    require_session()
    require_desktop()
    try:
        image = pyautogui.screenshot()
        width, height = image.size
        if image.mode != "RGB":
            image = image.convert("RGB")
        buffer = io.BytesIO()
        image.save(buffer, format="JPEG", quality=58, optimize=True)
        buffer.seek(0)
        response = send_file(buffer, mimetype="image/jpeg", max_age=0)
        response.headers["X-Screen-Width"] = str(width)
        response.headers["X-Screen-Height"] = str(height)
        return response
    except Exception as exc:
        return jsonify({"error": "Screen capture failed: " + str(exc)}), 503


@app.post("/api/control")
def api_control():
    require_session()
    require_desktop()
    data = request.get_json(silent=True) or {}
    action = str(data.get("action", ""))
    try:
        if action == "click":
            width, height = pyautogui.size()
            x = max(0, min(width - 1, int(data.get("x", 0))))
            y = max(0, min(height - 1, int(data.get("y", 0))))
            pyautogui.click(x, y)
        elif action == "wake":
            # A tiny, non-clicking mouse movement can wake a sleeping display
            # while Windows and this interactive helper session remain awake.
            original = pyautogui.position()
            width, height = pyautogui.size()
            x = min(max(0, original.x + 2), width - 1)
            y = min(max(0, original.y + 2), height - 1)
            pyautogui.moveTo(x, y, duration=0.05)
            time.sleep(0.12)
            pyautogui.moveTo(original.x, original.y, duration=0.05)
        elif action == "scroll":
            amount = max(-8, min(8, int(data.get("amount", 0))))
            pyautogui.scroll(amount)
        elif action == "type":
            text = str(data.get("text", ""))[:2000]
            if pyperclip is not None:
                pyperclip.copy(text)
                pyautogui.hotkey("ctrl", "v")
            else:
                pyautogui.write(text, interval=0.01)
        elif action == "key":
            key_name = str(data.get("key", "")).upper()
            allowed = {
                "ENTER": ["enter"], "TAB": ["tab"], "ESC": ["esc"], "BACKSPACE": ["backspace"],
                "CTRL+S": ["ctrl", "s"], "CTRL+C": ["ctrl", "c"], "CTRL+V": ["ctrl", "v"],
                "ALT+TAB": ["alt", "tab"], "UP": ["up"], "DOWN": ["down"], "LEFT": ["left"], "RIGHT": ["right"],
                "WIN": ["win"]
            }
            if key_name not in allowed:
                return jsonify({"error": "Key is not in the helper allowlist."}), 400
            pyautogui.hotkey(*allowed[key_name]) if len(allowed[key_name]) > 1 else pyautogui.press(allowed[key_name][0])
        else:
            return jsonify({"error": "Unknown control action."}), 400
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify({"ok": True})


@app.post("/api/command/request")
def command_request():
    """Queue a command for explicit approval in the PC's loopback-only admin page."""
    global pending_command
    require_session()
    data = request.get_json(silent=True) or {}
    command = str(data.get("command", "")).strip()
    if not command or len(command) > 3000:
        return jsonify({"error": "Enter a command up to 3000 characters."}), 400
    with lock:
        if pending_command and pending_command["status"] in {"pending", "running"}:
            return jsonify({"error": "Another command is waiting for PC approval."}), 409
        command_id = uuid.uuid4().hex
        pending_command = {"id": command_id, "command": command, "ip": request.remote_addr or "unknown", "created": time.time(), "status": "pending", "result": ""}
    return jsonify({"id": command_id, "status": "pending"})


@app.get("/api/command/status")
def command_status():
    require_session()
    command_id = request.args.get("id", "")
    with lock:
        item = pending_command
        if not item or item["id"] != command_id:
            return jsonify({"error": "Command request not found."}), 404
        if item["status"] == "done":
            return jsonify({"status": "done", "output": item["result"]})
        if item["status"] == "denied":
            return jsonify({"status": "denied"})
        return jsonify({"status": "pending"})


@app.post("/admin/command/decision")
def command_decision():
    admin_only()
    data = request.get_json(silent=True) or {}
    command_id = str(data.get("id", ""))
    approve = bool(data.get("approve"))
    with lock:
        item = pending_command
        if not item or item["id"] != command_id or item["status"] != "pending":
            return jsonify({"error": "No matching pending command."}), 404
        if not approve:
            item["status"] = "denied"
            item["result"] = ""
            return jsonify({"ok": True, "status": "denied"})
        command = item["command"]
        item["status"] = "running"
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        result = subprocess.run(
            ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command],
            cwd=str(WORKSPACE), capture_output=True, text=True, timeout=45, creationflags=flags
        )
        output = (result.stdout or "") + ("\n" + result.stderr if result.stderr else "")
        if result.returncode:
            output = f"Exit code {result.returncode}\n" + output
    except subprocess.TimeoutExpired:
        output = "Komut 45 saniyede tamamlanmadı ve durduruldu."
    except Exception as exc:
        output = "Komut çalıştırılamadı: " + str(exc)
    with lock:
        item["status"] = "done"
        item["result"] = output[:6000] or "Komut tamamlandı (çıktı yok)."
    return jsonify({"ok": True})


@app.post("/api/power")
def api_power():
    global pending_power_deadline
    require_session()
    data = request.get_json(silent=True) or {}
    action = str(data.get("action", ""))
    if action == "cancel":
        result = subprocess.run(["shutdown.exe", "/a"], capture_output=True, text=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return jsonify({"ok": result.returncode == 0, "message": "Kapatma/yeniden başlatma iptal edildi." if result.returncode == 0 else "İptal edilecek bekleyen işlem yok."})
    if not data.get("confirmed") or action not in {"shutdown", "restart"}:
        return jsonify({"error": "Kapatma için açık telefon onayı gerekir."}), 400
    args = ["shutdown.exe", "/s" if action == "shutdown" else "/r", "/t", "15", "/c", "Jarvis PC helper: user-confirmed action"]
    subprocess.Popen(args, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    pending_power_deadline = time.time() + 15
    return jsonify({"ok": True, "message": "İşlem 15 saniye içinde başlayacak. İptal et düğmesi bu süre içinde çalışır."})


@app.post("/api/end")
def api_end():
    global active_session, pending_pair
    require_session()
    with lock:
        active_session = None
        pending_pair = None
    return jsonify({"ok": True})


@app.post("/api/save-file")
def api_save_file():
    """Save generated text only when called by a browser on this PC itself."""
    admin_only()
    data = request.get_json(silent=True) or {}
    filename = Path(str(data.get("name", ""))).name
    content = data.get("content", "")
    if not filename or not isinstance(content, str) or len(content.encode("utf-8")) > MAX_FILE_BYTES:
        return jsonify({"error": "Invalid file name/content or file exceeds 3 MB."}), 400
    safe = "".join(ch if ch.isalnum() or ch in "._-" else "-" for ch in filename).strip(".-")
    if not safe:
        return jsonify({"error": "Invalid file name."}), 400
    target = WORKSPACE / safe
    if target.exists():
        stem, suffix = target.stem, target.suffix
        counter = 2
        while (WORKSPACE / f"{stem}_{counter}{suffix}").exists():
            counter += 1
        target = WORKSPACE / f"{stem}_{counter}{suffix}"
    target.write_text(content, encoding="utf-8")
    return jsonify({"ok": True, "name": target.name, "path": str(target)})


if __name__ == "__main__":
    startup_log("Başlangıç kontrolleri tamamlandı; yerel sunucu hazırlanıyor.")
    if os.name != "nt":
        startup_log("Bu yardımcı Windows 10/11 için tasarlanmıştır; bu ortamda masaüstü kontrolü çalışmaz.")
    startup_log("Jarvis PC helper — yalnızca yerel ağ")
    startup_log(f"PC yönetim sayfası: http://127.0.0.1:{PORT}/admin")
    startup_log(f"Telefon QR adresi: {PAIR_URL}")
    startup_log(f"Çalışma klasörü: {WORKSPACE}")
    startup_log("Yalnızca güvendiğin özel Wi‑Fi ağını kullan; iş bitince bu pencereyi kapat.")
    threading.Timer(1.0, lambda: __import__("webbrowser").open(f"http://127.0.0.1:{PORT}/admin")).start()
    if os.name == "nt":
        threading.Timer(2.0, lambda: __import__("webbrowser").open(f"http://127.0.0.1:{PORT}/jarvis")).start()
    try:
        app.run(host=HOST, port=PORT, threaded=True, use_reloader=False)
    except Exception:
        error_details = traceback.format_exc()
        startup_log("Yerel sunucu başlatılamadı:\n" + error_details)
        if os.name == "nt":
            try:
                import ctypes
                ctypes.windll.user32.MessageBoxW(0, "Jarvis PC sunucusu başlatılamadı. Jarvis_PC_startup.log dosyasını kontrol edin; 8765 portu dolu olabilir.", "Jarvis PC", 0x10)
            except Exception:
                pass
        raise
