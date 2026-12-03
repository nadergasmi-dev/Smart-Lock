"""SW3 - Serveur de la page de login SmartLock (Python standard, sans framework).
Sert web/login.html et web/admin.html, et fait le lien avec le detecteur IA par MQTT.

  python sw3_server.py                   -> http://127.0.0.1:8000
  python sw3_server.py --host 0.0.0.0    -> visible sur le reseau (reseau de labo isole uniquement)

  - chaque echec de login  -> publie AUTH_FAILED sur smartlock/auth/failed
  - sw3_detector.py (IA)   -> decide, publie l'alerte sur smartlock/alerts
  - ce serveur             -> applique le verrouillage : une IP verrouillee est refusee
                              AVANT toute verification du mot de passe (meme le bon)
  - broker MQTT injoignable -> connexions refusees (dans le doute, on n'ouvre pas)

Mot de passe admin : variable d'environnement SMARTLOCK_ADMIN_PASSWORD,
sinon DEFAULT_PASSWORD (volontairement faible pour la demo de brute-force)."""
import os, sys, time, json, hmac, hashlib, secrets, threading
import socketserver
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
import paho.mqtt.client as mqtt

# -- Serveur a POOL BORNE : un vrai serveur ne cree pas des threads a l'infini.
# MAX_CONN connexions simultanees au plus ; au-dela, les nouvelles attendent en file.
# C'est ce qui rend l'attaque SW1 (flood / Slowloris) reellement efficace quand la
# detection est coupee : des que les MAX_CONN slots sont pris par des connexions
# maintenues ouvertes, plus aucune requete legitime (dashboard, ouverture porte) ne passe.
MAX_CONN = int(os.environ.get("SMARTLOCK_MAX_CONN", "40"))

class BoundedHTTPServer(socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    def __init__(self, addr, handler):
        super().__init__(addr, handler)
        self._pool = ThreadPoolExecutor(max_workers=MAX_CONN)
    def process_request(self, request, client_address):
        # chaque connexion occupe un worker du pool jusqu'a sa fermeture ;
        # pool plein => la connexion suivante attend (deni de service sous flood).
        self._pool.submit(self._handle, request, client_address)
    def _handle(self, request, client_address):
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)

BROKER = "localhost"
PORT = 8000
BUILD = "sw1sw3-sw2hw2-v4 (2026-12-01)"   # marqueur de version : verifiable sur /api/version (sans login)
TOPIC_FAILED = "smartlock/auth/failed"
TOPIC_ALERT = "smartlock/alerts"
TOPIC_UNLOCK = "smartlock/admin/unlock"
TOPIC_DOOR_CMD = "smartlock/door/cmd"     # le Pi DEMANDE une ouverture/fermeture
TOPIC_DOOR_STATE = "smartlock/door/state" # l'ESP32-S3 CONFIRME l'etat reel du verrou
TOPIC_DETECTION = "smartlock/admin/detection"  # armer/desarmer la detection SW3 (brute-force login)
TOPIC_SW1 = "smartlock/admin/sw1"              # armer/desarmer la detection SW1 (flood / DoS) sur le Pi
TOPIC_HW3 = "smartlock/protection/hw3"     # protection HW3 du lecteur de badge (cle secrete exigee)
TOPIC_HW1 = "smartlock/protection/hw1"     # protection HW1 : dialogue exige sur l'UART de service
TOPIC_SW2 = "smartlock/protection/sw2"     # protection SW2 : anti-rejeu (horodatage + compteur)
TOPIC_HW2 = "smartlock/protection/hw2"     # protection HW2 : intrusion physique (scelle)
TOPIC_SIM_HW2 = "smartlock/sim/hw2"        # intrusion simulee depuis le dashboard (comme le bouton)
TOPIC_DENIED = "smartlock/door/denied"     # l'ESP32 signale un badge refuse (carte d'attaque, inconnu)
WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")

# ---------------------------------------------------------------- mot de passe (hache, jamais en clair en memoire)
ADMIN_USER = "admin"
DEFAULT_PASSWORD = "sunshine"          # faible expres : present dans le dictionnaire de l'attaque de test
_SALT = secrets.token_bytes(16)
def _hash(pwd):
    return hashlib.pbkdf2_hmac("sha256", pwd.encode(), _SALT, 200_000)
ADMIN_HASH = _hash(os.environ.get("SMARTLOCK_ADMIN_PASSWORD", DEFAULT_PASSWORD))

def check_credentials(user, pwd):
    return hmac.compare_digest(user, ADMIN_USER) and hmac.compare_digest(_hash(pwd), ADMIN_HASH)

# ---------------------------------------------------------------- etat partage (thread HTTP + thread MQTT)
mutex = threading.Lock()
locks = {}                             # ip -> instant du verrouillage (le verrou est PERMANENT : il ne
                                       #       disparait que par deblocage manuel depuis le dashboard)
ADMIN_IP = os.environ.get("SMARTLOCK_ADMIN_IP", "")   # optionnel : IP jamais bloquee (secours admin)
sw1_armed = [True]                    # detection SW1 (flood / DoS)       : arme detect_block.py sur le Pi
sw3_armed = [True]                    # detection SW3 (brute-force login)  : arme sw3_detector + le refus de login
hw3_enabled = [True]                  # protection HW3 : True = le verrou exige la cle secrete du badge
hw1_uart_enabled = [True]             # protection HW1 : True = dialogue UART exige avant tout OPEN
sw2_enabled = [True]                  # protection SW2 : True = anti-rejeu (horodatage + compteur) actif
hw2_enabled = [True]                  # protection HW2 : True = l'intrusion physique scelle le verrou
badge_denied = []                     # derniers badges refuses par le verrou (plus recent en tete)
sessions = {}                          # jeton de session -> expiration
SESSION_SECONDS = 3600
security_log = []                      # historique des alertes SW3 (pour l'appli serrure) : plus recent en tete
MAX_LOG = 50
mqtt_ok = threading.Event()            # vrai seulement quand le broker est joignable

def is_blocked(ip):
    """Une IP verrouillee le reste jusqu'au deblocage manuel. L'IP admin n'est jamais bloquee.
    Si la detection est DESARMEE (bouton de securite OFF), aucun blocage n'est applique."""
    if not sw3_armed[0]:               # SW3 desarmee -> plus de refus de login
        return False
    if ADMIN_IP and ip == ADMIN_IP:
        return False
    with mutex:
        return ip in locks

def hhmmss(t):
    return time.strftime("%H:%M:%S", time.localtime(t))

# ---------------------------------------------------------------- SERRURE
# REGLE DE CONCEPTION : seul le verrou decide. Le Pi ne commande jamais la LED/le verrou
# directement : il PUBLIE UNE DEMANDE sur smartlock/door/cmd, et l'ESP32-S3 reste libre de
# la refuser (controles non initialises, demande non authentifiee). L'etat affiche vient de
# ce que l'ESP32 CONFIRME sur smartlock/door/state, jamais de ce que le Pi a decide.
# Ainsi, un dashboard compromis (scenario SW3) n'ouvre pas la porte.
#
# Tant que le materiel n'est pas la, SIMULATE_LOCK=True fait jouer ce role de confirmation
# par une simulation locale. Avec le vrai ESP32-S3, passer SIMULATE_LOCK a False : le serveur
# n'a alors plus aucun pouvoir sur l'etat, il ne fait que demander et afficher.
SIMULATE_LOCK = False                   # True = pas de materiel (simulation) ; False = vrai ESP32-S3
AUTO_RELOCK_SECONDS = 120               # la LED/verrou se referme seule 2 min apres une ouverture
door = {"locked": True, "unlock_until": 0.0, "pending": None}   # pending = demande en attente de confirmation
_t0 = time.time()
access_log = [                          # historique d'acces (moyens : RFID ou a distance)
    {"ts": _t0 - 1500,   "who": "Nader Gasmi",   "action": "Entrée",       "method": "RFID"},
    {"ts": _t0 - 9400,   "who": "Nader Gasmi",   "action": "Sortie",       "method": "RFID"},
    {"ts": _t0 - 21600,  "who": "Vous",          "action": "Ouverture",    "method": "distance"},
    {"ts": _t0 - 23100,  "who": "Système",       "action": "Verrouillage", "method": "auto"},
    {"ts": _t0 - 48000,  "who": "Salma Gasmi",   "action": "Entrée",       "method": "RFID"},
    {"ts": _t0 - 61200,  "who": "Salma Gasmi",   "action": "Sortie",       "method": "RFID"},
    {"ts": _t0 - 91000,  "who": "Nader Gasmi",   "action": "Entrée",       "method": "RFID"},
]
badges = [                              # badges RFID enregistres
    {"id": "A1", "name": "Nader Gasmi", "role": "Propriétaire", "active": True,  "last": _t0 - 1500},
    {"id": "B2", "name": "Salma Gasmi", "role": "Résidente",    "active": True,  "last": _t0 - 48000},
    {"id": "C3", "name": "Ménage",      "role": "Temporaire",   "active": False, "last": _t0 - 520000},
]
weekly_activity = [6, 9, 4, 11, 8, 3, 5]                       # entrees par jour, lundi -> dimanche

def confirm_state(locked, source, who, now=None):
    """Applique l'etat CONFIRME par le verrou (ESP32-S3) et le journalise. mutex deja tenu."""
    now = now or time.time()
    changed = door["locked"] != locked
    door["locked"] = locked
    door["unlock_until"] = 0.0 if locked else now + AUTO_RELOCK_SECONDS
    door["pending"] = None
    if changed:
        access_log.insert(0, {"ts": now, "who": who,
                              "action": "Verrouillage" if locked else "Ouverture", "method": source})
        del access_log[MAX_LOG:]
    return changed

def request_door(locked, who, source):
    """Publie une DEMANDE vers le verrou. Ne change rien par elle-meme : c'est l'ESP32 qui tranche."""
    bus.publish(TOPIC_DOOR_CMD, json.dumps({"locked": locked, "by": who, "ts": time.time()}), qos=1)
    print(f"[serveur] demande d'{'un verrouillage' if locked else 'une ouverture'} publiee sur {TOPIC_DOOR_CMD}",
          flush=True)

def apply_auto_relock(now):
    """Demande le re-verrouillage quand les 2 minutes d'ouverture sont ecoulees. mutex deja tenu."""
    if not door["locked"] and door["unlock_until"] and now >= door["unlock_until"]:
        request_door(True, "Système", "auto")
        if SIMULATE_LOCK:               # sans materiel, on joue nous-memes la confirmation du verrou
            confirm_state(True, "auto", "Système", now)
            print("[serveur] verrou referme automatiquement apres 2 min", flush=True)

def door_state():
    """Etat complet de la serrure pour l'appli. MAQUETTE : a brancher sur le vrai materiel plus tard."""
    now = time.time()
    with mutex:
        apply_auto_relock(now)
        last_p = {}                     # derniere probabilite connue par IP (pour la jauge du dashboard)
        last_type = {}                  # derniere attaque connue par IP (SW1_flood / SW3...) pour l'etiquette
        for a in security_log:
            last_p.setdefault(a["ip"], a.get("p"))
            last_type.setdefault(a["ip"], a.get("type"))
        active = [{"ip": ip, "p": last_p.get(ip), "type": last_type.get(ip)}
                  for ip in sorted(locks)]   # verrou permanent
        denied = [dict(x) for x in badge_denied[:10]]   # refus materiels recents (HW1 injection / HW3 clone)
        relock_in = max(0, round(door["unlock_until"] - now)) if not door["locked"] else 0
    return {
        "door_locked": door["locked"],
        "relock_in": relock_in,         # secondes avant re-verrouillage auto (0 si deja verrouillee)
        "now": now,                     # horloge serveur : permet au dashboard de dater "recent" sans decalage
        "security": {
            "service_up": mqtt_ok.is_set(),
            "under_attack": len(active) > 0,
            "blocked_ips": active,       # IP bloquees (jusqu'a deblocage manuel) : SW1 flood + SW3 brute-force
            "sw1_armed": sw1_armed[0],   # detection SW1 (flood / DoS)
            "sw3_armed": sw3_armed[0],   # detection SW3 (brute-force login)
            "auto_relock_min": max(1, round(AUTO_RELOCK_SECONDS / 60)),
            "hw3": hw3_enabled[0],       # protection HW3 : clonage de badge RFID
            "hw1": hw1_uart_enabled[0],  # protection HW1 : injection de commandes UART
            "sw2": sw2_enabled[0],       # protection SW2 : rejeu de commande signee
            "hw2": hw2_enabled[0],       # protection HW2 : intrusion physique (scelle)
            "denied": denied,            # alertes materielles recentes (reason: uart_injection / clone_card / ...)
            "last_denied": badge_denied[0] if badge_denied else None,
        },
    }

# ---------------------------------------------------------------- MQTT
def on_connect(c, u, flags, rc, props=None):
    if (rc.is_failure if hasattr(rc, "is_failure") else rc != 0):
        print(f"[serveur] connexion MQTT refusee : {rc}", flush=True)
        return
    c.subscribe([(TOPIC_ALERT, 1), (TOPIC_DOOR_STATE, 1), (TOPIC_DENIED, 1)])
    # message RETENU : l'ESP32 recoit l'etat de la protection HW3 meme s'il se connecte apres
    c.publish(TOPIC_HW3, json.dumps({"enabled": hw3_enabled[0]}), qos=1, retain=True)
    c.publish(TOPIC_HW1, json.dumps({"enabled": hw1_uart_enabled[0]}), qos=1, retain=True)  # protection HW1 (UART)
    c.publish(TOPIC_SW2, json.dumps({"enabled": sw2_enabled[0]}), qos=1, retain=True)       # protection SW2 (rejeu)
    c.publish(TOPIC_HW2, json.dumps({"enabled": hw2_enabled[0]}), qos=1, retain=True)       # protection HW2 (intrusion)
    c.publish(TOPIC_DETECTION, json.dumps({"armed": sw3_armed[0]}), qos=1, retain=True)     # detection SW3
    c.publish(TOPIC_SW1, json.dumps({"armed": sw1_armed[0]}), qos=1, retain=True)           # detection SW1
    mqtt_ok.set()
    print(f"[serveur] connecte au broker {BROKER}:1883, ecoute {TOPIC_ALERT} et {TOPIC_DOOR_STATE}", flush=True)

def on_disconnect(c, *args):
    mqtt_ok.clear()
    print("[serveur] broker MQTT perdu -> connexions refusees jusqu'au retour", flush=True)

def on_message(c, u, msg):
    if msg.topic == TOPIC_DOOR_STATE:   # le verrou (ESP32-S3) confirme son etat reel
        try:
            d = json.loads(msg.payload)
            locked = bool(d["locked"])
        except (ValueError, KeyError, TypeError):
            return
        with mutex:
            changed = confirm_state(locked, d.get("method", "RFID"), d.get("by", "Serrure"))
        if changed:
            print(f"[serveur] verrou confirme : {'ferme' if locked else 'ouvert'}", flush=True)
        return
    if msg.topic == TOPIC_DENIED:       # le verrou a refuse un badge
        try:
            d = json.loads(msg.payload)
        except ValueError:
            return
        if not isinstance(d, dict):
            return
        now = time.time()
        reason = str(d.get("reason", ""))
        who = {"clone_card": "Carte d'attaque",
               "uart_injection": "Injection UART"}.get(reason, "Badge inconnu")
        method = "UART" if reason == "uart_injection" else "RFID"
        with mutex:
            badge_denied.insert(0, {"ts": now, "reason": reason, "uid": str(d.get("uid", ""))})
            del badge_denied[MAX_LOG:]
            access_log.insert(0, {"ts": now, "who": who, "action": "Refusé", "method": method})
            del access_log[MAX_LOG:]
        print(f"[serveur] BADGE REFUSE par le verrou : {who} (uid={d.get('uid')})", flush=True)
        return
    # Alertes SECURITE emises par le verrou lui-meme (SW2 rejeu, HW2 intrusion) : elles
    # portent "type"/"src" mais PAS d'"ip" (ce ne sont pas des attaques reseau datees par IP).
    # On les journalise comme les refus materiels (HW1/HW3), sans toucher aux verrous d'IP.
    try:
        a = json.loads(msg.payload)
    except ValueError:
        return
    if isinstance(a, dict) and a.get("src") == "esp32s3" and "ip" not in a:
        now = a.get("ts", time.time())
        atype = str(a.get("type", ""))
        who = {"SW2_replay": "Rejeu (SW2)",
               "HW2_intrusion": "Intrusion (HW2)"}.get(atype, "Alerte serrure")
        with mutex:
            badge_denied.insert(0, {"ts": now, "reason": atype,
                                    "uid": str(a.get("reason", ""))})
            del badge_denied[MAX_LOG:]
            access_log.insert(0, {"ts": now, "who": who, "action": "Alerte", "method": "serrure"})
            del access_log[MAX_LOG:]
        print(f"[serveur] ALERTE du verrou : {who} ({a.get('reason')})", flush=True)
        return
    try:
        ip = str(a["ip"])
    except (KeyError, TypeError):
        return
    if ADMIN_IP and ip == ADMIN_IP:        # l'IP admin n'est jamais verrouillee (secours)
        return
    now = a.get("ts", time.time())
    with mutex:
        locks[ip] = now                    # verrou PERMANENT : reste jusqu'au deblocage manuel
        # on garde le TYPE d'attaque (SW1_flood, SW3...) pour l'etiquette du dashboard
        security_log.insert(0, {"ts": now, "ip": ip, "p": a.get("p"), "type": a.get("type")})
        del security_log[MAX_LOG:]
    print(f"[serveur] VERROUILLAGE recu : {ip} bloque (type={a.get('type')}, p={a.get('p')})", flush=True)

try:
    bus = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
except AttributeError:
    bus = mqtt.Client()
bus.on_connect, bus.on_disconnect, bus.on_message = on_connect, on_disconnect, on_message
bus.reconnect_delay_set(min_delay=1, max_delay=5)

# ---------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):      # pas de log HTTP brut, on affiche nos propres lignes
        pass

    # --- utilitaires
    def ip(self):
        return self.client_address[0]  # IP reelle de la connexion TCP (on ne lit pas X-Forwarded-For : falsifiable)

    def send(self, code, body, ctype="application/json; charset=utf-8", headers=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def html(self, name):
        with open(os.path.join(WEB_DIR, name), "rb") as f:
            self.send(200, f.read(), "text/html; charset=utf-8")

    def redirect(self, to, headers=None):
        self.send(302, b"", "text/plain", {"Location": to, **(headers or {})})

    def read_json(self):
        try:
            n = min(int(self.headers.get("Content-Length", 0)), 10_000)
            return json.loads(self.rfile.read(n) or b"{}")
        except (ValueError, TypeError):
            return {}

    def session_token(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return c["session"].value if "session" in c else None

    def is_admin(self):
        tok = self.session_token()
        with mutex:
            exp = sessions.get(tok, 0) if tok else 0
        return exp > time.time()

    # --- routes
    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/api/version":               # marqueur de version (sans login) : verifier le deploiement
            return self.send(200, {"build": BUILD})
        if path in ("/", "/login"):
            return self.redirect("/admin") if self.is_admin() else self.html("login.html")
        if path == "/admin":
            return self.html("admin.html") if self.is_admin() else self.redirect("/login")
        if path == "/api/lock-state":            # etat complet de l'appli serrure (maquette + securite SW3 reelle)
            if not self.is_admin():
                return self.send(401, {"error": "non connecte"})
            return self.send(200, door_state())
        if path == "/logout":
            tok = self.session_token()
            with mutex:
                sessions.pop(tok, None)
            return self.redirect("/login", {"Set-Cookie": "session=; Max-Age=0; Path=/"})
        self.send(404, {"error": "introuvable"})

    def do_POST(self):
        path = self.path.split("?")[0]
        if path == "/login":
            return self.login()
        if path == "/api/door":                  # MAQUETTE : ouvrir/fermer la porte (a brancher sur le servo plus tard)
            if not self.is_admin():
                return self.send(401, {"error": "non connecte"})
            if not mqtt_ok.is_set():    # sans lien vers le verrou, on ne promet rien
                return self.send(503, {"ok": False, "message": "Serrure injoignable."})
            want = bool(self.read_json().get("locked", True))
            request_door(want, "Vous", "distance")     # DEMANDE seulement : l'ESP32-S3 tranche
            if SIMULATE_LOCK:           # sans materiel, on joue nous-memes la confirmation du verrou
                with mutex:
                    confirm_state(want, "distance", "Vous")
            return self.send(202, {"ok": True, "requested": want})
        if path in ("/api/sw3", "/api/detection"):   # detection SW3 (brute-force login) : ON / OFF
            if not self.is_admin():
                return self.send(401, {"error": "non connecte"})
            armed = bool(self.read_json().get("armed", True))
            sw3_armed[0] = armed
            bus.publish(TOPIC_DETECTION, json.dumps({"armed": armed}), qos=1, retain=True)
            print(f"[serveur] detection SW3 {'ARMEE' if armed else 'DESARMEE'} depuis le dashboard", flush=True)
            return self.send(200, {"ok": True, "armed": armed})
        if path == "/api/sw1":                       # detection SW1 (flood / DoS) : ON / OFF
            if not self.is_admin():
                return self.send(401, {"error": "non connecte"})
            armed = bool(self.read_json().get("armed", True))
            sw1_armed[0] = armed
            bus.publish(TOPIC_SW1, json.dumps({"armed": armed}), qos=1, retain=True)
            print(f"[serveur] detection SW1 {'ARMEE' if armed else 'DESARMEE'} depuis le dashboard", flush=True)
            return self.send(200, {"ok": True, "armed": armed})
        if path == "/api/hw3":                   # protection HW3 du lecteur de badge : ON / OFF
            if not self.is_admin():
                return self.send(401, {"error": "non connecte"})
            if not mqtt_ok.is_set():
                return self.send(503, {"ok": False, "message": "Serrure injoignable."})
            enabled = bool(self.read_json().get("enabled", True))
            hw3_enabled[0] = enabled
            bus.publish(TOPIC_HW3, json.dumps({"enabled": enabled}), qos=1, retain=True)
            print(f"[serveur] protection HW3 {'ACTIVEE' if enabled else 'DESACTIVEE'} depuis le dashboard",
                  flush=True)
            return self.send(200, {"ok": True, "enabled": enabled})
        if path == "/api/hw1":                   # protection HW1 : dialogue UART exige (ON / OFF)
            if not self.is_admin():
                return self.send(401, {"error": "non connecte"})
            if not mqtt_ok.is_set():
                return self.send(503, {"ok": False, "message": "Serrure injoignable."})
            enabled = bool(self.read_json().get("enabled", True))
            hw1_uart_enabled[0] = enabled
            bus.publish(TOPIC_HW1, json.dumps({"enabled": enabled}), qos=1, retain=True)
            print(f"[serveur] protection HW1 (UART) {'ACTIVEE' if enabled else 'DESACTIVEE'} depuis le dashboard",
                  flush=True)
            return self.send(200, {"ok": True, "enabled": enabled})
        if path == "/api/sw2":                   # protection SW2 : anti-rejeu (ON / OFF)
            if not self.is_admin():
                return self.send(401, {"error": "non connecte"})
            if not mqtt_ok.is_set():
                return self.send(503, {"ok": False, "message": "Serrure injoignable."})
            enabled = bool(self.read_json().get("enabled", True))
            sw2_enabled[0] = enabled
            bus.publish(TOPIC_SW2, json.dumps({"enabled": enabled}), qos=1, retain=True)
            print(f"[serveur] protection SW2 (rejeu) {'ACTIVEE' if enabled else 'DESACTIVEE'} depuis le dashboard",
                  flush=True)
            return self.send(200, {"ok": True, "enabled": enabled})
        if path == "/api/hw2":                   # protection HW2 : intrusion physique (ON / OFF)
            if not self.is_admin():
                return self.send(401, {"error": "non connecte"})
            if not mqtt_ok.is_set():
                return self.send(503, {"ok": False, "message": "Serrure injoignable."})
            enabled = bool(self.read_json().get("enabled", True))
            hw2_enabled[0] = enabled
            bus.publish(TOPIC_HW2, json.dumps({"enabled": enabled}), qos=1, retain=True)
            print(f"[serveur] protection HW2 (intrusion) {'ACTIVEE' if enabled else 'DESACTIVEE'} depuis le dashboard",
                  flush=True)
            return self.send(200, {"ok": True, "enabled": enabled})
        if path == "/api/hw2-sim":               # DEMO : declenche une intrusion simulee (comme le bouton GPIO4)
            if not self.is_admin():
                return self.send(401, {"error": "non connecte"})
            if not mqtt_ok.is_set():
                return self.send(503, {"ok": False, "message": "Serrure injoignable."})
            bus.publish(TOPIC_SIM_HW2, "1", qos=1)
            print("[serveur] intrusion HW2 SIMULEE depuis le dashboard", flush=True)
            return self.send(200, {"ok": True})
        if path == "/api/unlock":
            if not self.is_admin():
                return self.send(401, {"error": "non connecte"})
            ip = str(self.read_json().get("ip", ""))
            with mutex:
                locks.pop(ip, None)
            bus.publish(TOPIC_UNLOCK, json.dumps({"ip": ip}), qos=1)   # le detecteur oublie aussi cette IP
            print(f"[serveur] deblocage manuel de {ip}", flush=True)
            return self.send(200, {"ok": True})
        self.send(404, {"error": "introuvable"})

    def login(self):
        ip = self.ip()
        if not mqtt_ok.is_set():
            return self.send(503, {"ok": False,
                "message": "Service de securite indisponible : connexion refusee (dans le doute, on n'ouvre pas)."})
        if is_blocked(ip):             # verrouille (permanent) : refuse SANS regarder le mot de passe
            print(f"[serveur] REFUSE {ip} (verrouille)", flush=True)
            # AVEUGLE TOTAL : meme reponse 401 qu'un simple mauvais mot de passe.
            # L'attaquant ne peut pas distinguer "mot de passe faux" de "je suis bloque",
            # ni savoir que le bon mot de passe aurait marche.
            return self.send(401, {"ok": False, "message": "Identifiants incorrects."})

        d = self.read_json()
        user, pwd = str(d.get("user", "")), str(d.get("password", ""))
        if check_credentials(user, pwd):
            tok = secrets.token_urlsafe(32)
            with mutex:
                sessions[tok] = time.time() + SESSION_SECONDS
            print(f"[serveur] SUCCES {ip} {user}", flush=True)
            return self.send(200, {"ok": True}, headers={
                "Set-Cookie": f"session={tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECONDS}"})

        bus.publish(TOPIC_FAILED, json.dumps({"ip": ip, "user": user, "ts": time.time()}), qos=1)
        print(f"[serveur] echec  {ip} {user!r} -> AUTH_FAILED publie", flush=True)
        return self.send(401, {"ok": False, "message": "Identifiants incorrects."})

if __name__ == "__main__":
    host = sys.argv[sys.argv.index("--host") + 1] if "--host" in sys.argv else "0.0.0.0"
    bus.connect_async(BROKER, 1883)    # demarre meme sans broker, et se reconnecte tout seul
    bus.loop_start()
    if "SMARTLOCK_ADMIN_PASSWORD" not in os.environ:
        print(f"[serveur] mot de passe admin de demo : '{DEFAULT_PASSWORD}' (change-le avec SMARTLOCK_ADMIN_PASSWORD)")
    print(f"[serveur] page de login : http://{'127.0.0.1' if host == '0.0.0.0' else host}:{PORT}/login", flush=True)
    print(f"[serveur] connexions simultanees max = {MAX_CONN} (au-dela : file d'attente -> cible du flood SW1)", flush=True)
    try:
        BoundedHTTPServer((host, PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        print("\n[serveur] arrete")
