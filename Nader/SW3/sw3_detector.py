"""SW3 - Detecteur temps reel sur le Pi : fenetre glissante + LogisticRegression.
Simulation (sans MQTT) : python sw3_detector.py --sim
Mode reel            : python sw3_detector.py [--host localhost]
  ecoute   smartlock/auth/failed  JSON {"ip": "...", "user": "...", "ts": <epoch, optionnel>}
  publie   smartlock/alerts       JSON {"type":"SW3","ip","user","p","ts","locked_until","detail"}"""
import sys, os, time, json, joblib
from collections import defaultdict, deque
from sw3_features import features, WINDOW

MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sw3_model.joblib")
if not os.path.exists(MODEL_PATH):
    sys.exit(f"[detecteur] modele introuvable : {MODEL_PATH}\n  -> lance d'abord : python sw3_train.py")
model = joblib.load(MODEL_PATH)
THRESHOLD = 0.80        # couche 1 (IA) : probabilite au-dessus de laquelle on verrouille
# Verrou PERMANENT : une IP bloquee le reste jusqu'au deblocage manuel (via smartlock/admin/unlock).
# couche 2 (regle simple) : contre l'attaquant lent qui se glisse sous le radar de l'IA.
# Un humain depasse rarement 20 echecs de login en une heure ; un attaquant lent oui.
LONG_WINDOW = 3600.0    # 1 heure
MAX_PER_HOUR = 20       # au-dela, verrouillage quelle que soit la cadence
TOPIC_IN = "smartlock/auth/failed"
TOPIC_ALERT = "smartlock/alerts"
TOPIC_UNLOCK = "smartlock/admin/unlock"
TOPIC_DETECTION = "smartlock/admin/detection"  # armer/desarmer la detection

events = defaultdict(deque)       # ip -> instants des AUTH_FAILED (fenetre courte, pour l'IA)
events_long = defaultdict(deque)  # ip -> instants des AUTH_FAILED (fenetre longue, 1 h)
blocked = set()                   # IP verrouillees (permanent, jusqu'au deblocage manuel)
armed = [True]                    # bouton de securite : False = detection desactivee

def is_locked(ip, now):
    return ip in blocked

def evaluate(ip, now):
    """Ajoute un echec pour ip et renvoie la decision. Deux couches de defense.
    Si la detection est DESARMEE, aucun blocage (pour la demo 'avec / sans securite')."""
    if is_locked(ip, now):
        return {"status": "LOCKED", "p": None, "locked_until": None, "layer": None}

    # --- couche 1 : le modele IA sur la fenetre courte (attaque rapide et reguliere)
    q = events[ip]
    q.append(now)
    while q and q[0] < now - WINDOW:
        q.popleft()
    t0 = q[0]
    p = float(model.predict_proba([features([t - t0 for t in q])])[0][1])
    if armed[0] and p >= THRESHOLD:
        blocked.add(ip)
        q.clear()
        events_long[ip].clear()
        return {"status": "ALERT", "p": p, "locked_until": None, "layer": "IA"}

    # --- couche 2 : comptage sur 1 heure (attaquant lent, invisible pour l'IA)
    ql = events_long[ip]
    ql.append(now)
    while ql and ql[0] < now - LONG_WINDOW:
        ql.popleft()
    if armed[0] and len(ql) >= MAX_PER_HOUR:
        blocked.add(ip)
        q.clear()
        ql.clear()
        return {"status": "ALERT", "p": p, "locked_until": None,
                "layer": "seuil horaire", "count_hour": MAX_PER_HOUR}

    return {"status": "OK", "p": p, "locked_until": None, "layer": None, "count_hour": len(ql)}

def describe(r):
    if r["status"] == "LOCKED":
        return "REFUSE (deja verrouille)"
    if r["status"] == "ALERT":
        if r.get("layer") == "seuil horaire":
            return (f"ALERTE attaquant lent ({r['count_hour']} echecs/h) "
                    f"-> verrouillage (permanent)")
        return f"ALERTE brute-force p={r['p']:.2f} [IA] -> verrouillage (permanent)"
    return f"echec note p={r['p']:.2f} ({r.get('count_hour', 0)} echecs/h)"

def on_auth_failed(ip, now):
    return describe(evaluate(ip, now))

def simulate():
    print("--- humain : 3 fautes espacees ---")
    for t in (0, 9, 21):
        print(f"t={t:>5}s", on_auth_failed("10.0.0.5", t))
    print("--- script : un essai toutes les 0.3 s ---")
    for i in range(25):
        r = on_auth_failed("10.0.0.99", i * 0.3)
        if "ALERTE" in r or "REFUSE" in r:
            print(f"essai {i+1:>2}", r)
            if "REFUSE" in r: break

def run_mqtt(host):
    import paho.mqtt.client as mqtt

    def on_connect(c, u, flags, rc, props=None):
        print(f"[detecteur] connecte a {host}:1883, ecoute {TOPIC_IN}", flush=True)
        c.subscribe([(TOPIC_IN, 0), (TOPIC_UNLOCK, 0), (TOPIC_DETECTION, 0)])   # re-abonnement apres reconnexion

    def on_message(c, u, msg):
        if msg.topic == TOPIC_DETECTION:                 # bouton de securite du dashboard
            try:
                armed[0] = bool(json.loads(msg.payload)["armed"])
            except (ValueError, KeyError, TypeError):
                return
            print(f"[detecteur] detection {'ARMEE' if armed[0] else 'DESARMEE'}", flush=True)
            return
        if msg.topic == TOPIC_UNLOCK:                    # deblocage manuel depuis la page admin
            try:
                ip = str(json.loads(msg.payload)["ip"])
            except (ValueError, KeyError, TypeError):
                return
            blocked.discard(ip)
            events[ip].clear()
            events_long[ip].clear()
            print(f"[detecteur] deblocage manuel de {ip}", flush=True)
            return
        try:
            d = json.loads(msg.payload)
            ip = str(d["ip"])
        except (ValueError, KeyError, TypeError):
            print(f"[detecteur] message ignore (JSON invalide) : {msg.payload!r}", flush=True)
            return
        now = float(d.get("ts", time.time()))
        r = evaluate(ip, now)
        stamp = time.strftime("%H:%M:%S", time.localtime(now))
        print(f"{stamp} {ip:<15} {d.get('user', '?'):<8} {describe(r)}", flush=True)
        if r["status"] == "ALERT":
            alert = {"type": "SW3", "ip": ip, "user": d.get("user"),
                     "p": round(r["p"], 3) if r.get("p") is not None else None,
                     "layer": r.get("layer"),
                     "ts": now, "locked_until": r["locked_until"], "detail": describe(r)}
            c.publish(TOPIC_ALERT, json.dumps(alert), qos=1, retain=False)

    try:
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)   # paho-mqtt >= 2.0
    except AttributeError:
        c = mqtt.Client()                                    # paho-mqtt 1.x
    c.on_connect = on_connect
    c.on_message = on_message
    try:
        c.connect(host, 1883)
    except (ConnectionRefusedError, OSError) as e:
        sys.exit(f"[detecteur] impossible de joindre le broker MQTT {host}:1883 ({e})\n"
                 f'  -> lance d\'abord Mosquitto : & "C:\\Program Files\\Mosquitto\\mosquitto.exe" -v')
    try:
        c.loop_forever()
    except KeyboardInterrupt:
        print("\n[detecteur] arrete")

if __name__ == "__main__":
    if "--sim" in sys.argv:
        simulate()
    else:
        host = sys.argv[sys.argv.index("--host") + 1] if "--host" in sys.argv else "localhost"
        run_mqtt(host)
