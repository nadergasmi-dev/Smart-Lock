#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SW1 - Detection temps reel + contre-mesure (tourne sur le Raspberry Pi).

Chaine complete de la contre-mesure SW1 :
  1) sniffe le trafic vers le broker (1883) et le web, PAR IP SOURCE ;
  2) calcule les memes features que collect_features.py, sur une fenetre
     glissante, pour CHAQUE IP source ;
  3) classe chaque IP avec le Random Forest (rf_sw1.joblib) ;
  4) si une IP est classee 'flood' (proba >= seuil) -> blocage iptables
     + alerte (journal local, et MQTT vers le dashboard si dispo).

Mesure de validation (demandee par l'etude technique) : la LATENCE DE DETECTION
(temps entre le debut d'activite d'une IP et son blocage) est calculee et
publiee dans l'alerte (champ "latence_s"). Le TAUX DE FAUX POSITIFS, lui, se
lit sur la matrice de confusion de train_rf.py (classe 'normal').

Le deblocage manuel (bouton "retablir l'adresse" du dashboard) :
  - en ligne de commande :     sudo python3 detect_block.py --unblock 192.168.1.77
  - ou par MQTT (topic smartlock/admin/unlock, publie par le dashboard) si --mqtt est active.

Pourquoi par IP source ? Pour bloquer le bon attaquant sans couper le trafic
legitime : chaque IP a son propre vecteur de features ; seule celle qui a le
pic anormal est classee 'flood'.

Exemples :
  # Detection reelle sur le Pi (blocage iptables actif)
  sudo python3 detect_block.py --model rf_sw1.joblib --iface wlan0

  # Test sans toucher au pare-feu (affiche seulement les décisions)
  sudo python3 detect_block.py --model rf_sw1.joblib --iface wlan0 --dry-run

  # Avec alertes + deblocage via MQTT
  sudo python3 detect_block.py --model rf_sw1.joblib --iface wlan0 --mqtt <IP_BROKER>

Dependances : scapy (sniff, root). joblib + scikit-learn (modele).
              paho-mqtt OPTIONNEL (alertes/deblocage dashboard).
"""

import argparse
import json
import subprocess
import sys
import time
from collections import defaultdict, deque

import joblib

# ---- import scapy seulement quand on sniffe (pour que --unblock marche sans root/scapy)
def _load_scapy():
    from scapy.all import sniff, TCP, IP  # noqa
    return sniff, TCP, IP


# =========================================================================
#  Etat partage
# =========================================================================
class Detector:
    def __init__(self, model_bundle, ports, window, threshold, whitelist,
                 activity_floor=50):
        self.model = model_bundle["model"]
        self.features = model_bundle["features"]   # ordre fige a l'entrainement
        self.ports = set(ports)
        self.window = window
        self.threshold = threshold
        self.whitelist = set(whitelist)
        self.activity_floor = activity_floor       # paquets/s qui marquent un debut d'activite
        # par IP : historique des (paquets, syn) par seconde
        self.pkt_hist = defaultdict(lambda: deque(maxlen=window))
        self.syn_hist = defaultdict(lambda: deque(maxlen=window))
        # compteurs de la seconde en cours, par IP
        self._pkt = defaultdict(int)
        self._syn = defaultdict(int)
        self.blocked = set()
        # instant ou chaque IP a commence a etre active (pour la latence de detection)
        self.first_active = {}

    # ---- comptage d'un paquet ----
    def consider(self, pkt, IP, TCP):
        if IP not in pkt or TCP not in pkt:
            return
        tcp = pkt[TCP]
        if tcp.dport not in self.ports:
            return
        src = pkt[IP].src
        self._pkt[src] += 1
        if tcp.flags & 0x02 and not (tcp.flags & 0x10):   # SYN seul
            self._syn[src] += 1

    # ---- fin de seconde : bascule les compteurs dans les historiques ----
    def tick(self):
        now = time.time()
        seen = set(self._pkt) | set(self.pkt_hist)
        for ip in seen:
            pkts = self._pkt.get(ip, 0)
            # marque l'instant ou l'IP devient active (1er depassement du plancher)
            if pkts >= self.activity_floor and ip not in self.first_active:
                self.first_active[ip] = now
            self.pkt_hist[ip].append(pkts)
            self.syn_hist[ip].append(self._syn.get(ip, 0))
        self._pkt.clear()
        self._syn.clear()

    # ---- construit le vecteur de features d'une IP (meme ordre qu'a l'entrainement) ----
    def _vector(self, ip):
        import statistics
        pk = list(self.pkt_hist[ip])
        sy = list(self.syn_hist[ip])
        vals = {
            "connexions_par_s_moy": statistics.mean(sy),
            "connexions_par_s_max": max(sy),
            "paquets_par_s_moy": statistics.mean(pk),
            "paquets_par_s_max": max(pk),
            "paquets_par_s_std": statistics.pstdev(pk),
        }
        return [vals[f] for f in self.features]

    # ---- classe chaque IP et renvoie la liste des IP a bloquer ----
    def evaluate(self):
        to_block = []
        for ip, hist in list(self.pkt_hist.items()):
            if len(hist) < self.window:
                continue
            if ip in self.whitelist or ip in self.blocked:
                continue
            X = [self._vector(ip)]
            # proba de la classe 'flood' (=1)
            proba = float(self.model.predict_proba(X)[0][1])
            if proba >= self.threshold:
                to_block.append((ip, proba))
        return to_block


# =========================================================================
#  Contre-mesure iptables
# =========================================================================
def iptables_block(ip, dry_run):
    cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
    if dry_run:
        print("  [dry-run] %s" % " ".join(cmd))
        return True
    try:
        subprocess.run(cmd, check=True)
        return True
    except Exception as e:
        print("  [erreur iptables] %s" % e, file=sys.stderr)
        return False


def iptables_unblock(ip, dry_run):
    cmd = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
    if dry_run:
        print("  [dry-run] %s" % " ".join(cmd))
        return True
    try:
        subprocess.run(cmd, check=True)
        return True
    except Exception as e:
        print("  [erreur iptables] %s" % e, file=sys.stderr)
        return False


# =========================================================================
#  Alerte MQTT (optionnelle)
# =========================================================================
# Topics alignes sur le dashboard SmartLock (bandeau d'alerte + bouton "Debloquer") :
#   - alertes   -> smartlock/alerts         (le serveur bloque l'IP et l'affiche)
#   - deblocage -> smartlock/admin/unlock   (publie par le bouton "Debloquer")
# Le JSON d'alerte utilise le champ "p" (proba) et "ts" attendus par le dashboard ;
# "type" et "latence_s" sont des extras, ignores par le serveur mais utiles au journal.
TOPIC_ALERT = "smartlock/alerts"
TOPIC_UNLOCK = "smartlock/admin/unlock"
TOPIC_ARM = "smartlock/admin/sw1"        # arme/desarme la detection SW1 depuis le dashboard (ON/OFF)


class Alerter:
    """Publie les alertes vers le dashboard et ecoute les demandes de deblocage."""
    def __init__(self, broker, on_unblock, on_arm=None):
        self.client = None
        if not broker:
            return
        try:
            import paho.mqtt.client as mqtt
        except ImportError:
            print("[mqtt] paho-mqtt absent : alertes MQTT desactivees.", file=sys.stderr)
            return
        # paho-mqtt >= 2.0 exige la version d'API ; paho 1.x ne la connait pas.
        try:
            self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
        except AttributeError:
            self.client = mqtt.Client()
        self._on_unblock = on_unblock

        def _on_msg(cli, userdata, msg):
            if msg.topic == TOPIC_ARM:                 # bouton SW1 du dashboard (ON/OFF)
                try:
                    v = bool(json.loads(msg.payload)["armed"])
                except (ValueError, KeyError, TypeError):
                    return
                if on_arm:
                    on_arm(v)
                return
            # sinon : deblocage manuel, JSON {"ip": "..."} sur smartlock/admin/unlock
            try:
                ip = str(json.loads(msg.payload)["ip"]).strip()
            except (ValueError, KeyError, TypeError):
                return
            if ip:
                on_unblock(ip)

        self.client.on_message = _on_msg
        self.client.connect(broker, 1883, 60)
        self.client.subscribe([(TOPIC_UNLOCK, 0), (TOPIC_ARM, 0)])
        self.client.loop_start()
        print("[mqtt] connecte a %s (alertes '%s', deblocage '%s', ON/OFF '%s')"
              % (broker, TOPIC_ALERT, TOPIC_UNLOCK, TOPIC_ARM))

    def alert(self, ip, proba, latency):
        if self.client:
            lat = ("%.2f" % latency) if latency is not None else "null"
            self.client.publish(
                TOPIC_ALERT,
                '{"type":"SW1_flood","ip":"%s","p":%.3f,"latence_s":%s,"ts":%.3f}'
                % (ip, proba, lat, time.time()))


# =========================================================================
#  Boucle principale
# =========================================================================
def run_detection(args):
    bundle = joblib.load(args.model)
    ports = [int(x) for x in args.ports.split(",") if x.strip()]
    det = Detector(bundle, ports, args.window, args.threshold,
                   whitelist=[w for w in args.whitelist.split(",") if w],
                   activity_floor=args.activity_floor)

    def do_unblock(ip):
        if ip in det.blocked:
            if iptables_unblock(ip, args.dry_run):
                det.blocked.discard(ip)
                print("[unblock] %s retabli." % ip)
        else:
            print("[unblock] %s n'etait pas bloque." % ip)

    armed = [True]                         # etat initial ; corrige aussitot par le topic retenu smartlock/admin/sw1
    def set_armed(v):
        armed[0] = v
        print("[detect] detection SW1 %s depuis le dashboard" % ("ARMEE" if v else "DESARMEE"), flush=True)

    alerter = Alerter(args.mqtt, do_unblock, on_arm=set_armed)
    sniff, TCP, IP = _load_scapy()

    print("[detect] modele=%s ports=%s fenetre=%ds seuil=%.2f dry_run=%s"
          % (args.model, ports, args.window, args.threshold, args.dry_run))
    print("[detect] whitelist=%s" % (det.whitelist or "(vide)"))

    try:
        while True:
            sniff(iface=args.iface, timeout=1, store=False,
                  prn=lambda p: det.consider(p, IP, TCP))
            det.tick()
            for ip, proba in det.evaluate():
                # latence de detection = instant du blocage - 1er instant d'activite de l'IP
                t0 = det.first_active.get(ip)
                latency = (time.time() - t0) if t0 else None
                lat_txt = ("%.2fs" % latency) if latency is not None else "n/a"
                if not armed[0]:            # detection SW1 OFF : on observe mais on ne bloque pas
                    print("[OBSERVE] flood depuis %s (proba=%.3f) -- detection SW1 OFF, aucun blocage"
                          % (ip, proba))
                    continue
                print("[ALERTE] flood depuis %s (proba=%.3f, latence~%s) -> blocage"
                      % (ip, proba, lat_txt))
                if iptables_block(ip, args.dry_run):
                    det.blocked.add(ip)
                    alerter.alert(ip, proba, latency)
    except KeyboardInterrupt:
        print("\n[detect] Arret.")


def main():
    ap = argparse.ArgumentParser(description="SW1 - detection temps reel + blocage IP")
    ap.add_argument("--model", default="rf_sw1.joblib", help="Modele Random Forest")
    ap.add_argument("--iface", default=None, help="Interface a ecouter (ex. wlan0)")
    ap.add_argument("--ports", default="8000", help="Ports surveilles (serveur web ; SW1 = flood/DoS web, MQTT=1883 releve de SW2)")
    ap.add_argument("--window", type=int, default=5, help="Fenetre glissante (s)")
    ap.add_argument("--threshold", type=float, default=0.80,
                    help="Seuil de proba 'flood' pour bloquer (defaut 0.80)")
    ap.add_argument("--whitelist", default="", help="IP a ne jamais bloquer (virgules)")
    ap.add_argument("--activity-floor", type=int, default=50, dest="activity_floor",
                    help="paquets/s marquant le debut d'activite d'une IP (mesure de latence)")
    ap.add_argument("--mqtt", default="", help="IP du broker pour alertes/deblocage (optionnel)")
    ap.add_argument("--dry-run", action="store_true", dest="dry_run",
                    help="N'applique pas iptables, affiche seulement")
    ap.add_argument("--unblock", default="", help="Debloque cette IP puis quitte")
    args = ap.parse_args()

    # Mode utilitaire : deblocage manuel (ce que declenche le bouton dashboard)
    if args.unblock:
        ok = iptables_unblock(args.unblock, args.dry_run)
        print("[unblock] %s : %s" % (args.unblock, "ok" if ok else "echec"))
        return

    run_detection(args)


if __name__ == "__main__":
    main()
