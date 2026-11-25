#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SW1 - Collecte et etiquetage des features reseau (tourne sur le Raspberry Pi).

Objectif : produire le jeu de donnees etiquete qui entrainera le Random Forest.
On sniffe le trafic a destination du broker MQTT (1883) et du serveur web,
on compte par SECONDE le nombre de paquets et le nombre de NOUVELLES connexions
(paquets TCP SYN), puis on agrege ces compteurs sur une FENETRE GLISSANTE de
quelques secondes. Chaque fenetre devient une ligne du CSV, avec une etiquette.

Workflow pour construire le dataset (a repeter) :
  1) Sur le Pi, lancer ce script en etiquette 'normal' PENDANT un fonctionnement
     nominal (passages de carte, ouverture a distance, trafic MQTT normal) :
        sudo python3 collect_features.py --label normal --iface wlan0 --seconds 120

  2) Relancer en etiquette 'flood' PENDANT que PC1 execute attack_flood.py :
        sudo python3 collect_features.py --label flood --iface wlan0 --seconds 120

Les deux runs ecrivent (en append) dans le meme CSV -> dataset pret pour le ML.

Features par fenetre :
  connexions_par_s_moy, connexions_par_s_max,
  paquets_par_s_moy, paquets_par_s_max, paquets_par_s_std
Colonnes finales : timestamp, fenetre_s, + features + label

Dependance : scapy  (sudo pip3 install scapy). Sniff = droits root requis.
"""

import argparse
import csv
import os
import statistics
import time
from collections import deque

try:
    from scapy.all import sniff, TCP, IP
except ImportError:
    raise SystemExit("scapy manquant : installez-le avec  sudo pip3 install scapy")


class SecondCounters:
    """Compte paquets et SYN (nouvelles connexions) pour la seconde en cours."""
    def __init__(self, ports):
        self.ports = set(ports)
        self.packets = 0
        self.syns = 0

    def consider(self, pkt):
        if IP not in pkt or TCP not in pkt:
            return
        tcp = pkt[TCP]
        # on ne compte que le trafic A DESTINATION de nos services
        if tcp.dport not in self.ports:
            return
        self.packets += 1
        # flag SYN seul (0x02) = ouverture d'une nouvelle connexion
        if tcp.flags & 0x02 and not (tcp.flags & 0x10):
            self.syns += 1

    def snapshot_and_reset(self):
        p, s = self.packets, self.syns
        self.packets = self.syns = 0
        return p, s


def main():
    ap = argparse.ArgumentParser(description="SW1 - collecte features reseau etiquetees")
    ap.add_argument("--label", required=True, choices=["normal", "flood"],
                    help="Etiquette de ce run")
    ap.add_argument("--iface", default=None, help="Interface a ecouter (ex. wlan0)")
    ap.add_argument("--ports", default="1883,80,5000",
                    help="Ports surveilles (broker + web), separes par des virgules")
    ap.add_argument("--window", type=int, default=5, help="Taille de la fenetre glissante (s)")
    ap.add_argument("--seconds", type=int, default=120, help="Duree totale de la capture (s)")
    ap.add_argument("--out", default="dataset_sw1.csv", help="Fichier CSV de sortie (append)")
    args = ap.parse_args()

    ports = [int(x) for x in args.ports.split(",") if x.strip()]
    counters = SecondCounters(ports)

    # fenetres glissantes des compteurs par seconde
    pkt_hist = deque(maxlen=args.window)
    syn_hist = deque(maxlen=args.window)

    new_file = not os.path.exists(args.out)
    f = open(args.out, "a", newline="")
    writer = csv.writer(f)
    if new_file:
        writer.writerow([
            "timestamp", "fenetre_s",
            "connexions_par_s_moy", "connexions_par_s_max",
            "paquets_par_s_moy", "paquets_par_s_max", "paquets_par_s_std",
            "label",
        ])

    print("[collect] label=%s iface=%s ports=%s fenetre=%ds duree=%ds -> %s"
          % (args.label, args.iface, ports, args.window, args.seconds, args.out))

    t_end = time.time() + args.seconds
    rows = 0
    try:
        while time.time() < t_end:
            # sniffe pendant 1 seconde, en accumulant dans counters
            sniff(iface=args.iface, timeout=1, store=False, prn=counters.consider)
            pkts, syns = counters.snapshot_and_reset()
            pkt_hist.append(pkts)
            syn_hist.append(syns)

            # on n'ecrit une ligne que quand la fenetre est pleine
            if len(pkt_hist) == args.window:
                row = [
                    round(time.time(), 2), args.window,
                    round(statistics.mean(syn_hist), 3), max(syn_hist),
                    round(statistics.mean(pkt_hist), 3), max(pkt_hist),
                    round(statistics.pstdev(pkt_hist), 3),
                    args.label,
                ]
                writer.writerow(row)
                f.flush()
                rows += 1
                print("  conn/s moy=%.1f  paquets/s moy=%.1f  [%s]"
                      % (row[2], row[4], args.label))
    except KeyboardInterrupt:
        print("\n[collect] Interrompu.")
    finally:
        f.close()
    print("[collect] %d lignes ecrites dans %s" % (rows, args.out))


if __name__ == "__main__":
    main()
