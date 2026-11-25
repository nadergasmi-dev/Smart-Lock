#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SW1 - Generateur de dataset de TEST (synthetique).

Sert UNIQUEMENT a valider le pipeline (train_rf.py) avant d'avoir les vraies
captures du banc. Les valeurs sont plausibles mais inventees : pour le rendu
final, remplacer par le vrai dataset_sw1.csv produit par collect_features.py.

Usage :
  python make_sample_dataset.py --out dataset_sample.csv --n 400
"""

import argparse
import csv
import random


def gen_rows(n, label, rng):
    rows = []
    for _ in range(n):
        if label == "normal":
            # trafic calme : peu de connexions, peu de paquets
            conn_moy = rng.uniform(0, 3)
            conn_max = conn_moy + rng.uniform(0, 2)
            pkt_moy = rng.uniform(5, 40)
            pkt_max = pkt_moy + rng.uniform(0, 20)
            pkt_std = rng.uniform(0, 8)
        else:  # flood
            # pic anormal : beaucoup de connexions et de paquets
            conn_moy = rng.uniform(80, 400)
            conn_max = conn_moy + rng.uniform(0, 150)
            pkt_moy = rng.uniform(300, 2000)
            pkt_max = pkt_moy + rng.uniform(0, 800)
            pkt_std = rng.uniform(20, 300)
        rows.append([
            round(rng.uniform(1.7e9, 1.8e9), 2), 5,
            round(conn_moy, 3), round(conn_max, 3),
            round(pkt_moy, 3), round(pkt_max, 3), round(pkt_std, 3),
            label,
        ])
    return rows


def main():
    ap = argparse.ArgumentParser(description="Genere un dataset SW1 synthetique de test")
    ap.add_argument("--out", default="dataset_sample.csv")
    ap.add_argument("--n", type=int, default=400, help="nb de lignes par classe")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    header = ["timestamp", "fenetre_s",
              "connexions_par_s_moy", "connexions_par_s_max",
              "paquets_par_s_moy", "paquets_par_s_max", "paquets_par_s_std",
              "label"]
    rows = gen_rows(args.n, "normal", rng) + gen_rows(args.n, "flood", rng)
    rng.shuffle(rows)

    with open(args.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    print("[sample] %d lignes (%d normal + %d flood) -> %s"
          % (len(rows), args.n, args.n, args.out))
    print("[sample] ATTENTION : donnees synthetiques, pour tester le pipeline seulement.")


if __name__ == "__main__":
    main()
