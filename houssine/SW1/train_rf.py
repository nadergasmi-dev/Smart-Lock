#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SW1 - Entrainement du Random Forest sur le trafic etiquete.

Entree  : un CSV produit par collect_features.py (ou make_sample_dataset.py),
          colonnes features + 'label' (normal / flood).
Sortie  : un modele serialise (rf_sw1.joblib) reutilisable par la detection
          temps reel (detect_block.py), + un rapport d'evaluation.

Usage :
  python train_rf.py --data dataset_sw1.csv --out rf_sw1.joblib

Dependances : scikit-learn, pandas, numpy, joblib
  pip install scikit-learn pandas joblib
"""

import argparse
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import cross_val_score, train_test_split

# ordre des features attendu a l'entrainement ET a la detection
FEATURES = [
    "connexions_par_s_moy", "connexions_par_s_max",
    "paquets_par_s_moy", "paquets_par_s_max", "paquets_par_s_std",
]
LABEL = "label"


def load(data_path):
    df = pd.read_csv(data_path)
    missing = [c for c in FEATURES + [LABEL] if c not in df.columns]
    if missing:
        sys.exit("Colonnes manquantes dans %s : %s" % (data_path, missing))
    df = df.dropna(subset=FEATURES + [LABEL])
    if df[LABEL].nunique() < 2:
        sys.exit("Le dataset doit contenir les DEUX classes (normal ET flood). "
                 "Faites une capture 'normal' et une 'flood'.")
    return df


def main():
    ap = argparse.ArgumentParser(description="SW1 - entrainement Random Forest")
    ap.add_argument("--data", required=True, help="CSV etiquete d'entree")
    ap.add_argument("--out", default="rf_sw1.joblib", help="Modele de sortie")
    ap.add_argument("--test-size", type=float, default=0.25, help="Part de test")
    ap.add_argument("--trees", type=int, default=200, help="n_estimators")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    df = load(args.data)
    X = df[FEATURES].values
    y = (df[LABEL] == "flood").astype(int).values   # 1 = flood, 0 = normal

    n_flood = int(y.sum())
    print("[train] %d lignes | normal=%d flood=%d"
          % (len(df), len(df) - n_flood, n_flood))

    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=args.test_size, random_state=args.seed, stratify=y)

    clf = RandomForestClassifier(
        n_estimators=args.trees, random_state=args.seed,
        class_weight="balanced", n_jobs=-1)
    clf.fit(X_tr, y_tr)

    # --- evaluation sur le set de test ---
    y_pred = clf.predict(X_te)
    print("\n=== Rapport de classification (test) ===")
    print(classification_report(y_te, y_pred, target_names=["normal", "flood"], digits=3))
    print("Matrice de confusion [ligne=vrai, col=predit] (normal, flood) :")
    print(confusion_matrix(y_te, y_pred))

    # --- validation croisee (robustesse) ---
    cv = cross_val_score(clf, X, y, cv=5, scoring="f1")
    print("\nF1 en validation croisee (5 folds) : %.3f +/- %.3f" % (cv.mean(), cv.std()))

    # --- importance des features ---
    print("\nImportance des features :")
    for name, imp in sorted(zip(FEATURES, clf.feature_importances_),
                            key=lambda t: -t[1]):
        print("  %-24s %.3f" % (name, imp))

    # --- sauvegarde : modele + ordre des features (indispensable pour la detection) ---
    joblib.dump({"model": clf, "features": FEATURES}, args.out)
    print("\n[train] Modele sauvegarde -> %s" % args.out)
    print("[train] A reutiliser tel quel dans detect_block.py (meme ordre de features).")


if __name__ == "__main__":
    main()
