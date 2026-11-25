"""SW3 - Entrainement du detecteur de brute-force (Logistic Regression)."""
import numpy as np, joblib
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix

rng = np.random.default_rng(42)

from sw3_features import features, WINDOW

THRESHOLD = 0.80   # meme seuil que sw3_detector.py : on evalue le systeme reel, pas le 0,50 par defaut

def window_normal():
    if rng.random() < 0.8:
        n = rng.integers(0, 4)                      # 0 a 3 fautes de frappe
    else:
        n = rng.integers(4, 9)                      # utilisateur qui a oublie son mot de passe
    ts = np.sort(rng.uniform(0, WINDOW, n))
    return features(ts)

def window_attack():
    kind = rng.choice(["fast", "regular", "lowslow"])
    if kind == "fast":      # rafale rapide
        n, step, jit = rng.integers(15, 200), rng.uniform(0.05, 0.4), 0.3
    elif kind == "regular": # script cadence reguliere
        n, step, jit = rng.integers(8, 40), rng.uniform(0.5, 2.0), 0.05
    else:                   # lent mais regulier
        n, step, jit = rng.integers(5, 12), rng.uniform(2.0, 4.0), 0.15
    gaps = step * (1 + rng.normal(0, jit, n))
    ts = np.cumsum(np.abs(gaps))
    ts = ts[ts < WINDOW]
    return features(ts)

N = 3000
X = np.array([window_normal() for _ in range(N)] + [window_attack() for _ in range(N)])
y = np.array([0] * N + [1] * N)
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.25, stratify=y, random_state=0)

model = make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000))
model.fit(Xtr, ytr)
pred = (model.predict_proba(Xte)[:, 1] >= THRESHOLD).astype(int)   # decision du detecteur reel
print(f"Evaluation au seuil operationnel {THRESHOLD} (celui de sw3_detector.py)")
print(confusion_matrix(yte, pred))
print(classification_report(yte, pred, target_names=["normal", "brute-force"], digits=3))
joblib.dump(model, "sw3_model.joblib")
print("modele sauvegarde : sw3_model.joblib")
