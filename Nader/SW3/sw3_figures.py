"""SW3 - Figures du rapport. Regenere les donnees de sw3_train.py (meme graine) et trace :
  fig1_confusion.png  : matrice de confusion du modele sauvegarde
  fig2_features.png   : nuage n_fail x regularite (cv) + histogramme des cadences -> humain vs script
  fig3_seuil.png      : faux positifs / faux negatifs selon le seuil -> justifie le seuil 0,80

  python sw3_figures.py
Les .png sont ecrits a cote du script. matplotlib et le modele sw3_model.joblib sont requis."""
import os, numpy as np, joblib
import matplotlib
matplotlib.use("Agg")                  # pas de fenetre : on enregistre des fichiers
import matplotlib.pyplot as plt
from sklearn.metrics import confusion_matrix
from sw3_features import features, WINDOW

HERE = os.path.dirname(os.path.abspath(__file__))
THRESHOLD = 0.80
BLUE, ORANGE = "#2a6fdb", "#e08a1e"

# ---- memes donnees que sw3_train.py (meme graine 42, memes lois) --------------------------------
rng = np.random.default_rng(42)

def window_normal():
    n = rng.integers(0, 4) if rng.random() < 0.8 else rng.integers(4, 9)
    return features(np.sort(rng.uniform(0, WINDOW, n)))

def window_attack():
    kind = rng.choice(["fast", "regular", "lowslow"])
    if kind == "fast":
        n, step, jit = rng.integers(15, 200), rng.uniform(0.05, 0.4), 0.3
    elif kind == "regular":
        n, step, jit = rng.integers(8, 40), rng.uniform(0.5, 2.0), 0.05
    else:
        n, step, jit = rng.integers(5, 12), rng.uniform(2.0, 4.0), 0.15
    ts = np.cumsum(np.abs(step * (1 + rng.normal(0, jit, n))))
    return features(ts[ts < WINDOW])

N = 3000
X = np.array([window_normal() for _ in range(N)] + [window_attack() for _ in range(N)])
y = np.array([0] * N + [1] * N)
# colonnes de features : 0=n_fail 1=rate 2=mean_interval 3=cv 4=burst
n_fail, mean_interval, cv = X[:, 0], X[:, 2], X[:, 3]
normal, attack = y == 0, y == 1

model = joblib.load(os.path.join(HERE, "sw3_model.joblib"))
proba = model.predict_proba(X)[:, 1]

def save(fig, name):
    path = os.path.join(HERE, name)
    fig.savefig(path, dpi=130, bbox_inches="tight")
    plt.close(fig)
    print("ecrit :", name)

# ---- fig1 : matrice de confusion -----------------------------------------------------------------
cm = confusion_matrix(y, proba >= THRESHOLD)
fig, ax = plt.subplots(figsize=(4.2, 3.8))
ax.imshow(cm, cmap="Blues")
ax.set_xticks([0, 1], ["normal", "brute-force"]); ax.set_yticks([0, 1], ["normal", "brute-force"])
ax.set_xlabel("prediction"); ax.set_ylabel("verite")
ax.set_title(f"Matrice de confusion (seuil {THRESHOLD})")
for i in range(2):
    for j in range(2):
        ax.text(j, i, str(cm[i, j]), ha="center", va="center",
                color="white" if cm[i, j] > cm.max() / 2 else "black", fontsize=14)
save(fig, "fig1_confusion.png")

# ---- fig2 : ce qui separe humain et script -------------------------------------------------------
fig, (a1, a2) = plt.subplots(1, 2, figsize=(10, 4))
a1.scatter(n_fail[normal], cv[normal], s=10, alpha=.3, color=BLUE, label="normal (humain)")
a1.scatter(n_fail[attack], cv[attack], s=10, alpha=.3, color=ORANGE, label="brute-force (script)")
a1.set_xscale("log"); a1.set_xlabel("nombre d'echecs dans la fenetre (n_fail)")
a1.set_ylabel("irregularite (cv = ecart-type / moyenne)")
a1.set_title("Rafale + regularite"); a1.legend()

m = mean_interval > 0                   # mean_interval = 0 quand il y a moins de 2 echecs
a2.hist(mean_interval[normal & m], bins=40, alpha=.6, color=BLUE, label="normal")
a2.hist(mean_interval[attack & m], bins=40, alpha=.6, color=ORANGE, label="brute-force")
a2.set_xlabel("intervalle moyen entre echecs (s)"); a2.set_ylabel("nombre de fenetres")
a2.set_title("Cadence"); a2.legend()
save(fig, "fig2_features.png")

# ---- fig3 : choix du seuil -----------------------------------------------------------------------
seuils = np.linspace(0.05, 0.95, 91)
fp = [int(np.sum((proba >= s) & normal)) for s in seuils]   # humains bloques a tort
fn = [int(np.sum((proba < s) & attack)) for s in seuils]    # attaques manquees
fig, ax = plt.subplots(figsize=(7, 4))
ax.plot(seuils, fp, color=BLUE, label="faux positifs (humain bloque)")
ax.plot(seuils, fn, color=ORANGE, label="faux negatifs (attaque manquee)")
ax.axvline(THRESHOLD, color="#555", ls="--", label=f"seuil retenu = {THRESHOLD}")
ax.set_xlabel("seuil de probabilite"); ax.set_ylabel(f"nombre de fenetres (sur {N} de chaque)")
ax.set_title("Reglage du seuil : compromis faux positifs / faux negatifs"); ax.legend()
save(fig, "fig3_seuil.png")

# ---- recap chiffre ------------------------------------------------------------------------------
i = int(np.argmin(np.abs(seuils - THRESHOLD)))
print(f"\nAu seuil {THRESHOLD} (sur {N} normales + {N} attaques) :"
      f"\n  faux positifs (humain bloque) : {fp[i]}"
      f"\n  faux negatifs (attaque manquee) : {fn[i]}"
      f"\n  exactitude : {(1 - (fp[i] + fn[i]) / (2 * N)) * 100:.1f} %")
