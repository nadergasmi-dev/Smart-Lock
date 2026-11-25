# SW1 — Flood de connexions (DoS) : attaque + collecte de données

**Référentiels** : CWE-400 (Uncontrolled Resource Consumption) · OWASP IoT 2018 I2 · précédents DoS Mosquitto CVE-2017-7654, CVE-2023-0809.

Première brique de ma part (SW1). Scripts :

| Script | Où l'exécuter | Rôle |
|---|---|---|
| `attack_flood.py` | **PC1** (attaquant) | Ouvre des connexions en rafale vers le broker MQTT (1883) et/ou le serveur web → déni de service |
| `collect_features.py` | **Raspberry Pi** (cible) | Sniffe le trafic, calcule les features par fenêtre glissante, écrit un **CSV étiqueté** `normal`/`flood` |
| `make_sample_dataset.py` | n'importe où | Génère un CSV **synthétique** pour tester le pipeline avant d'avoir les vraies captures |
| `train_rf.py` | n'importe où (poste d'analyse) | Entraîne le **Random Forest** sur le CSV étiqueté, évalue, sauvegarde `rf_sw1.joblib` |
| `detect_block.py` | **Raspberry Pi** (cible) | Détection temps réel **par IP source** + **blocage iptables** + alerte dashboard (MQTT) + déblocage manuel |

> ⚠️ **Banc de test isolé uniquement, sur vos propres cartes.** Ne jamais lancer ces scripts contre un réseau ou une machine tiers.

---

## Prérequis

- **PC1** : Python 3 (aucune dépendance, stdlib uniquement).
- **Pi** : Python 3 + `scapy` et droits root pour sniffer :
  ```bash
  sudo pip3 install scapy
  ```

---

## 1. Lancer l'attaque (depuis PC1)

Remplacer `<IP_DU_PI>` par l'IP réelle du Pi sur le réseau de test.

```bash
# Flood du broker MQTT (port 1883), 200 threads, 20 s
python attack_flood.py --target <IP_DU_PI> --mode mqtt --threads 200 --duration 20

# Flood du serveur web (adapter --port au vrai port : 80 ou 5000)
python attack_flood.py --target <IP_DU_PI> --mode web --port 5000 --threads 150 --duration 20

# Les deux cibles en même temps
python attack_flood.py --target <IP_DU_PI> --mode both --duration 20

# Montée progressive de 10 à 300 threads (dataset plus riche)
python attack_flood.py --target <IP_DU_PI> --mode mqtt --ramp 10:300 --duration 30
```

En fin de run, le script affiche le nombre de connexions ouvertes et le débit (~conn/s).

**Vérifier que l'attaque marche** : pendant le flood, essayer une ouverture à distance légitime depuis le dashboard → elle doit traîner ou échouer (service saturé).

---

## 2. Construire le dataset étiqueté (sur le Pi)

Le Random Forest a besoin de **deux classes**. On fait donc **deux captures** qui écrivent dans le **même CSV** (`dataset_sw1.csv`).

**Étape A — trafic NORMAL** (pas d'attaque en cours ; faire vivre la serrure : passages de carte, ouverture à distance) :
```bash
sudo python3 collect_features.py --label normal --iface wlan0 --seconds 120
```

**Étape B — trafic FLOOD** (lancer en parallèle `attack_flood.py` depuis PC1) :
```bash
sudo python3 collect_features.py --label flood --iface wlan0 --seconds 120
```

> Adapter `--iface` à l'interface réelle du Pi (`wlan0`, `eth0`…). Lister avec `ip link`.

### Features produites (une ligne par fenêtre)
`timestamp, fenetre_s, connexions_par_s_moy, connexions_par_s_max, paquets_par_s_moy, paquets_par_s_max, paquets_par_s_std, label`

- **connexions/s** = paquets TCP SYN vers nos ports (nouvelles connexions).
- **paquets/s** = tous les paquets TCP vers nos ports.
- agrégées (moyenne / max / écart-type) sur une **fenêtre glissante** de `--window` secondes (défaut 5 s).

### Options utiles
| Option | Défaut | Rôle |
|---|---|---|
| `--ports` | `1883,80,5000` | ports surveillés (broker + web) |
| `--window` | `5` | taille de la fenêtre glissante (s) |
| `--seconds` | `120` | durée de la capture |
| `--out` | `dataset_sw1.csv` | fichier CSV (mode append) |

Faire plusieurs passes normal/flood pour équilibrer et étoffer le dataset.

---

## 3. Entraîner le Random Forest

Prérequis : `pip install scikit-learn pandas joblib`.

**Tester le pipeline d'abord** (sans attendre les vraies captures), avec un dataset synthétique :
```bash
python make_sample_dataset.py --out dataset_sample.csv --n 400
python train_rf.py --data dataset_sample.csv --out rf_sw1.joblib
```
> ⚠️ Les données synthétiques sont nettement séparées → le score sera ~parfait. C'est normal : ça valide seulement que la chaîne fonctionne. **Les vraies captures seront plus bruitées** (et c'est tant mieux pour un rendu crédible).

**Entraînement réel**, sur le dataset du banc (`dataset_sw1.csv` produit à l'étape 2) :
```bash
python train_rf.py --data dataset_sw1.csv --out rf_sw1.joblib
```

Le script affiche : rapport de classification (précision/rappel/F1), matrice de confusion, F1 en **validation croisée 5 folds**, et l'**importance des features**. Il sauvegarde `rf_sw1.joblib` qui contient le modèle **et l'ordre des features** — à réutiliser tel quel dans la détection temps réel.

Options : `--trees` (nb d'arbres, défaut 200), `--test-size` (défaut 0.25), `--seed`.

## 4. Détection temps réel + contre-mesure (sur le Pi)

`detect_block.py` ferme la boucle SW1 : il refait le même calcul de features que `collect_features.py`, mais **par IP source**, classe chaque IP avec `rf_sw1.joblib`, et **bloque via iptables** celle qui dépasse le seuil de probabilité `flood`. Classer par IP source est ce qui permet de bloquer le bon attaquant **sans couper le trafic légitime**.

```bash
# Détection réelle (blocage iptables actif) — root requis
sudo python3 detect_block.py --model rf_sw1.joblib --iface wlan0

# Test sans toucher au pare-feu (affiche seulement les décisions)
sudo python3 detect_block.py --model rf_sw1.joblib --iface wlan0 --dry-run

# Avec alertes dashboard + déblocage par MQTT
sudo python3 detect_block.py --model rf_sw1.joblib --iface wlan0 --mqtt <IP_BROKER>
```

**Déblocage manuel** (le bouton « rétablir l'adresse » du dashboard) :
```bash
sudo python3 detect_block.py --unblock 192.168.1.77      # en ligne de commande
# ou, si --mqtt est actif : bouton « Débloquer » du dashboard -> topic smartlock/admin/unlock, JSON {"ip": "..."}
```

Options clés : `--threshold` (seuil proba, défaut 0.80), `--whitelist` (IP à ne jamais bloquer : Pi, passerelle, poste admin…), `--window` (doit être identique à l'entraînement), `--ports`, `--activity-floor` (paquets/s marquant le début d'activité d'une IP, pour la **latence de détection**).

Alertes MQTT publiées sur `smartlock/alerts` (JSON `{type, ip, p, latence_s, ts}`) : le dashboard bloque l'IP et l'affiche dans le bandeau rouge. La **latence de détection** et le **taux de faux positifs** (matrice de confusion de `train_rf.py`) sont les deux critères de validation de l'étude technique. `paho-mqtt` est optionnel : sans lui, la détection et le blocage marchent quand même, en local.

> ⚠️ Toujours mettre le Pi, la passerelle et le poste admin en `--whitelist` pour ne pas se bloquer soi-même.

## 5. Démo SW1 (boucle complète)

1. Trafic normal + `collect_features.py --label normal`, puis `attack_flood.py` + `collect_features.py --label flood` → `dataset_sw1.csv`.
2. `train_rf.py` → `rf_sw1.joblib`.
3. `detect_block.py` tourne sur le Pi ; lancer `attack_flood.py` depuis PC1 → l'IP de PC1 est **détectée et bloquée**, l'appli légitime repasse ; déblocage depuis le dashboard.

Détail complet dans [`../Plan_SW1_HW1.md`](../Plan_SW1_HW1.md).
