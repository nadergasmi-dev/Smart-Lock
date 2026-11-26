# Rapport détaillé — SW1 (Flood de connexions / DoS)

**Projet SmartLock** · Sécurité des systèmes embarqués · Trinôme
**Ma tâche** : attaques **SW1** (logiciel) et **HW1** (physique). Ce rapport ne couvre que **SW1**, entièrement réalisé côté scripts.
**Date** : 17/11/2026

---

## 1. Rappel : qu'est-ce que SW1 ?

SW1 est l'une des 6 attaques du projet. C'est une attaque **logicielle**, lancée depuis **PC1** (le portable attaquant) via le **Wi-Fi**, contre le **Raspberry Pi** de la serrure.

| Élément | Détail |
|---|---|
| **Attaque** | Flood de connexions (déni de service) : ouvrir des milliers de connexions/seconde vers le **broker MQTT (port 1883)** et le **serveur web** du Pi, jusqu'à saturation. L'appli légitime ne peut plus envoyer d'ordres. |
| **Faiblesse visée** | Mosquitto et le serveur web acceptent les connexions sans limite ni filtrage. |
| **Référentiels** | **CWE-400** (Uncontrolled Resource Consumption) · **OWASP IoT 2018 : I2** · précédents DoS Mosquitto : **CVE-2017-7654**, **CVE-2023-0809**. |
| **Famille de détection** | **IA / Machine Learning** (le signal est statistique : volume, cadence). |
| **Modèle** | **Random Forest** supervisé (scikit-learn), appris sur des fenêtres de trafic étiquetées. |
| **Features** | `connexions/s` et `paquets/s` (agrégées sur une fenêtre glissante). |
| **Contre-mesure** | **Blocage de l'IP source** via `iptables`, avec **déblocage manuel** depuis le dashboard. |
| **Règle de conception appliquée** | Règle n°3 « Dans le doute, rester fermé » — l'IA alerte et bloque, elle **n'ouvre jamais** la porte. |

> Référence projet : `SmartLock.pdf` §4.1 et `SmartLock_Etude_Technique.pdf` §4.1. Plan complet dans [`../Plan_SW1_HW1.md`](../Plan_SW1_HW1.md).

---

## 2. La chaîne complète de SW1 (vue d'ensemble)

SW1 se joue en **5 maillons**, et j'ai produit un script (ou plus) pour chacun :

```
   [PC1 attaquant]                         [Raspberry Pi = cible + défense]
   ----------------                        ----------------------------------
                                           (a) Trafic NORMAL ──┐
   (1) attack_flood.py  ── Wi-Fi ─────▶    (b) Trafic FLOOD ───┤
        (le flood)                             collect_features.py
                                                    │  (sniff + features par fenêtre)
                                                    ▼
                                             dataset_sw1.csv  (trafic étiqueté normal/flood)
                                                    │
                                                    ▼
                                             train_rf.py ──▶ rf_sw1.joblib  (le modèle)
                                                    │
                                                    ▼
   (1) attack_flood.py  ── Wi-Fi ─────▶    detect_block.py
        (démo live)                            sniff → features PAR IP → Random Forest
                                               → iptables DROP de l'IP attaquante
                                               → alerte MQTT au dashboard
                                               → déblocage manuel possible
```

L'idée clé : on **mesure** le trafic (collect), on **apprend** à distinguer normal/flood (train), puis on **détecte et bloque en direct** (detect).

---

## 3. Les fichiers produits et leur rôle

Tout est dans le dossier **`SW1/`**. 5 scripts + 2 documents.

### 3.1 `attack_flood.py` — l'attaque (sur PC1)
- **Rôle** : ouvrir des connexions en rafale vers le broker MQTT (1883) et/ou le serveur web.
- **Où** : sur PC1 (l'attaquant).
- **Entrée** : l'IP du Pi et des options (mode, threads, durée).
- **Sortie** : à l'écran, le nombre de connexions ouvertes et le débit (~conn/s).
- **Options principales** :
  - `--target <IP>` : l'IP du Pi (**obligatoire**).
  - `--mode mqtt|web|both` : quelle cible frapper.
  - `--threads N` : nombre de connexions simultanées (mode constant).
  - `--ramp 10:300` : montée progressive de 10 à 300 threads sur la durée (utile pour générer un dataset varié).
  - `--duration S` : durée en secondes.
- **Dépendances** : aucune (bibliothèque standard Python uniquement). Tourne sur Windows comme sur Linux.
- **Sécurité** : affiche un rappel « réseau isolé / vos propres cartes ». Les connexions sont fermées proprement.

### 3.2 `collect_features.py` — la collecte de données (sur le Pi)
- **Rôle** : écouter le trafic réseau, compter **paquets/s** et **connexions/s** (= paquets TCP SYN) vers les ports surveillés, agréger sur une **fenêtre glissante**, et écrire un **CSV étiqueté**.
- **Où** : sur le Raspberry Pi (la cible), car c'est lui qui voit le trafic entrant.
- **Entrée** : l'étiquette du run (`normal` ou `flood`), l'interface réseau, les ports.
- **Sortie** : `dataset_sw1.csv` (mode *append* : on cumule les runs).
- **Pourquoi deux runs** : le Random Forest a besoin des **deux classes**. On capture une fois en `--label normal` (fonctionnement paisible) et une fois en `--label flood` (pendant que PC1 attaque).
- **Colonnes produites** : `timestamp, fenetre_s, connexions_par_s_moy, connexions_par_s_max, paquets_par_s_moy, paquets_par_s_max, paquets_par_s_std, label`.
- **Dépendances** : `scapy` + **droits root** (le sniff réseau nécessite les privilèges administrateur).
- **C'est un livrable obligatoire du projet** : « le trafic étiqueté du banc (pour SW1, SW3, HW3) ».

### 3.3 `make_sample_dataset.py` — dataset de test synthétique (n'importe où)
- **Rôle** : générer un `dataset_sample.csv` **artificiel** (valeurs plausibles) pour **tester le pipeline ML avant d'avoir le vrai matériel**.
- **Pourquoi** : permet de valider `train_rf.py` sur n'importe quel PC, sans Pi, sans scapy.
- **⚠️ Important** : ces données sont inventées et trop proprement séparées → le modèle obtient un score parfait. **Ce n'est pas un résultat de projet**, juste une validation de la chaîne. Le rendu final utilise le **vrai** `dataset_sw1.csv`.

### 3.4 `train_rf.py` — l'entraînement du Random Forest (n'importe où)
- **Rôle** : entraîner le modèle sur le CSV étiqueté, l'évaluer, et le sauvegarder.
- **Entrée** : `--data dataset_sw1.csv`.
- **Sortie** : `rf_sw1.joblib` (contient **le modèle ET l'ordre des features** — crucial pour que la détection présente les features dans le même ordre).
- **Ce qu'il affiche** :
  - rapport de classification (**précision, rappel, F1** par classe) ;
  - **matrice de confusion** (vrais/faux positifs et négatifs) ;
  - **F1 en validation croisée 5 folds** (mesure de robustesse) ;
  - **importance des features** (quelle mesure pèse le plus dans la décision).
- **Options** : `--trees` (nb d'arbres, défaut 200), `--test-size` (défaut 0.25), `--seed`.
- **Garde-fou** : refuse de s'entraîner si le CSV ne contient qu'une seule classe.
- **Dépendances** : `scikit-learn`, `pandas`, `numpy`, `joblib`.

### 3.5 `detect_block.py` — détection temps réel + contre-mesure (sur le Pi)
- **Rôle** : fermer la boucle. Il refait le même calcul de features que `collect_features.py`, **mais par IP source**, classe chaque IP avec `rf_sw1.joblib`, et **bloque l'IP attaquante via iptables**.
- **Pourquoi par IP source** : pour bloquer le **bon** attaquant sans couper les clients légitimes. Chaque IP a son propre vecteur de features ; seule celle au pic anormal est classée `flood`.
- **Contre-mesures** :
  - blocage : `iptables -I INPUT -s <IP> -j DROP` ;
  - **déblocage manuel** (bouton « rétablir l'adresse » du dashboard) : `--unblock <IP>` en CLI, ou via MQTT sur le topic `smartlock/admin/unlock` (JSON `{"ip": "..."}`, publié par le bouton « Débloquer » du dashboard) ;
  - **alerte** publiée sur `smartlock/alerts` (JSON `{type, ip, p, latence_s, ts}`) pour le bandeau rouge du dashboard.
- **Garde-fous** :
  - `--whitelist` : liste d'IP à **ne jamais bloquer** (Pi, passerelle, poste admin) — évite de se couper soi-même ;
  - `--dry-run` : affiche les décisions **sans toucher au pare-feu** (pour tester) ;
  - `--threshold` : seuil de probabilité `flood` (défaut 0.80).
- **Dépendances** : `scapy` + root (sniff), `joblib`+`scikit-learn` (modèle). `paho-mqtt` **optionnel** (sans lui, détection + blocage marchent quand même, mais sans alerte/déblocage MQTT).

### 3.6 `README.md` et ce `RAPPORT_SW1.md`
- `README.md` : mode d'emploi concis (commandes prêtes à copier).
- `RAPPORT_SW1.md` : ce document, l'explication détaillée.

---

## 4. Détail technique : features et modèle

**Les deux grandeurs mesurées**, chaque seconde, vers les ports surveillés (1883, web) :
- **paquets/s** : tous les paquets TCP → mesure le volume brut.
- **connexions/s** : les paquets **TCP SYN seuls** (flag SYN sans ACK) → une nouvelle connexion commence par un SYN. Un flood de connexions = beaucoup de SYN.

**La fenêtre glissante** (défaut 5 s) : on garde les 5 dernières valeurs par seconde et on en tire :
- moyenne des connexions/s, max des connexions/s ;
- moyenne des paquets/s, max des paquets/s, **écart-type** des paquets/s (un flood est souvent soutenu et régulier → signature statistique).

**Le modèle** : `RandomForestClassifier` (forêt d'arbres de décision). Choisi par le projet car :
- supervisé (on a des exemples étiquetés normal/flood) ;
- robuste, peu de réglages, donne une **probabilité** exploitable pour le seuil de blocage ;
- fournit l'**importance des features** (explicabilité, utile pour le rapport).

> ⚠️ **La fenêtre `--window` doit être identique** à l'entraînement et à la détection (défaut 5 s partout), sinon les features ne correspondent pas au modèle.

**Métriques de validation** (imposées par l'étude technique §3.4) :
- **Taux de faux positifs** sur trafic normal → se lit directement sur la **matrice de confusion** de `train_rf.py` (colonne `flood` pour les vraies lignes `normal`).
- **Latence de détection** = temps entre le début de l'attaque et l'alerte. `detect_block.py` la calcule par IP (instant du blocage − 1er instant où l'IP dépasse `--activity-floor`), l'affiche (`latence~X.XXs`) et la publie dans l'alerte MQTT (champ `latence_s`). La latence minimale est bornée par la taille de fenêtre (il faut `--window` secondes pour la remplir).
- Outils de référence cités par l'étude : `paho-mqtt`, `hping3`, `Wireshark` (attaque) — notre `attack_flood.py` en sockets bruts couvre le même vecteur CWE-400 sans dépendance ; `collect_features.py` joue le rôle de mesure (équivalent Wireshark) et produit le CSV.

---

## 5. Comment tester

Deux niveaux : **(A) sur ton PC**, tout de suite, sans matériel ; **(B) sur le vrai banc**, pour les vrais résultats et la démo.

### 5.A — Sur ton PC (Windows), sans le matériel

Ce qui est **entièrement testable sur PC** : le **pipeline Machine Learning** (générer un dataset → entraîner → voir les métriques). C'est la partie « IA » de SW1.

**Prérequis** (une fois) :
```bash
pip install scikit-learn pandas numpy joblib
```

**Test 1 — pipeline ML complet** (déjà validé de mon côté) :
```bash
cd SW1
python make_sample_dataset.py --out dataset_sample.csv --n 400
python train_rf.py --data dataset_sample.csv --out rf_sw1.joblib
```
→ tu dois voir le rapport de classification, la matrice de confusion, le F1 en validation croisée et l'importance des features, puis `rf_sw1.joblib` créé.
> Le score sera ~parfait : **normal**, les données synthétiques sont trop séparées. Ça valide la chaîne, pas la performance réelle.

**Test 2 — le script d'attaque tourne** (vérifier l'aide et un run à vide) :
```bash
python attack_flood.py --help
```
Pour voir le flood **réellement fonctionner en local**, sans Pi : ouvre un mini-serveur local dans un terminal…
```bash
python -c "import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('127.0.0.1',1883));s.listen(500);__import__('time').sleep(600)"
```
…et dans un autre terminal, attaque la boucle locale :
```bash
python attack_flood.py --target 127.0.0.1 --mode mqtt --threads 100 --duration 10
```
→ le compteur de fin doit afficher des milliers de connexions réussies. Cela prouve que l'attaque ouvre bien des connexions en masse.

**Ce qui n'est PAS testable de façon réaliste sur PC Windows** :
- `collect_features.py` et `detect_block.py` utilisent `scapy` pour **sniffer le réseau**. Sur Windows, scapy exige d'installer **Npcap**, et sniffer la boucle locale est limité. On **peut** installer scapy sur PC pour vérifier que les scripts démarrent, mais la vraie capture se fait sur le Pi (Linux), où tout est natif. Donc : **cette moitié se teste sur le Pi**, pas sur le PC.

### 5.B — Sur le vrai banc (Pi + PC1), les vrais résultats

**Matériel** : le Raspberry Pi (broker Mosquitto + serveur web + détection), PC1 (attaquant), **réseau de test isolé**. Pas besoin de l'ESP32 pour SW1 (SW1 ne vise que le Pi) — mais il doit tourner pour générer du trafic MQTT « normal » crédible.

**Prérequis sur le Pi** :
```bash
sudo pip3 install scapy scikit-learn pandas joblib paho-mqtt
ip link            # pour trouver le nom de l'interface (wlan0, eth0...)
```

**Étape 1 — Construire le dataset étiqueté**

Trouver d'abord l'IP du Pi (`hostname -I`).

a) Trafic **normal** — faire vivre la serrure (passages de carte, ouvertures à distance depuis le dashboard), et sur le Pi :
```bash
sudo python3 collect_features.py --label normal --iface wlan0 --seconds 120
```
b) Trafic **flood** — sur le Pi, lancer la capture…
```bash
sudo python3 collect_features.py --label flood --iface wlan0 --seconds 120
```
…et **en même temps**, depuis PC1 :
```bash
python attack_flood.py --target <IP_DU_PI> --mode both --ramp 20:300 --duration 120
```
→ les deux runs remplissent `dataset_sw1.csv`. Répéter pour étoffer/équilibrer.

**Étape 2 — Entraîner le modèle** (sur le Pi ou sur ton PC avec le CSV récupéré) :
```bash
python3 train_rf.py --data dataset_sw1.csv --out rf_sw1.joblib
```
→ noter les métriques pour le rapport (ici elles seront réalistes, < 100 %).

**Étape 3 — Démo de la contre-mesure**

Sur le Pi, lancer la détection (mettre le Pi, la passerelle et le poste admin en whitelist) :
```bash
sudo python3 detect_block.py --model rf_sw1.joblib --iface wlan0 \
     --whitelist <IP_PI>,<IP_PASSERELLE> --mqtt <IP_PI>
```
Depuis PC1, relancer l'attaque :
```bash
python attack_flood.py --target <IP_DU_PI> --mode both --duration 60
```
→ attendu : `detect_block.py` affiche `[ALERTE] flood depuis <IP_PC1> … -> blocage`, l'IP de PC1 est **DROP** par iptables (l'attaque se coupe), le dashboard passe au **rouge**. Vérifier la règle :
```bash
sudo iptables -L INPUT -n --line-numbers
```
Puis **déblocage** (simule le bouton dashboard) :
```bash
sudo python3 detect_block.py --unblock <IP_PC1>
```
→ l'IP repasse, l'appli légitime refonctionne. **C'est la démo du projet** : attaque → détectée → bloquée → rétablie.

**Astuce de mise au point** : d'abord lancer `detect_block.py` avec `--dry-run` pour voir les décisions **sans** modifier le pare-feu, puis retirer `--dry-run` une fois sûr.

---

## 6. Ce qui est déjà vérifié vs ce qui reste à faire sur matériel

| Élément | État | Comment vérifié |
|---|---|---|
| Les 5 scripts se compilent (pas d'erreur de syntaxe) | ✅ fait | `py_compile` sur les 5 |
| Pipeline ML (générer → entraîner → sauvegarder le modèle) | ✅ fait | exécuté sur dataset synthétique, métriques affichées |
| Logique de détection par IP (bon attaquant bloqué, légitime + whitelist épargnés, déblocage) | ✅ fait | testée en local avec un modèle jouet et 3 IP simulées |
| `attack_flood.py` ouvre bien des connexions en masse | ✅ fait (banc 26/11/2026) | ~357–638 conn/s réelles vers le broker MQTT du Pi |
| Capture réseau réelle (`collect_features.py`) | ✅ fait (banc 26/11/2026) | 112 fenêtres `normal` + 92 `flood` sur `wlan0` → `dataset_sw1.csv` |
| Blocage iptables réel + alerte MQTT + dashboard | ✅ fait (banc 26/11/2026) | IP attaquante `DROP` iptables, bandeau rouge + déblocage depuis le téléphone |
| Vrai dataset et vraies métriques du modèle | ✅ fait (banc 26/11/2026) | voir §6.1 ci-dessous |

**En clair** : la partie « cerveau » (attaque + ML + logique de défense) **et** la démo complète sur le banc sont désormais validées — résultats réels en §6.1.

### 6.1 Résultats réels du banc (26/11/2026)

**Montage** : Pi `10.224.145.51` (cible + défense, interface `wlan0`), PC attaquant `10.224.145.233`, hotspot « Android », passerelle `10.224.145.168`. Le serveur web du dashboard tourne sur le **port 8000**, donc captures et détection lancées avec `--ports 1883,8000`.

**Dataset réel** (`dataset_sw1.csv`, remplace le synthétique) :

| Classe | Fenêtres | conn/s max | paquets/s max |
|---|---|---|---|
| normal | 112 | 3,0 | 20 |
| flood | 92 | 287,0 | 1404 |

**Modèle Random Forest** entraîné sur ces données :

| Mesure | Valeur |
|---|---|
| Exactitude (test, 51 fenêtres) | **88,2 %** |
| F1 normal / flood | 0,893 / 0,870 |
| Matrice de confusion `[[vrai normal], [vrai flood]]` | `[[25, 3], [3, 20]]` |
| F1 validation croisée (5 folds) | **0,731 ± 0,148** |
| Feature dominante | `paquets/s` (moy 0,27 + std 0,26 + max 0,22 ≈ 75 %) |

**Démo de la contre-mesure** : flood MQTT depuis le PC → le détecteur classe `10.224.145.233` à **proba 1,000**, **latence de détection ~4,6 s** (≈ la taille de fenêtre, soit le minimum atteignable) → `iptables -I INPUT -s 10.224.145.233 -j DROP` réel → bandeau rouge + IP listée sur le dashboard → déblocage depuis le téléphone (`smartlock/admin/unlock`), qui retire la règle iptables.

**Limites observées (à assumer dans le rapport)** :
- **Faux positif** sur un appareil tiers à faible trafic (MAC aléatoire, pas l'ESP) : classé flood jusqu'à proba 0,99, même à seuil 0,90. Contourné par liste blanche pour la démo. Correctif réel : dataset plus riche (flood lent, plusieurs appareils « normal ») ou ne classer que les IP dépassant un plancher d'activité. Cohérent avec le F1 CV modeste (0,73 ± 0,15).
- **Pi en tout-nftables** (Debian récent) : le binaire `iptables` était absent, installé via le paquet `iptables` (surcouche `iptables-nft`) ; le script fonctionne alors sans modification.
- **Couplage dans `detect_block.py`** : l'alerte dashboard n'est publiée **qu'après** un blocage iptables réussi — un blocage en échec passe donc inaperçu côté dashboard. À améliorer (alerter même en cas d'échec du blocage).

---

## 7. Dépendances (récapitulatif)

| Où | Paquets | Pour quoi |
|---|---|---|
| PC1 (attaque) | *(aucun)* | `attack_flood.py` n'utilise que la stdlib |
| PC (pipeline ML) | `scikit-learn pandas numpy joblib` | `make_sample_dataset.py`, `train_rf.py` |
| Pi (défense) | `scapy scikit-learn pandas joblib iptables` + **root** | `collect_features.py`, `detect_block.py` |
| Pi (alerte dashboard) | `paho-mqtt` *(optionnel)* | alertes + déblocage MQTT |

Environnement validé de mon côté : Python 3.13.5, scikit-learn 1.6.1, pandas 2.2.3, numpy 2.1.3.

---

## 8. À coordonner avec le trinôme

- **Topics MQTT** (alignés sur le dashboard) : mes alertes sortent sur `smartlock/alerts` et j'écoute `smartlock/admin/unlock` (bandeau rouge + bouton « Débloquer »).
- **Ports réels** : adapter `--ports` et `--port` au vrai port du serveur web (80 ou 5000).
- **Pipeline ML commun** : SW1 (flood, Random Forest) et SW3 (brute-force, régression logistique) suivent la **même structure** (fenêtre → features → modèle → dashboard). On peut factoriser la collecte et l'affichage. *(HW3 s'est finalement fait par règle — clé secrète de badge — et non par IA.)*
- **Whitelist** : se mettre d'accord sur les IP à ne jamais bloquer (Pi, passerelle, postes admin).

---

## 9. Dépannage courant

| Symptôme | Cause probable | Solution |
|---|---|---|
| `scapy manquant` | pas installé | `sudo pip3 install scapy` |
| Capture vide (0 paquet) | mauvaise interface | vérifier avec `ip link`, ajuster `--iface` |
| `Operation not permitted` au sniff | pas root | lancer avec `sudo` |
| train refuse de démarrer | une seule classe dans le CSV | faire une capture `normal` ET une `flood` |
| L'attaquant n'est pas bloqué | seuil trop haut, ou fenêtre non remplie | baisser `--threshold`, laisser tourner ≥ `--window` secondes |
| Le Pi se bloque lui-même | IP manquante en whitelist | ajouter l'IP à `--whitelist` |
| Alertes MQTT absentes | `paho-mqtt` absent ou `--mqtt` oublié | installer paho-mqtt et passer `--mqtt <IP_BROKER>` |
| `No such file or directory: 'iptables'` | Pi en nftables, `iptables` non installé | `sudo apt-get install -y iptables` (surcouche iptables-nft) |
| Alerte dashboard muette alors que l'IP est détectée | blocage iptables en échec (pas d'alerte sans blocage réussi) | corriger la cause du blocage ; l'alerte repart une fois le `DROP` appliqué |

---

## 10. Checklist des livrables SW1

- [x] Script d'attaque (`attack_flood.py`)
- [x] Script de collecte / étiquetage (`collect_features.py`)
- [x] Entraînement du Random Forest (`train_rf.py`)
- [x] Détection temps réel + blocage/déblocage IP (`detect_block.py`)
- [x] Outil de test hors-ligne (`make_sample_dataset.py`)
- [x] Documentation (`README.md`, `RAPPORT_SW1.md`)
- [x] **Vrai dataset étiqueté** capturé sur le banc (`dataset_sw1.csv`) — 112 normal + 92 flood
- [x] **Vrai modèle** entraîné + métriques réelles notées (§6.1 : 88,2 % test, F1 CV 0,73 ± 0,15)
- [x] **Démo** exécutée (attaque → détectée → bloquée → rétablie) + alerte dashboard
