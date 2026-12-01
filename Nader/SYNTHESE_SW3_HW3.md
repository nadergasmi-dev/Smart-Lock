# SmartLock — Synthèse SW3 & HW3 (Nader)


## SW3 — Force brute sur le login du tableau de bord

**Ce que j'utilise :** Python, MQTT (broker Mosquitto, pour faire passer les événements), scikit-learn (`StandardScaler` + `LogisticRegression`), joblib (pour sauvegarder et recharger le modèle),le serveur web sur rpi et mon pc pour l'attaque!

### 1. Faiblesse exploitée
La page de login du tableau de bord ne limite pas le nombre de tentatives. Rien n'empêche donc d'essayer des mots de passe à la chaîne, et un mot de passe court finit toujours par être trouvé.

### 2. Attaque — `sw3_attack.py`
- **Cible :** le mot de passe admin du tableau de bord.
- **Principe :** force brute pure, sans dictionnaire. Le script essaie toutes les combinaisons dans l'ordre : `a`, `b`, …, `z`, puis `aa`, `ab`, …
- **Trace laissée :** chaque échec publie l'événement MQTT `smartlock/auth/failed`. C'est ce qui alimente la détection.

### 3. Détection — IA + seuil horaire

**a) Caractéristiques — `sw3_features.py`**
- La fonction `features()` transforme les instants d'échec d'une fenêtre de 30 s en 5 valeurs :
  - nombre d'échecs ;
  - fréquence (échecs/s) ;
  - intervalle moyen entre deux échecs ;
  - coefficient de variation des intervalles (une cadence régulière fait penser à un script, une cadence irrégulière à un humain) ;
  - plus grosse rafale sur 5 s.
- La même fonction sert à l'entraînement et à la détection en direct : le modèle reçoit toujours le même type d'entrée.

**b) Entraînement — `sw3_train.py` (une seule fois, hors ligne)**
- Génère 3 000 fenêtres « normales » (échecs espacés et irréguliers) et 3 000 fenêtres « attaque » (échecs rapides et réguliers), en **données synthétiques**.
- Chaque fenêtre passe dans `features()`, puis le script entraîne `StandardScaler` + `LogisticRegression` (75 % entraînement, 25 % test).
- Le modèle est sauvegardé dans `sw3_model.joblib`.

**c) Décision — `sw3_detector.py` (en continu)**
1. **Couche 1, l'IA (fenêtre 30 s) :** le détecteur charge `sw3_model.joblib`, applique `features()` aux vrais échecs reçus par MQTT et obtient une probabilité d'attaque. Si **p ≥ 0,80**, la fenêtre est classée comme attaque.
2. **Couche 2, le seuil horaire (fenêtre 1 h) :** à **20 échecs en 1 h**, le blocage est automatique, quelle que soit la cadence. Cette couche attrape une attaque lente qui passerait sous le radar de l'IA.

### 4. Réaction
Une alerte s'affiche sur le tableau de bord et le login est bloqué jusqu'à ce que l'admin le débloque à la main.
---

## HW3 — Clonage de badge RFID

**Ce que j'utilise :** ESP32-S3 avec un lecteur RC522, firmware en C (ESP-IDF), cartes MIFARE Classic 1K.

### 1. Faiblesse exploitée
La MIFARE Classic 1K protège ses données avec l'algorithme **Crypto1** (clé de 48 bits), cassé publiquement depuis 2008. Le contenu d'un badge peut donc être recopié.

### 2. Attaque — `card_tool` (commande `a`)
- On recopie le contenu d'un badge légitime (`BADGE-001`, bloc 4) sur une carte vierge.
- La copie reste sous la **clé d'usine** `FF FF FF FF FF FF`. L'attaquant n'a pas la clé secrète du vrai badge.
- Un lecteur qui ne vérifie que le contenu ouvrirait quand même la porte.

### 3. Détection — `esp32_smartlock/main/smartlock.c` (tâche RFID)
Chaque carte posée est classée en vérifiant **deux choses à la fois** : la clé qui ouvre le secteur et le contenu du bloc 4.

| Clé du secteur | Contenu du bloc 4 | Verdict |
|---|---|---|
| Clé secrète `SLOCK1` | `BADGE-001` | Vrai badge → **ouverture** |
| Clé d'usine | `BADGE-001` | **Clone détecté** → refusé si la protection est active |
| Autre cas | — | Carte inconnue → refusée |

Pas d'IA ni d'entraînement ici : la règle est écrite directement dans le firmware.

### 4. Réaction
- **Protection désactivée :** le clone ouvre la porte (démo « avant »).
- **Protection activée :** le clone est refusé et signalé (démo « après »).

