# SmartLock — Rapport SW3 & HW3

**Projet :** serrure connectée SmartLock (ESP32-S3 + Raspberry Pi)
**Date :** 25 novembre 2026
**Pour :** l'équipe du projet (reprise du travail) et le rapport final

---

## 1. Vue d'ensemble

SmartLock est une serrure connectée. Trois appareils coopèrent :

| Appareil | Rôle | Fichiers |
|---|---|---|
| **ESP32-S3** (le *verrou*) | exécute l'ouverture/fermeture, pilote la LED, lit les badges RFID | `esp32_smartlock/` |
| **Raspberry Pi** (le *serveur*) | sert le tableau de bord web, héberge le broker MQTT, fait tourner le détecteur IA | `sw3_server.py`, `sw3_detector.py`, `web/` |
| **PC attaquant** (démo) | joue l'attaque pour la démonstration | `sw3_attack.py` |

Ils communiquent par **MQTT** (broker Mosquitto sur le Pi).

**Règle de conception centrale :** *le Pi ne pilote jamais la serrure directement.* Il **publie une demande** ; l'ESP32 l'exécute ou la refuse (verrou pas encore initialisé, commande invalide), et l'état affiché vient de ce que l'ESP32 **confirme**, jamais de ce que le Pi suppose. Les alertes de l'IA ne déclenchent jamais d'ouverture.

**Limite :** la demande d'ouverture n'est pas authentifiée. Quiconque prend le contrôle du tableau de bord peut donc demander l'ouverture : c'est pourquoi la protection du login (SW3) est essentielle.

Ce rapport couvre les deux attaques traitées :
- **SW3** — attaque **logicielle** : brute-force du mot de passe sur la page de login.
- **HW3** — attaque **matérielle** : clonage d'un badge RFID.

---

## 2. SW3 — Sécurité contre attaque logiciel 3 (brute-force du login)

### 2.1 L'attaque

Un attaquant qui connaît l'adresse du tableau de bord essaie de deviner le mot de passe admin en enchaînant des tentatives de connexion. Trois profils, dans `sw3_attack.py` :

| Mode | Commande | Comportement |
|---|---|---|
| **Rapide** | `python sw3_attack.py --url http://<pi>:8000` | ~3 essais/s, combinaisons `a`, `b`, … `aa`, `ab`… |
| **Lent (évasion)** | `... --slow` | ~1 essai toutes les 4 s, irrégulier, pour passer sous le radar de l'IA |
| **Humain** | `... --human` | 3 fautes de frappe espacées : ne doit **rien** déclencher |

> **Note technique.** La méthode actuelle (force brute par combinaisons) est la plus lente possible. Une **attaque par dictionnaire** (liste de mots de passe courants, comme le font Hydra ou John the Ripper) est bien plus rapide et plus réaliste. Piste d'amélioration possible pour une démo plus parlante.

### 2.2 La défense, en deux couches

Chaque échec de login publie `smartlock/auth/failed`. Le détecteur (`sw3_detector.py`) décide, puis le serveur applique le blocage.

**Couche 1 — IA (fenêtre courte de 30 s).** Un modèle `LogisticRegression` (scikit-learn) classe chaque source *normal* / *brute-force* à partir de **5 caractéristiques** du rythme des échecs (`sw3_features.py`) :

| # | Caractéristique | Intuition |
|---|---|---|
| 1 | nombre d'échecs dans la fenêtre | un script en fait beaucoup |
| 2 | fréquence (échecs/s) | cadence élevée = script |
| 3 | intervalle moyen entre essais | court = script |
| 4 | **coefficient de variation** (régularité) | **faible = machine**, élevé = humain |
| 5 | plus grosse rafale sur 5 s | pic de tentatives |

Au-dessus du seuil **p ≥ 0,80**, l'IP est verrouillée. La caractéristique n°4 est la clé : une machine tape à intervalles réguliers, un humain non.

**Couche 2 — seuil horaire (fenêtre longue de 1 h).** Contre l'attaquant **lent** qui reste sous le seuil de l'IA : au-delà de **20 échecs en 1 heure**, l'IP est verrouillée quelle que soit la cadence. Un humain dépasse rarement ce seuil.

**Verrou aveugle.** Une IP verrouillée reçoit **exactement la même réponse 401** qu'un simple mauvais mot de passe. L'attaquant ne peut pas distinguer « mot de passe faux » de « je suis bloqué », ni savoir que le bon mot de passe aurait marché. Le blocage est **permanent** jusqu'au déblocage manuel depuis le tableau de bord.

**Principe de prudence.** Si le broker MQTT est injoignable, le détecteur est aveugle : le serveur **refuse toute connexion** (dans le doute, on n'ouvre pas).

### 2.3 Le modèle

`sw3_train.py` entraîne le modèle sur des données **synthétiques** : 3000 fenêtres normales (fautes de frappe, oubli de mot de passe) et 3000 fenêtres d'attaque (rapide, régulière, lente). Évalué au seuil opérationnel 0,80. Produit `sw3_model.joblib`.

> Le mot de passe de démo (`sunshine`) est **volontairement faible** pour que l'attaque aboutisse si la défense est désactivée. La vraie protection n'est pas le mot de passe mais la **détection comportementale**.

### 2.4 Scénarios de démonstration SW3

**Préparation :** sur le Pi, les services démarrent automatiquement (`installer_services.sh`). Tableau de bord sur `http://<ip-pi>:8000`, login `admin` / `ab` (ou `sunshine` par défaut).

| # | Scénario | Action | Résultat attendu |
|---|---|---|---|
| **S1** | Attaque rapide, sécurité **ON** | `sw3_attack.py --url …` | IP bloquée en quelques secondes ; essais tous en 401 ; **jamais** de 200 ; bandeau rouge, IP dans « Adresses bloquées » |
| **S2** | Attaque rapide, sécurité **OFF** | désactiver le bouton puis relancer | le mot de passe **est trouvé** (200 TROUVÉ) : montre l'utilité de la défense |
| **S3** | Attaque **lente** | `... --slow` | la couche 2 (seuil horaire) finit par bloquer, même sous le radar de l'IA |
| **S4** | **Humain** | `... --human` | 3 fautes lentes : **aucune** alerte, aucun blocage (pas de faux positif) |
| **S5** | Déblocage | bouton « Débloquer » sur le dashboard | l'IP peut de nouveau se connecter |

---

## 3. HW3 — Sécurité contre attaque matériel 3 (clonage de badge RFID)

### 3.1 L'attaque

Le lecteur utilise des cartes **MIFARE Classic 1K**. Leur chiffrement interne (Crypto1, 48 bits) est cassé depuis 2008 : un attaquant peut **copier le contenu** d'un badge sur une carte vierge. Une défense naïve qui ne regarderait que le contenu (ou l'UID) serait trompée.

Deux types de carte dans la démo :
- **Vrai badge** : contient `BADGE-001` dans le bloc 4, protégé par une **clé secrète** `SLOCK1` (au lieu de la clé d'usine `FF FF FF FF FF FF`).
- **Carte d'attaque (clone)** : contient le même `BADGE-001`, mais **sous la clé d'usine** — l'attaquant a copié les données sans connaître la clé secrète.

### 3.2 La défense

À chaque carte posée, le verrou (`esp32_smartlock/main/smartlock.c`, tâche RFID) classe la carte :

| Type | Détection | Résultat |
|---|---|---|
| **Vrai badge** | s'ouvre avec la clé `SLOCK1` **et** bloc 4 = `BADGE-001` | ✅ ouvre, LED verte, bip court |
| **Carte d'attaque** | bloc 4 = `BADGE-001` mais seulement sous la clé d'usine | voir ci-dessous |
| Autre carte | ni l'un ni l'autre | ❌ refusée, bip long |

**Le bouton « Sécurité contre attaque matériel 3 » du tableau de bord** (topic MQTT `smartlock/protection/hw3`, message retenu) commande le comportement face au clone :

| Protection HW3 | Carte d'attaque |
|---|---|
| **ACTIVE** (défaut) | ❌ **refusée** — LED violette 8 s, bip d'attaque, refus signalé au dashboard |
| **DÉSACTIVÉE** | ✅ **ouvre** (LED verte) — le verrou ne lit que le contenu, qui a été copié |

C'est la démonstration demandée : **avec** la protection, le clone ne passe pas ; **sans** elle, le clone ouvre comme un vrai badge.

La protection est **active par défaut** au démarrage de l'ESP32 et à chaque redémarrage du serveur (message MQTT retenu).

### 3.3 Préparer les cartes — l'outil `card_tool`

`card_tool/` est un **projet séparé** (on le flashe à la place du firmware, puis on reflashe le verrou). Câblage RC522 : **SDA 9 · SCK 46 · MOSI 3 · MISO 8 · RST 16 · 3V3 · GND**. Alimentation sur 3V3, **jamais** sur un GPIO.

On tape une lettre dans le moniteur, puis on pose la carte :

| Lettre | Action |
|---|---|
| `v` | **Vérifier** (lecture seule) → VIERGE / CARTE D'ATTAQUE / VRAI BADGE / CARTE INCOMPATIBLE |
| `a` | **Carte attaquant** : écrit `BADGE-001` au bloc 4, laisse la clé d'usine |
| `r` | **Vrai badge** : écrit le bloc 4 + la clé `SLOCK1` (confirmation `o`), relit pour confirmer |
| `x` | **Remise à neuf** : clé d'usine rétablie, bloc 4 vidé |

**Sécurités :** droits d'accès du bloc 7 fixés dans le code (`FF 07 80 69`) et vérifiés avant écriture (des droits faux bloqueraient la carte pour toujours) ; confirmation `o` avant toute écriture du bloc 7 ; en cas d'échec, affichage de l'erreur sans insister.

> **Important :** seules les **MIFARE Classic 1K** (UID souvent 4 octets) conviennent. Les cartes **Ultralight / NTAG** (UID 7 octets, souvent commence par `04`) n'ont ni secteurs ni clés : l'outil les signale « CARTE INCOMPATIBLE ».

### 3.4 Valeurs fixes (référence)

| Élément | Valeur |
|---|---|
| Clé d'usine | `FF FF FF FF FF FF` |
| Clé secrète `SLOCK1` | `53 4C 4F 43 4B 31` |
| Droits du bloc 7 | `FF 07 80 69` |
| Bloc de données | bloc 4 |
| Contenu attendu | `BADGE-001` + zéros (16 octets) |

### 3.5 Scénarios de démonstration HW3

**Préparation :** avec `card_tool`, préparer une carte **A = vrai badge** (`r`) et une carte **B = carte d'attaque** (`a`), vérifier les deux avec `v`. Puis reflasher `esp32_smartlock`.

| # | Scénario | Action | Résultat attendu |
|---|---|---|---|
| **H1** | Vrai badge | poser la carte A | ✅ LED verte, porte ouverte, « Badge » dans le journal |
| **H2** | Clone, protection **ON** | poser la carte B | ❌ **LED violette**, bip d'attaque, « carte d'attaque refusée » au dashboard |
| **H3** | Clone, protection **OFF** | désactiver le bouton puis reposer la carte B | ✅ **LED verte**, porte ouverte : le clone passe |
| **H4** | Réactiver | réactiver le bouton, reposer la carte B | ❌ de nouveau refusée |

Au moniteur série : `VRAI BADGE …`, `CARTE D'ATTAQUE … REFUSEE` / `… ACCEPTEE`, et `protection HW3 ACTIVE` / `DESACTIVEE` à chaque changement.

---

## 4. Architecture MQTT (référence rapide)

| Topic | Émetteur → Récepteur | Contenu |
|---|---|---|
| `smartlock/auth/failed` | serveur → détecteur | un échec de login `{ip, user, ts}` |
| `smartlock/alerts` | détecteur → serveur, verrou | alerte SW3 `{type, ip, p, layer, …}` |
| `smartlock/admin/detection` | serveur → détecteur | bouton SW3 ON/OFF (retenu) |
| `smartlock/admin/unlock` | serveur → détecteur | déblocage manuel d'une IP |
| `smartlock/protection/hw3` | serveur → verrou | bouton HW3 ON/OFF (retenu) |
| `smartlock/door/cmd` | serveur → verrou | **demande** d'ouverture/fermeture |
| `smartlock/door/state` | verrou → serveur | état **réel confirmé** (retenu) |
| `smartlock/door/denied` | verrou → serveur | badge refusé `{reason, uid, hw3}` |

---

## 5. Démarrage et exploitation

**Sur le Pi** (une fois) : `sudo bash ~/smartlock/installer_services.sh` installe trois services qui démarrent seuls à chaque allumage : `mosquitto`, `smartlock-detector`, `smartlock-server`.

**Mettre à jour un fichier du Pi :**
```
scp Nader/SW3/sw3_server.py ayoub@<ip-pi>:~/smartlock/
# tout SW3 d'un coup (le CONTENU de SW3, pas le dossier lui-même) :
scp -r Nader/SW3/* ayoub@<ip-pi>:~/smartlock/
ssh -t ayoub@<ip-pi> "sudo systemctl restart smartlock-server"
```

**Voir les messages en direct :** `journalctl -u smartlock-server -f` (ou `smartlock-detector`).

**Flasher le verrou :** VS Code → dossier `esp32_smartlock` → icône flamme (port COM à vérifier dans la barre d'état).

---

## 6. État actuel et pistes

**Fait :** SW3 (2 couches + aveugle + prudence), HW3 (clé secrète vs clone, bouton dashboard), `card_tool`, démarrage automatique du Pi, buzzer prêt sur GPIO 17.

**Limites connues / pistes :**
- Le firmware occupe ~92 % de sa partition (2 Mo configurés sur 16 Mo physiques) — agrandir la partition avant le prochain gros ajout.
- Le Wi-Fi via hotspot de téléphone reste capricieux (cartes ESP32-S3 clones) ; puissance d'émission réduite dans le code comme contournement.
- Authentifier les demandes d'ouverture (message signé par une clé secrète partagée entre le Pi et l'ESP32) pour qu'un tableau de bord compromis ne puisse pas ouvrir la porte.
- SW3 : l'attaque par dictionnaire serait plus réaliste que la force brute par combinaisons.
- HW3 : la vraie solution anti-clonage serait des cartes à authentification AES (NTAG 424 DNA / DESFire EV3), non clonables, au prix d'un achat de cartes et de plus de code.
