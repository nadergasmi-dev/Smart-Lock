# Nader — SW3 & HW3 (SmartLock)

Ce dossier regroupe uniquement les fichiers des tâches **SW3** (brute-force du login)
et **HW3** (clonage de badge RFID). Il est autonome : il ne dépend d'aucun autre
fichier du projet. Le rapport complet est dans [RAPPORT_SW3_HW3.md](RAPPORT_SW3_HW3.md).

```
Nader/
├── RAPPORT_SW3_HW3.md        rapport SW3 + HW3
├── SW3/                      côté Raspberry Pi (Python)
│   ├── sw3_server.py         serveur web + dashboard (port 8000), lien MQTT
│   ├── sw3_detector.py       détecteur IA (LogisticRegression) + seuil horaire
│   ├── sw3_features.py       les 5 caractéristiques (utilisé par detector/train/figures)
│   ├── sw3_train.py          entraînement -> sw3_model.joblib
│   ├── sw3_model.joblib      modèle entraîné
│   ├── sw3_figures.py        figures du rapport (fig1..fig3 .png)
│   ├── sw3_attack.py         attaque de démo (rapide / --slow / --human)
│   ├── installer_services.sh services systemd sur le Pi
│   └── web/                  login.html, admin.html (bouton SW3 + bouton HW3)
└── HW3/
    └── esp32_smartlock/      firmware ESP-IDF du verrou (RFID, clé SLOCK1, protection HW3)
```

## Lancer SW3

Depuis `Nader/SW3/` (broker Mosquitto démarré) :

```
python sw3_detector.py
python sw3_server.py --host 0.0.0.0
python sw3_attack.py --url http://<ip-pi>:8000          # ou --slow / --human
```

Dépendances : `paho-mqtt`, `scikit-learn`, `numpy`, `joblib` (+ `matplotlib` pour les figures).

Sur le Pi, copier le **contenu** de `SW3/` dans `~/smartlock/` (pas le dossier `SW3`
lui-même, sinon on obtient `~/smartlock/SW3/…` et les services ne trouvent plus les fichiers) :

```
scp -r Nader/SW3/* ayoub@<ip-pi>:~/smartlock/
ssh -t ayoub@<ip-pi> "sudo bash ~/smartlock/installer_services.sh"
```

## Lancer HW3

Ouvrir `HW3/esp32_smartlock` dans VS Code (extension ESP-IDF) puis build + flash.
Le bouton « Sécurité contre attaque matériel 3 » se trouve sur le dashboard servi par
`SW3/sw3_server.py` (topic MQTT `smartlock/protection/hw3`).
