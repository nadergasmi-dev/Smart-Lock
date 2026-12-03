#!/bin/bash
# ============================================================================
#  SmartLock - demarrage AUTOMATIQUE sur le Raspberry Pi (a lancer UNE fois)
#
#  Installe 3 services systemd qui demarrent tout seuls a chaque allumage du Pi,
#  et redemarrent automatiquement s'ils plantent :
#    - smartlock-detector : le detecteur IA   (sw3_detector.py)
#    - smartlock-server   : le serveur web    (sw3_server.py, port 8000)
#    - smartlock-sw1      : le detecteur flood (detect_block.py, port web 8000)
#
#  Usage (sur le Pi) :   sudo bash ~/smartlock/installer_services.sh
# ============================================================================
set -e

if [ "$EUID" -ne 0 ]; then
    echo "Lance ce script avec sudo :  sudo bash $0"; exit 1
fi

USER_NAME="${SUDO_USER:-ayoub}"
DIR="/home/$USER_NAME/smartlock"
PY="$DIR/venv/bin/python"
ADMIN_PASSWORD="ab"          # <-- mot de passe du dashboard (meme que dans la demo)
# --- detecteur SW1 (flood / DoS) : tourne en root (sniff scapy + iptables) ---
SW1_IFACE="wlan0"            # <-- interface reseau du Pi (ip link pour lister)
SW1_PORTS="8000"             # SW1 = flood/DoS du serveur web (8000) UNIQUEMENT.
                             # MQTT (1883) retire : il releve de SW2 (rejeu), sinon une
                             # attaque SW2 serait prise a tort pour un flood SW1.
# IP a ne JAMAIS bloquer : le Pi lui-meme + le telephone (passerelle). Le PC attaquant
# n'est PAS liste, pour que l'attaque SW1 (flood web) le bloque bien.
SW1_WHITELIST="10.18.90.51,10.18.90.129"

for f in "$PY" "$DIR/sw3_detector.py" "$DIR/sw3_server.py" "$DIR/detect_block.py" "$DIR/rf_sw1.joblib"; do
    [ -e "$f" ] || { echo "Introuvable : $f"; exit 1; }
done

# le broker MQTT doit aussi demarrer tout seul
systemctl enable --now mosquitto

# scapy est requis par le detecteur SW1 (sniff). Le venv a deja sklearn/joblib/paho :
# on y ajoute scapy, et le service SW1 tournera avec CE python (evite le python systeme sans scapy).
echo "[installer] verification de scapy dans le venv..."
"$PY" -m pip install --quiet scapy || { echo "Echec installation scapy dans le venv"; exit 1; }

cat > /etc/systemd/system/smartlock-detector.service <<EOF
[Unit]
Description=SmartLock - detecteur IA (SW3)
After=network-online.target mosquitto.service
Wants=network-online.target mosquitto.service

[Service]
User=$USER_NAME
WorkingDirectory=$DIR
ExecStart=$PY -u $DIR/sw3_detector.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/smartlock-server.service <<EOF
[Unit]
Description=SmartLock - serveur web + dashboard (port 8000)
After=network-online.target mosquitto.service smartlock-detector.service
Wants=network-online.target mosquitto.service

[Service]
User=$USER_NAME
WorkingDirectory=$DIR
Environment=SMARTLOCK_ADMIN_PASSWORD=$ADMIN_PASSWORD
ExecStart=$PY -u $DIR/sw3_server.py --host 0.0.0.0
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/smartlock-sw1.service <<EOF
[Unit]
Description=SmartLock - detecteur SW1 (flood / DoS)
After=network-online.target mosquitto.service
Wants=network-online.target mosquitto.service

[Service]
User=root
WorkingDirectory=$DIR
ExecStart=$PY -u $DIR/detect_block.py --model rf_sw1.joblib --iface $SW1_IFACE --ports $SW1_PORTS --mqtt 127.0.0.1 --whitelist $SW1_WHITELIST
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable smartlock-detector smartlock-server smartlock-sw1
# redemarre pour prendre le code a jour (idempotent : re-lancer l'installateur = redeploiement propre)
systemctl restart smartlock-detector smartlock-server smartlock-sw1

echo
echo "OK : les services demarrent maintenant automatiquement a chaque allumage du Pi."
systemctl --no-pager --lines=0 status mosquitto smartlock-detector smartlock-server smartlock-sw1
