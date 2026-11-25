#!/bin/bash
# ============================================================================
#  SmartLock - demarrage AUTOMATIQUE sur le Raspberry Pi (a lancer UNE fois)
#
#  Installe 2 services systemd qui demarrent tout seuls a chaque allumage du Pi,
#  et redemarrent automatiquement s'ils plantent :
#    - smartlock-detector : le detecteur IA   (sw3_detector.py)
#    - smartlock-server   : le serveur web    (sw3_server.py, port 8000)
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

for f in "$PY" "$DIR/sw3_detector.py" "$DIR/sw3_server.py"; do
    [ -e "$f" ] || { echo "Introuvable : $f"; exit 1; }
done

# le broker MQTT doit aussi demarrer tout seul
systemctl enable --now mosquitto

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

systemctl daemon-reload
systemctl enable --now smartlock-detector smartlock-server

echo
echo "OK : les services demarrent maintenant automatiquement a chaque allumage du Pi."
systemctl --no-pager --lines=0 status mosquitto smartlock-detector smartlock-server
