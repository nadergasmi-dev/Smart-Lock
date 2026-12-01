#!/usr/bin/env bash
# Diagnostic SmartLock - a lancer SUR LE PI.  Usage : bash diag_pi.sh
# Dit : l'IP du Pi, si les services tournent/demarrent au boot, si l'ESP32 est
# connecte au broker, et capture 12s de trafic MQTT (clique le bouton pendant ce temps).
set -u
echo "================= DIAGNOSTIC SMARTLOCK (Pi) ================="
echo
echo "--- IP(s) du Pi (c'est CELLE-CI que l'ESP32 doit viser) ---"
hostname -I
echo
echo "--- Services : actifs ? demarrent-ils au boot (enabled) ? ---"
for s in mosquitto smartlock-server smartlock-detector smartlock-sw1; do
  printf "  %-22s actif=%s  boot=%s\n" "$s" "$(systemctl is-active $s 2>/dev/null)" "$(systemctl is-enabled $s 2>/dev/null)"
done
echo
echo "--- Version servie par le dashboard ---"
curl -s http://127.0.0.1:8000/api/version; echo
echo
echo "--- Broker : qui est connecte ? (on cherche 'esp32s3') ---"
if journalctl -u mosquitto --since "15 min ago" --no-pager 2>/dev/null | grep -i -E 'new client|esp32' | tail -8 | grep -qi esp32; then
  echo "  OK : un client esp32s3 s'est connecte recemment."
else
  echo "  !! AUCUN client 'esp32s3' vu : l'ESP32 ne joint PAS le broker."
  echo "     -> cause probable : mauvaise IP du Pi dans le firmware, ou ESP32 pas reflashe/hors Wi-Fi."
fi
echo
echo "--- 12s d'ecoute MQTT : CLIQUE le bouton ouvrir/fermer du dashboard MAINTENANT ---"
echo "    (tu dois voir door/cmd = demande du Pi, puis door/state = reponse de l'ESP32)"
timeout 12 mosquitto_sub -h 127.0.0.1 -t 'smartlock/#' -v 2>/dev/null
echo
echo "================= FIN DU DIAGNOSTIC ================="
echo "Si tu as vu 'door/cmd' mais PAS 'door/state' -> l'ESP32 ne repond pas (IP/firmware)."
echo "Si tu n'as vu NI l'un ni l'autre en cliquant -> recharge la page et reconnecte-toi."
