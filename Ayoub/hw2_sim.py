#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
HW2 - Cote Raspberry Pi : intrusion physique (bouton d'arrachement du boitier).

Sur le banc reel, l'intrusion se declenche par le BOUTON cable sur GPIO4 de
l'ESP32 (front descendant -> interruption -> verrouillage immediat + SCELLE).

Pour la demo / les tests sans toucher au materiel, le Pi peut SIMULER l'intrusion
en publiant sur smartlock/sim/hw2 : l'ESP32 reagit exactement comme au bouton
(hw2_trigger_sim), verrouille et se scelle. Plus aucune ouverture (MQTT, badge,
UART) tant qu'un RESET signe (voir sw2_cmd.py reset) n'a pas leve le scelle.

Ce script gere aussi la bascule de protection HW2 du "dashboard".

Enchainement de la demo HW2 :
  1) python3 hw2_sim.py --broker <IP> protect on      # protection HW2 active
  2) python3 hw2_sim.py --broker <IP> intrusion       # -> verrou FERME + SCELLE (LED bleue)
  3) toute ouverture (badge / OPEN) est refusee ("sealed")
  4) python3 sw2_cmd.py --broker <IP> reset           # RESET signe -> leve le scelle

Exemples :
  python3 hw2_sim.py --broker 10.224.145.51 intrusion
  python3 hw2_sim.py --broker 10.224.145.51 protect on
  python3 hw2_sim.py --broker 10.224.145.51 protect off

Dependance : paho-mqtt
"""
import argparse, sys

import paho.mqtt.client as mqtt

TOPIC_SIM_HW2 = "smartlock/sim/hw2"         # intrusion simulee
TOPIC_HW2     = "smartlock/protection/hw2"  # bascule de protection HW2 (retenu)


def publish(broker, port, topic, payload, retain=False):
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2) if hasattr(mqtt, "CallbackAPIVersion") \
        else mqtt.Client()
    c.connect(broker, port, 30)
    c.loop_start()
    info = c.publish(topic, payload, qos=1, retain=retain)
    info.wait_for_publish(5)
    c.loop_stop()
    c.disconnect()


def main():
    ap = argparse.ArgumentParser(description="HW2 - intrusion simulee + protection")
    ap.add_argument("--broker", default="127.0.0.1", help="IP du broker MQTT (le Pi)")
    ap.add_argument("--port", type=int, default=1883)
    sub = ap.add_subparsers(dest="action", required=True)
    sub.add_parser("intrusion", help="declenche une intrusion simulee (verrou scelle)")
    p = sub.add_parser("protect", help="activer/desactiver la protection HW2")
    p.add_argument("state", choices=["on", "off"])
    args = ap.parse_args()

    if args.action == "intrusion":
        publish(args.broker, args.port, TOPIC_SIM_HW2, "1")
        print(f"[hw2] intrusion SIMULEE publiee sur {TOPIC_SIM_HW2}")
        print("      -> l'ESP32 verrouille et se SCELLE (LED bleue). RESET signe requis pour rouvrir.")
    else:
        enabled = args.state == "on"
        publish(args.broker, args.port, TOPIC_HW2, '{"enabled": %s}' % ("true" if enabled else "false"),
                retain=True)
        print(f"[hw2] protection HW2 -> {'ACTIVE' if enabled else 'DESACTIVEE'} (topic {TOPIC_HW2}, retenu)")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
