#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SW2 - Cote Raspberry Pi : fabrique et publie des commandes SIGNEES pour le verrou.

Format de la commande signee (verifiee par sw2.c sur l'ESP32-S3) :

    CMD:compteur:horodatage:hmac

  - CMD        : OPEN ou RESET (RESET leve le scelle HW2)
  - compteur   : entier STRICTEMENT croissant (anti-rejeu), memorise dans sw2_counter.txt
  - horodatage : time() Unix (l'ESP32 verifie l'ecart avec son horloge SNTP, fenetre SW2_WINDOW_S)
  - hmac       : HMAC-SHA256( KEY, "CMD:compteur:horodatage" ) en hexa

La commande est publiee sur smartlock/door/cmd (le meme topic que le dashboard).
L'ESP32 distingue une commande signee d'un JSON par le premier caractere (pas '{').

IMPORTANT (identique a smartlock_config.h) : la cle HMAC est la CHAINE elle-meme,
ses octets sont les caracteres (pas la valeur hexa decodee).

Exemples :
  # ouvrir le verrou avec une commande signee (SW2 doit etre ACTIVE cote ESP32)
  python3 sw2_cmd.py --broker 10.224.145.51 open

  # lever le scelle apres une intrusion HW2
  python3 sw2_cmd.py --broker 10.224.145.51 reset

  # activer / desactiver la protection SW2 (bascule du "dashboard")
  python3 sw2_cmd.py --broker 10.224.145.51 protect on
  python3 sw2_cmd.py --broker 10.224.145.51 protect off

Dependance : paho-mqtt  (pip install paho-mqtt)
"""
import argparse, hashlib, hmac, os, sys, time

import paho.mqtt.client as mqtt

# --- doit correspondre EXACTEMENT a SW2_KEY dans Ayoub/smartlock_config.h --------------
KEY = "2c8d4487b816de88edbde5f2f47bf99968e28ebfe248de2a0a80ba67dd32c84c"

TOPIC_CMD = "smartlock/door/cmd"
TOPIC_SW2 = "smartlock/protection/sw2"      # bascule de protection SW2 (retenu)
COUNTER_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sw2_counter.txt")


def next_counter():
    """Compteur strictement croissant, persistant entre deux lancements."""
    try:
        with open(COUNTER_FILE) as f:
            c = int(f.read().strip() or "0")
    except (FileNotFoundError, ValueError):
        c = 0
    c += 1
    with open(COUNTER_FILE, "w") as f:
        f.write(str(c))
    return c


def sign(cmd, ctr, ts):
    """Construit CMD:ctr:ts:hmac (hmac sur la partie CMD:ctr:ts)."""
    body = f"{cmd}:{ctr}:{ts}"
    mac = hmac.new(KEY.encode(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}:{mac}"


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
    ap = argparse.ArgumentParser(description="SW2 - commandes signees pour le verrou SmartLock")
    ap.add_argument("--broker", default="127.0.0.1", help="IP du broker MQTT (le Pi)")
    ap.add_argument("--port", type=int, default=1883)
    sub = ap.add_subparsers(dest="action", required=True)
    sub.add_parser("open",  help="OPEN signe")
    sub.add_parser("reset", help="RESET signe (leve le scelle HW2)")
    p = sub.add_parser("protect", help="activer/desactiver la protection SW2")
    p.add_argument("state", choices=["on", "off"])
    args = ap.parse_args()

    if args.action == "protect":
        enabled = args.state == "on"
        publish(args.broker, args.port, TOPIC_SW2, '{"enabled": %s}' % ("true" if enabled else "false"),
                retain=True)
        print(f"[sw2] protection SW2 -> {'ACTIVE' if enabled else 'DESACTIVEE'} (topic {TOPIC_SW2}, retenu)")
        return

    cmd = args.action.upper()                 # OPEN / RESET
    ctr = next_counter()
    ts = int(time.time())
    msg = sign(cmd, ctr, ts)
    publish(args.broker, args.port, TOPIC_CMD, msg)
    print(f"[sw2] publie sur {TOPIC_CMD} : {msg}")
    print(f"      (cmd={cmd} compteur={ctr} horodatage={ts})")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
