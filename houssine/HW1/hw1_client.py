#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HW1 - Client LEGITIME du dialogue UART de la serrure (sur le PC).

Fait le dialogue complet attendu par le firmware (voir HW1_DESIGN.md) :

    HELLO            ->  l'ESP repond  HW1> CHALLENGE <nonce>
    AUTH <token>     ->  token = SHA-256("SECRET:<nonce>")[:8]  ->  HW1> OK
    OPEN             ->  HW1> OPEN: ok   (le verrou s'ouvre, LED verte)

C'est ce qu'un attaquant NE PEUT PAS faire : sans le secret partage, il ne
sait pas calculer le token, donc il ne peut pas passer l'etape AUTH.

Le port de service est l'UART0 de l'ESP32-S3, exposee sur le port USB "UART"
(puce CH343/CP2102), PAS sur le port USB-JTAG qui sert au flash. Repere le bon
numero COM :  Get-CimInstance Win32_PnPEntity | ? { $_.Name -match 'COM\\d+' }
-> la ligne "CH343"/"CP210x" est le port a utiliser.

Prerequis :  pip install pyserial
Important :  un seul programme a la fois possede le port.

  python hw1_client.py --port COM4
  python hw1_client.py --port COM4 --close      # referme le verrou
"""
import sys, time, hashlib, argparse

try:
    import serial          # pyserial
except ImportError:
    sys.exit("pyserial manquant : pip install pyserial")

SECRET = "SMARTLOCK-UART"          # DOIT etre identique a HW1_SECRET dans smartlock.c


def token_for(nonce_hex):
    """token = 8 premiers hex de SHA-256('SECRET:nonce')."""
    return hashlib.sha256(f"{SECRET}:{nonce_hex}".encode()).hexdigest()[:8]


def open_quiet(port, baud):
    """Ouvre le port en desassertant DTR/RTS AVANT l'open : evite l'impulsion
    d'auto-reset qui redemarre l'ESP a chaque connexion."""
    ser = serial.Serial()
    ser.port = port
    ser.baudrate = baud
    ser.timeout = 0.3
    ser.dtr = False
    ser.rts = False
    ser.open()
    ser.dtr = False
    ser.rts = False
    time.sleep(0.3)
    ser.reset_input_buffer()
    return ser


def read_hw1(ser, timeout):
    """Lit jusqu'a une ligne 'HW1> ...' (ignore les logs ESP). Retourne le
    corps (sans le prefixe), ou None si rien dans le delai."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        raw = ser.readline().decode(errors="ignore").strip()
        if raw.startswith("HW1>"):
            return raw[len("HW1>"):].strip()
    return None


def send(ser, line):
    print("  =>", line)
    ser.write((line + "\n").encode())
    ser.flush()


def handshake(ser, tries=25):
    """Envoie HELLO jusqu'a recevoir CHALLENGE. Survit a un reboot (HELLO perdu
    pendant le boot) et au 'BUSY' (controles pas encore prets)."""
    print("  => HELLO")
    for _ in range(tries):
        ser.write(b"HELLO\n")
        ser.flush()
        body = read_hw1(ser, 0.8)
        if body is None:
            continue                       # rien : carte en boot -> on reessaye
        print("  <=", body)
        up = body.upper()
        if up.startswith("CHALLENGE"):
            return body
        if up.startswith("LOCKED"):
            return None                    # canal verrouille (cooldown 60 s)
        # BUSY ou autre : on laisse la carte finir son init, on reessaye
    return None


def main():
    ap = argparse.ArgumentParser(description="HW1 - client legitime du dialogue UART")
    ap.add_argument("--port", default="COM4", help="port serie UART0 de l'ESP32 (ex. COM4)")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--close", action="store_true", help="referme le verrou au lieu de l'ouvrir")
    args = ap.parse_args()

    ser = open_quiet(args.port, args.baud)

    print(f"[HW1] dialogue legitime sur {args.port}")
    chal = handshake(ser)
    if not chal:
        ser.close()
        sys.exit("[HW1] pas de CHALLENGE recu (canal verrouille ? mauvais port ? moniteur ouvert sur ce port ?)")
    nonce = chal.split()[1]
    tok = token_for(nonce)

    send(ser, f"AUTH {tok}")
    ans = read_hw1(ser, 4.0)
    if ans:
        print("  <=", ans)
    if not (ans and ans.upper().startswith("OK")):
        ser.close()
        sys.exit("[HW1] AUTH refuse (le secret du client et du firmware different ?)")

    send(ser, "CLOSE" if args.close else "OPEN")
    res = read_hw1(ser, 4.0)
    if res:
        print("  <=", res)
    ser.close()
    if res and "ok" in res.lower():
        print("[HW1] succes :", "verrou referme" if args.close else "verrou OUVERT (LED verte)")
    else:
        print("[HW1] la commande finale n'a pas abouti :", res)


if __name__ == "__main__":
    main()
