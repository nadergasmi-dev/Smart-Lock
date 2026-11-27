#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SW1 - Moniteur de latence du service (preuve du deni de service).

Mesure EN CONTINU le temps de reponse du serveur web SmartLock. Sert a MONTRER
l'impact du flood pendant la demo "avec / sans securite" :

  1) lance ce moniteur dans un terminal,
  2) lance attack_flood.py dans un autre terminal,
  3) observe la latence grimper (voire des TIMEOUT) pendant l'attaque.

  - SW1 OFF : la latence explose et reste haute tant que le flood dure (attaque reussie).
  - SW1 ON  : la latence grimpe ~5 s, puis l'attaquant est bloque -> elle retombe (defense).

Usage :
  python sw1_latency.py --target 10.224.145.51
  python sw1_latency.py --target 10.224.145.51 --interval 0.4 --slow 300

Aucune dependance (stdlib uniquement)."""
import argparse, time, urllib.request


def main():
    ap = argparse.ArgumentParser(description="SW1 - moniteur de latence (preuve du DoS)")
    ap.add_argument("--target", required=True, help="IP du Pi (ex. 10.224.145.51)")
    ap.add_argument("--port", type=int, default=8000, help="Port du serveur web (defaut 8000)")
    ap.add_argument("--path", default="/login", help="Chemin a interroger (defaut /login)")
    ap.add_argument("--interval", type=float, default=0.5, help="Delai entre 2 mesures (s)")
    ap.add_argument("--timeout", type=float, default=3.0, help="Timeout d'une requete (s)")
    ap.add_argument("--slow", type=float, default=300.0, help="Seuil 'lent' en ms")
    args = ap.parse_args()

    url = "http://%s:%d%s" % (args.target, args.port, args.path)
    print("[latence] cible %s  (seuil lent=%.0f ms, timeout=%.1fs)  Ctrl+C pour arreter"
          % (url, args.slow, args.timeout))

    n = ok = slow = ko = 0
    tot = 0.0
    try:
        while True:
            top = time.time()
            stamp = time.strftime("%H:%M:%S")
            try:
                t0 = time.perf_counter()
                with urllib.request.urlopen(url, timeout=args.timeout) as r:
                    r.read(64)
                ms = (time.perf_counter() - t0) * 1000.0
                n += 1
                tot += ms
                if ms >= args.slow:
                    slow += 1
                    print("%s  %7.0f ms   <-- LENT (service sature)" % (stamp, ms))
                else:
                    ok += 1
                    print("%s  %7.0f ms   ok" % (stamp, ms))
            except Exception as e:
                ko += 1
                n += 1
                print("%s      TIMEOUT / ERREUR   <-- SERVICE INJOIGNABLE (%s)"
                      % (stamp, type(e).__name__))
            rest = args.interval - (time.time() - top)
            if rest > 0:
                time.sleep(rest)
    except KeyboardInterrupt:
        moy = (tot / ok) if ok else 0.0
        print("\n[latence] %d mesures : %d ok (moy %.0f ms), %d lentes, %d timeouts/erreurs"
              % (n, ok, moy, slow, ko))


if __name__ == "__main__":
    main()
