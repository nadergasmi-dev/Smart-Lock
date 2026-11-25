import numpy as np
WINDOW = 30.0

def features(ts):
    """ts = liste triee des instants des AUTH_FAILED d'une meme source dans la fenetre."""
    ts = np.asarray(ts, dtype=float)
    n = len(ts)
    if n < 2:
        return [n, n / WINDOW, 0.0, 0.0, float(n)]
    d = np.diff(ts)
    mean, std = d.mean(), d.std()
    cv = std / mean if mean > 0 else 0.0          # regularite (faible = script)
    # plus grosse rafale : nb max d'echecs dans 5 s
    burst = max(np.sum((ts >= t) & (ts < t + 5)) for t in ts)
    return [n, n / WINDOW, mean, cv, float(burst)]

