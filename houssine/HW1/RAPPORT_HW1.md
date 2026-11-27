# HW1 — Injection de commandes UART : attaque + défense

**Projet SmartLock** · tâche HW1 (matériel) · ESP32-S3
**Date :** 27/11/2026 · **Statut :** implémenté et validé sur le banc réel (H1–H4 ✅)

> Document de conception associé : [`HW1_DESIGN.md`](HW1_DESIGN.md). Ce rapport décrit
> l'**implémentation réelle** et les **résultats de test** (il corrige au passage l'hypothèse
> de port du document de conception : le canal de service est **COM4**, pas COM5 — voir §2).

**Référentiels** : CWE-306 (Missing Authentication for Critical Function) · CWE-420
(Unprotected Alternate Channel) · OWASP IoT 2018 I1 (Weak/Hardcoded interfaces) & I6
(Insecure physical interfaces).

---

## 1. Attaque visée

Un attaquant a un **accès physique** à l'ESP32-S3. Il branche son propre câble sur le port
**UART de service** de la carte et **injecte une commande privilégiée** (`OPEN`) directement,
sans aucune authentification, comme s'il était un client légitime. Sur beaucoup de serrures
connectées, l'interface de debug/service n'est pas protégée : c'est une porte dérobée matérielle.

**Scénario de démonstration :** le câble d'**alimentation + flash** reste branché seul et le
verrou fonctionne normalement ; l'attaquant arrive avec **un second câble** qu'il branche sur le
**2ᵉ port USB-C** de la carte, et tente d'ouvrir le verrou en tapant `OPEN`.

---

## 2. Le canal UART de service (point matériel important)

La carte ESP32-S3 expose **deux ports USB-C**, qui sont **deux canaux série différents** :

| Port physique | Puce / canal | Numéro COM | Rôle |
|---|---|---|---|
| « USB » | USB-Serial-JTAG natif (GPIO 19/20 internes) | **COM5** | Alimentation + flash + moniteur |
| « UART » | Pont **CH343** → **UART0** (GPIO 43 TXD0 / 44 RXD0) | **COM4** | **Canal de service = cible de l'attaque** |

Le firmware **lit les commandes sur UART0** (`uart_read_bytes` sur `UART_NUM_0`). Or UART0 est
câblé au pont CH343 = port « UART » = **COM4**. C'est là que l'attaquant branche son câble.
Le port COM5 (USB-JTAG) ne sert qu'à l'alim/flash et n'atteint **pas** UART0.

> ⚠️ **Piège rencontré au banc :** lancer l'attaque sur COM5 ne produit rien (« pas de CHALLENGE »),
> car COM5 ≠ UART0. Toute l'interaction HW1 se fait sur **COM4**.

- Les réponses du protocole sont préfixées **`HW1>`** pour être repérables parmi les logs `ESP_LOG`.
- Aucun GPIO supplémentaire : on réutilise la console UART0 existante.

---

## 3. Protocole de défense (challenge-réponse, secret partagé)

Secret `HW1_SECRET = "SMARTLOCK-UART"`, codé en dur dans le firmware **et** connu du client légitime.

```
Client                         Firmware (ESP32-S3)
  --- HELLO ----------------->  tire un nonce aléatoire 32 bits
  <-- HW1> CHALLENGE <nonce>    état -> AWAIT_AUTH
  --- AUTH <token> ---------->  token attendu = SHA-256("SMARTLOCK-UART:<nonce_hex>")[:8]
  <-- HW1> OK                   état -> AUTH valable 30 s   (ou HW1> DENIED si token faux)
  --- OPEN ------------------>  accepté SEULEMENT si AUTH non expiré
  <-- HW1> OPEN: ok            verrou ouvert (LED verte), jeton consommé (usage unique)
```

- **`token = SHA-256(HW1_SECRET + ":" + nonce_hex)`** tronqué aux **8 premiers caractères hex**.
- Sans le secret partagé, l'attaquant **ne peut pas calculer le token** → il ne passe jamais `AUTH`.
- Un humain ne peut pas calculer le token à la main : le flux légitime passe par `hw1_client.py`.

Exemple réel observé au banc : `CHALLENGE 2c5dd6f9` → `AUTH 3d07cae0` → `OK` → `OPEN: ok`.

---

## 4. Contre-mesure (quand la protection est active)

Un `OPEN` (ou `CLOSE`) **hors séquence** (sans `AUTH` valide) est traité comme une injection :

- réponse `HW1> DENIED: out-of-sequence` ; le verrou **reste fermé** ;
- **canal UART verrouillé 60 s** (cooldown) : toute commande renvoie `HW1> LOCKED` pendant ce délai ;
- **alerte locale** : LED **violette** clignotante + bip (réutilise `alert_until` / `badge_beep`) ;
- **alerte Pi** : publication sur `smartlock/door/denied` avec `reason="uart_injection"` →
  affichée dans le panneau **« Alertes récentes »** du dashboard (« Injection UART bloquee · HW1 »).

---

## 5. Bascule de protection (bouton dashboard)

Topic MQTT **`smartlock/protection/hw1`** (message **retenu**), piloté par le bouton
**« Injection de commandes UART (HW1) »** du dashboard.

| Protection HW1 | `OPEN` hors séquence |
|---|---|
| **ACTIVE** (défaut) | **refusé** → contre-mesure §4, verrou fermé |
| **DÉSACTIVÉE** | **accepté** directement → le verrou s'ouvre (version vulnérable, pour la démo) |

Active par défaut au démarrage et à chaque reconnexion (retenu), comme HW3.

---

## 6. Implémentation

| Fichier | Rôle |
|---|---|
| `Nader/HW3/esp32_smartlock/main/smartlock.c` | `uart_task` + machine à états `hw1_handle_line` + `hw1_expected_token` (mbedtls SHA-256) + `hw1_alert_injection` + abonnement `smartlock/protection/hw1` |
| `houssine/HW1/hw1_client.py` | client **légitime** (PC) : `HELLO → AUTH → OPEN` sur COM4 |
| `houssine/HW1/hw1_attack.py` | **attaque** : envoie `OPEN` brut sur COM4, sans dialogue |
| `Nader/SW3/sw3_server.py` | route `POST /api/hw1`, état `security.hw1`, libellé « Injection UART » + canal `UART` pour `reason=uart_injection`, panneau d'alertes |
| `Nader/SW3/web/admin.html` | bouton ON/OFF HW1 + panneau « Alertes récentes » |

**Robustesse des scripts PC** (`hw1_client.py` / `hw1_attack.py`) : ouverture du port **sans
auto-reset** (DTR/RTS désassertés avant l'`open`, sinon le CH343 redémarre l'ESP à chaque
connexion) + **ré-essai** de `HELLO`/`OPEN` le temps que la carte soit prête. Le client parse les
lignes `HW1>` au milieu des logs `ESP_LOG`.

---

## 7. Câblage / broches

Le canal HW1 **n'ajoute aucune broche** : il réutilise la console UART0.

| Signal | Broche ESP32-S3 | Vers |
|---|---|---|
| TXD0 | **GPIO 43** | pont CH343 → port USB « UART » (COM4) |
| RXD0 | **GPIO 44** | pont CH343 → port USB « UART » (COM4) |

(Les autres broches du verrou — LED WS2812 GPIO 48, buzzer GPIO 17, RC522 SPI GPIO 9/46/3/8/16 —
sont utilisées par les autres fonctions, pas par HW1.)

---

## 8. Résultats de test (banc réel, 27/11/2026)

| # | Scénario | Commande | Résultat obtenu |
|---|---|---|---|
| **H1** | Flux légitime | `python hw1_client.py --port COM4` | `CHALLENGE → AUTH → OK → OPEN: ok` — **verrou ouvert, LED verte** ✅ (3 runs fiables) |
| **H2** | Injection, HW1 **ON** | `python hw1_attack.py --port COM4` | `DENIED: out-of-sequence` — **LED violette + bip**, canal verrouillé 60 s (`LOCKED` ensuite), alerte **« Injection UART »** au dashboard ✅ |
| **H3** | Injection, HW1 **OFF** | bascule OFF puis `hw1_attack.py --port COM4` | `ATTAQUE REUSSIE : verrou OUVERT` — **montre la vulnérabilité sans la défense** ✅ |
| **H4** | Réactiver | bascule ON, `hw1_attack.py --port COM4` | de nouveau **refusé** ✅ |

**Validation de la défense** : seul un client connaissant le secret (donc capable de calculer le
token SHA-256) obtient l'ouverture ; une injection brute est refusée, signalée (LED + dashboard)
et pénalisée (cooldown 60 s).

---

## 9. Limites / notes

- La console UART0 sert **aussi** aux logs `ESP_LOG` : le client filtre les lignes `HW1>`.
- **Un seul programme** à la fois possède COM4 (moniteur **ou** client **ou** attaque).
- Le CH343 **redémarre l'ESP** à l'ouverture du port si DTR/RTS ne sont pas désassertés avant —
  géré dans les scripts (ouverture « quiet » + ré-essai).
- `SHA-256(secret‖nonce)` tronqué est un challenge-réponse **volontairement simple** ;
  **HMAC-SHA256** serait plus rigoureux (évolution possible). Le secret est codé en dur : à
  remplacer par une clé provisionnée en NVS pour un vrai produit.
- Pas de rejeu possible (nonce aléatoire par `HELLO`, jeton à usage unique de 30 s).

---

## 10. Utilisation (mémo)

```powershell
# Dépendance (une fois)
pip install pyserial

# Repérer le port UART0 (ligne CH343) :
#   Get-CimInstance Win32_PnPEntity | ? { $_.Name -match 'COM\d+' }

# Client LÉGITIME -> ouvre le verrou (même si HW1 ON)
python hw1_client.py --port COM4
python hw1_client.py --port COM4 --close     # referme

# ATTAQUE (injection OPEN sans dialogue)
python hw1_attack.py --port COM4
#   HW1 ON  -> DENIED + LED violette + alerte dashboard
#   HW1 OFF -> verrou ouvert (vulnérable)
```
