# HW1 — Défense anti-injection UART (conception)

**Projet SmartLock** · tâche HW1 (matériel) · ESP32-S3
**Date :** 26/11/2026

## 1. Attaque visée

Accès physique à l'ESP32 : l'attaquant se branche sur l'**UART de service** (la console
UART0, exposée via le pont USB-série de la carte = le port **COM5** de flashage) et **injecte
des commandes** comme `OPEN`, comme s'il venait d'un client légitime. Aujourd'hui le firmware
ne lit **aucune** commande série : HW1 ajoute ce canal **et** sa défense.

Référentiel : commande hors séquence / absence d'authentification sur une interface de service.

## 2. Canal

- Lecture des commandes sur **UART0** (driver UART installé, lignes terminées par `\n`).
- Les réponses du protocole sont préfixées **`HW1>`** pour être repérables parmi les logs `ESP_LOG`.
- Aucun nouveau GPIO (on réutilise la console existante).

## 3. Protocole (challenge-réponse, secret partagé)

Secret `HW1_SECRET` codé en dur dans le firmware **et** connu du client légitime.

1. `HELLO` → l'ESP tire un **nonce** aléatoire 32 bits → répond `HW1> CHALLENGE <nonce_hex>`.
   État → `AWAIT_AUTH`.
2. `AUTH <token>` avec **`token = SHA-256(HW1_SECRET + ":" + nonce_hex)`** tronqué aux
   **8 premiers caractères hex**. Correct → `HW1> OK`, état `AUTH` valable **30 s** ; faux → `HW1> DENIED`.
3. `OPEN` → accepté **seulement** si état `AUTH` (non expiré) → ouvre le verrou (`set_lock(true, "UART", ...)`),
   puis l'état retombe à `IDLE`.
4. `CLOSE` (optionnel) → referme le verrou si `AUTH`.

Un humain ne peut pas calculer le token à la main : le flux légitime passe par un script client
(`hw1_client.py`). L'attaquant, lui, tape `OPEN` directement.

## 4. Bascule de protection (bouton dashboard, comme HW3)

Topic MQTT **`smartlock/protection/hw1`** (message retenu), piloté par un bouton du dashboard.

| Protection HW1 | `OPEN` reçu hors séquence (sans AUTH) |
|---|---|
| **ACTIVE** (défaut) | **refusé** → contre-mesure (§5). Le verrou ne s'ouvre pas. |
| **DÉSACTIVÉE** | **accepté** directement → le verrou s'ouvre (version vulnérable du rapport). |

Active par défaut au démarrage et à chaque reconnexion (retenu), comme HW3.

## 5. Contre-mesure (protection active)

Un `OPEN` (ou commande privilégiée) hors séquence déclenche :
- réponse `HW1> DENIED: out-of-sequence` ; le verrou **ne s'ouvre pas** ;
- **UART verrouillé** : toute commande est ignorée pendant un **cooldown de 60 s**, puis
  `HELLO` est de nouveau accepté (« ré-authentification requise ») ;
- **alerte locale** : LED **violette** + bips (réutilise `alert_until` / `alert_beep`) ;
- **alerte Pi** : publication sur `smartlock/door/denied` avec `reason="uart_injection"`
  → visible dans le journal / dashboard.

## 6. Côté Raspberry Pi (dashboard)

- `sw3_server.py` : route `POST /api/hw1` (publie `smartlock/protection/hw1`, retenu),
  état `hw1_uart` exposé dans `/api/lock-state`, et libellé « Injection UART » pour
  `reason=uart_injection` dans le journal des refus.
- `web/admin.html` : un bouton ON/OFF calqué sur celui de HW3.

## 7. Livrables

| Fichier | Rôle |
|---|---|
| `Nader/HW3/esp32_smartlock/main/smartlock.c` | tâche UART + machine à états + contre-mesure + bascule |
| `houssine/HW1/hw1_client.py` | client légitime (PC) : `HELLO → AUTH → OPEN` sur COM5 |
| `houssine/HW1/hw1_attack.py` | attaque de démo : envoie `OPEN` brut sur COM5 |
| `houssine/HW1/HW1_DESIGN.md` | ce document |

## 8. Scénarios de démonstration

| # | Scénario | Action | Résultat attendu |
|---|---|---|---|
| H1 | Flux légitime | `python hw1_client.py --port COM5` | HELLO→CHALLENGE→AUTH→OPEN, **verrou ouvert** (LED verte) |
| H2 | Injection, protection **ON** | taper `OPEN` dans un moniteur série (ou `hw1_attack.py`) | `DENIED`, **LED violette** + bip, UART verrouillé 60 s, refus au dashboard |
| H3 | Injection, protection **OFF** | désactiver le bouton puis `OPEN` brut | **verrou ouvert** : montre la vulnérabilité |
| H4 | Réactiver | réactiver le bouton, `OPEN` brut | de nouveau refusé |

## 9. Limites / notes

- La console UART0 sert aussi aux logs `ESP_LOG` : le client parse les lignes `HW1>` au milieu des logs.
- Un seul programme à la fois possède COM5 (moniteur **ou** client **ou** flashage).
- Firmware déjà à ~92 % de la partition 2 Mo : surveiller la taille au build (SHA-256 via mbedtls, déjà inclus).
- SHA-256(secret‖nonce) est un challenge-réponse volontairement simple ; HMAC-SHA256 serait plus rigoureux (évolution possible).
