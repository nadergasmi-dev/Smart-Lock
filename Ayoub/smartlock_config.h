/* ============================================================================
 *  SmartLock - configuration SW2 (rejeu) + HW2 (intrusion)       [Ayoub]
 *  Le Wi-Fi, l'IP du Pi et les broches RFID/LED/buzzer restent en haut de smartlock.c.
 * ============================================================================ */
#pragma once

/* ---- SW2 : commandes signees  CMD:compteur:horodatage:hmac -------------------
 * Cle HMAC-SHA256 partagee avec le Pi. IMPORTANT : les octets de la cle sont les
 * CARACTERES de cette chaine (pas sa valeur hexadecimale decodee), comme dans le .ino.
 * Cote Pi :  hmac.new(KEY.encode(), msg.encode(), hashlib.sha256).hexdigest()
 * ATTENTION : ne pas publier la vraie cle dans un depot public. */
#define SW2_KEY        "2c8d4487b816de88edbde5f2f47bf99968e28ebfe248de2a0a80ba67dd32c84c"
#define SW2_WINDOW_S   10      /* ecart d'horloge accepte (secondes) */

/* Le dashboard actuel (sw3_server.py) envoie du JSON NON signe {"locked":false,...} sur
 * smartlock/door/cmd. 1 = ce JSON reste accepte tant que la protection SW2 est coupee
 *                         ET quand elle est active (le dashboard marche sans modification
 *                         du Pi, mais SW2 n'est alors qu'une protection du chemin signe).
 *     0 = avec SW2 active, une ouverture JSON non signee est REFUSEE : seules les commandes
 *         signees ouvrent (il faut alors que le Pi signe ses OPEN, voir PI_SIDE_PATCH.md). */
#define SW2_ALLOW_LEGACY_JSON_OPEN  1

/* ---- HW2 : bouton d'intrusion ------------------------------------------------ */
#define HW2_GPIO         4     /* bouton vers GND (pull-up interne), front descendant */
#define HW2_DEBOUNCE_MS  50
/* 1 = l'etat "scelle" survit a un redemarrage (sinon l'intrus coupe le courant pour
 *     deverrouiller). Il faut alors un RESET signe du Pi pour lever le scelle.
 * 0 = le scelle ne survit PAS a un redemarrage : couper/rallumer l'ESP32 (ou un RESET
 *     signe) suffit a revenir au fonctionnement normal. Choisi pour les demos : pas de
 *     paralysie si le RESET signe n'est pas disponible. */
#define HW2_PERSIST_SEAL 0
