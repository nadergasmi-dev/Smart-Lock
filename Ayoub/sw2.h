/* SW2 - defense anti-rejeu : commande signee  CMD:compteur:horodatage:hmac
 * Regles fixes, sans apprentissage : HMAC valide, horodatage dans la fenetre, compteur strictement
 * croissant (stocke en flash : un redemarrage ne rend pas une vieille commande valide). */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

typedef enum {
    SW2_OK = 0,
    SW2_NOT_SIGNED,        /* format CMD:ctr:ts:mac absent */
    SW2_BAD_SIGNATURE,     /* HMAC faux : message forge ou modifie */
    SW2_TIME_NOT_SYNCED,   /* horloge pas encore synchronisee : on refuse (reste ferme) */
    SW2_STALE_TIMESTAMP,   /* horodatage hors fenetre */
    SW2_REPLAY,            /* compteur deja vu */
    SW2_STORAGE_ERROR,     /* compteur non enregistre en flash : on refuse */
} sw2_result_t;

typedef struct {
    char     cmd[8];
    uint32_t ctr;
    int64_t  ts;
} sw2_cmd_t;

esp_err_t   sw2_init(void);                 /* charge le dernier compteur depuis la flash (NVS deja initialisee) */
bool        sw2_time_valid(void);           /* l'horloge a-t-elle ete synchronisee (SNTP) ? */
/* `msg` : chaine terminee par 0. `replay_check` = protection SW2 active (horodatage + compteur).
 * La signature HMAC est TOUJOURS verifiee, protection active ou non. */
sw2_result_t sw2_verify(const char *msg, bool replay_check, sw2_cmd_t *out);
const char *sw2_result_str(sw2_result_t r);
