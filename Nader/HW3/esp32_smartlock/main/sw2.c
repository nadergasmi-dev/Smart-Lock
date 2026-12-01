#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "esp_log.h"
#include "nvs.h"
#include "psa/crypto.h"
#include "sw2.h"
#include "smartlock_config.h"

static const char *TAG = "sw2";
static nvs_handle_t nvs = 0;
static uint32_t last_ctr = 0;
static bool key_load(void);            /* defini plus bas */

esp_err_t sw2_init(void)
{
    esp_err_t e = nvs_open("lock", NVS_READWRITE, &nvs);
    if (e != ESP_OK) { ESP_LOGE(TAG, "nvs_open: %s", esp_err_to_name(e)); return e; }
    if (nvs_get_u32(nvs, "ctr", &last_ctr) != ESP_OK) last_ctr = 0;
    ESP_LOGI(TAG, "dernier compteur accepte (flash) : %lu", (unsigned long)last_ctr);
    if (!key_load()) { ESP_LOGE(TAG, "cle HMAC non chargee (PSA)"); return ESP_FAIL; }
    return ESP_OK;
}

bool sw2_time_valid(void)
{
    return time(NULL) > 1000000000;       /* apres sept. 2001 = l'horloge a ete reglee */
}

/* HMAC-SHA256(KEY, msg) via l'API PSA Crypto (marche avec ESP-IDF 5.x ET 6.x : Mbed TLS 4 a retire
 * mbedtls_md_hmac). Comparaison en temps constant a la signature hex recue. */
static psa_key_id_t key_id = 0;

static bool key_load(void)
{
    if (psa_crypto_init() != PSA_SUCCESS) return false;
    psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&at, PSA_KEY_TYPE_HMAC);
    psa_set_key_bits(&at, strlen(SW2_KEY) * 8);
    psa_set_key_algorithm(&at, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    psa_set_key_usage_flags(&at, PSA_KEY_USAGE_SIGN_MESSAGE);
    return psa_import_key(&at, (const uint8_t *)SW2_KEY, strlen(SW2_KEY), &key_id) == PSA_SUCCESS;
}

static bool mac_ok(const char *msg, size_t n, const char *hex)
{
    uint8_t h[32];
    size_t hl = 0;
    char o[65];
    if (!key_id) return false;                            /* cle non chargee : on refuse */
    if (psa_mac_compute(key_id, PSA_ALG_HMAC(PSA_ALG_SHA_256), (const uint8_t *)msg, n,
                        h, sizeof h, &hl) != PSA_SUCCESS || hl != 32) return false;
    if (strlen(hex) != 64) return false;
    for (int i = 0; i < 32; i++) snprintf(o + 2 * i, 3, "%02x", h[i]);
    uint8_t d = 0;
    for (int i = 0; i < 64; i++) {
        char x = hex[i];
        if (x >= 'A' && x <= 'F') x = (char)(x + 32);     /* majuscules hex tolerees */
        d |= (uint8_t)(o[i] ^ x);
    }
    return d == 0;
}

sw2_result_t sw2_verify(const char *m, bool replay_check, sw2_cmd_t *out)
{
    char cmd[8] = "";
    unsigned long ctr = 0, ts = 0;
    const char *c = strrchr(m, ':');
    if (!c || sscanf(m, "%7[A-Z]:%lu:%lu:", cmd, &ctr, &ts) != 3) return SW2_NOT_SIGNED;
    if (!mac_ok(m, (size_t)(c - m), c + 1)) return SW2_BAD_SIGNATURE;

    if (replay_check) {                   /* regle SW2 : controles fixes, sans apprentissage */
        if (!sw2_time_valid()) return SW2_TIME_NOT_SYNCED;
        int64_t now = (int64_t)time(NULL);
        int64_t diff = now - (int64_t)ts;
        if (diff < 0) diff = -diff;
        if (diff > SW2_WINDOW_S) return SW2_STALE_TIMESTAMP;
        if ((uint32_t)ctr <= last_ctr) return SW2_REPLAY;
        /* on enregistre AVANT d'accepter : si la flash echoue, on reste ferme */
        if (nvs_set_u32(nvs, "ctr", (uint32_t)ctr) != ESP_OK || nvs_commit(nvs) != ESP_OK)
            return SW2_STORAGE_ERROR;
        last_ctr = (uint32_t)ctr;
    }
    if (out) { strcpy(out->cmd, cmd); out->ctr = (uint32_t)ctr; out->ts = (int64_t)ts; }
    return SW2_OK;
}

const char *sw2_result_str(sw2_result_t r)
{
    switch (r) {
    case SW2_OK:             return "ok";
    case SW2_NOT_SIGNED:     return "not a signed command";
    case SW2_BAD_SIGNATURE:  return "bad signature";
    case SW2_TIME_NOT_SYNCED:return "time not synced";
    case SW2_STALE_TIMESTAMP:return "stale timestamp";
    case SW2_REPLAY:         return "nonce already seen";
    default:                 return "storage error";
    }
}
