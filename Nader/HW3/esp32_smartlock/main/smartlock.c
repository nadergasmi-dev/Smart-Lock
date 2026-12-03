/* ============================================================================
 *  SmartLock - Firmware ESP32-S3 (le VERROU) - version ESP-IDF v5.x
 * ============================================================================
 *  REGLE DE CONCEPTION : seul le verrou decide.
 *    - le Pi (dashboard) PUBLIE une DEMANDE sur smartlock/door/cmd
 *    - l'ESP32 verifie que ses controles sont prets, accepte ou refuse
 *    - il publie l'etat REEL sur smartlock/door/state (retenu)
 *    - au demarrage le verrou est FERME et refuse tout tant que l'init n'est
 *      pas finie (protege contre HW3 : un brownout ne doit pas ouvrir la porte)
 *
 *  LED RGB adressable (WS2812) integree :  VERT   = ouvert
 *                                          ROUGE  = ferme (verrouille)
 *                                          BLEU clignotant   = connexion Wi-Fi
 *                                          VIOLET clignotant = ALERTE securite
 *                                            (attaque detectee : topic smartlock/alerts)
 *  Buzzer (GPIO 17, HAS_BUZZER) : 3 bips a chaque alerte securite (smartlock/alerts),
 *                                  1 court bip quand une carte d'attaque est refusee.
 *
 *  Lecteur de badge RC522 : VRAI BADGE (cle secrete SLOCK1)  -> ouvre (vert)
 *                           CARTE D'ATTAQUE (cle d'usine)     -> refusee (violet) si HW3 active,
 *                                                                ouvre (vert) si HW3 desactivee
 *  (bouton "Protection badge clone (HW3)" du dashboard -> topic smartlock/protection/hw3)
 *
 *  SW2 (rejeu) : OPEN / RESET signes  CMD:compteur:horodatage:hmac  sur smartlock/door/cmd
 *                (module sw2.c ; horloge par SNTP ; compteur en flash)
 *  HW2 (intrusion) : bouton GPIO4 -> interruption -> verrouillage immediat + SCELLE (LED BLEUE fixe).
 *                Plus aucune ouverture (MQTT, badge, UART) tant qu'un RESET signe n'a pas leve le scelle.
 *                (module hw2.c ; bascules dashboard : smartlock/protection/sw2 et /hw2 ;
 *                 intrusion simulee depuis le Pi : smartlock/sim/hw2)
 * ============================================================================ */

#include <string.h>
#include <strings.h>
#include <stdio.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "nvs_flash.h"
#include "mqtt_client.h"
#include "led_strip.h"
#include "cJSON.h"
#include "rc522.h"
#include <inttypes.h>
#include "esp_random.h"
#include "driver/uart.h"
#include "psa/crypto.h"
#include <time.h>
#include <sys/time.h>
#include "freertos/semphr.h"
#include "esp_netif_sntp.h"
#include "esp_sntp.h"
#include "smartlock_config.h"   /* SW2 / HW2 */
#include "sw2.h"
#include "hw2.h"

/* ----------------------------------------------------------- A CONFIGURER */
#define WIFI_SSID   "Android"            /* <-- nom de ton reseau Wi-Fi      */
#define WIFI_PASS   "11111111"           /* <-- mot de passe Wi-Fi           */
#define PI_IP       "10.18.90.51"      /* <-- IP du Raspberry Pi (broker)  */
/* Puissance d'emission Wi-Fi, en quarts de dBm (34 = 8,5 dBm ; max 80 = 20 dBm).
 * Les cartes ESP32-S3 clones emettent un signal deforme a pleine puissance : le
 * telephone ne recoit plus les demandes de connexion (raisons 2 / 4 / 15).
 * Si la connexion reste difficile, essayer 44, 52 ou 60.                         */
#define WIFI_TX_POWER 34
#define LED_GPIO    48                   /* 48 sur DevKitC-1 ; 38 sur certains clones */
#define AUTO_RELOCK_US (120ULL * 1000000ULL)  /* refermeture auto : 2 minutes */
/* Alerte securite : a la reception d'un message sur smartlock/alerts, la LED passe au
 * VIOLET clignotant (+ bips buzzer) pendant ce temps, puis revient a vert/rouge. */
#define ALERT_SHOW_US  (8ULL * 1000000ULL)    /* duree d'affichage d'une alerte : 8 s */
/* Buzzer : mettre HAS_BUZZER a 1 si un buzzer est branche sur BUZZER_GPIO. Pilote en
 * PWM (LEDC) -> marche avec un buzzer passif comme actif. Choisir une broche LIBRE (pas
 * une broche deja prise par le RC522 / l'OLED / le bouton). HAS_BUZZER a 0 = pas de son. */
/* Deja active : tant que rien n'est branche sur GPIO 17, le signal ne fait rien.
 * Le jour ou le buzzer est branche (+ sur GPIO 17, - sur GND), il sonne sans recompiler. */
#define HAS_BUZZER     1
#define BUZZER_GPIO    17
#define BUZZER_FREQ_HZ 2700                    /* frequence du bip (Hz) */
/* Lecteur RFID RC522 (SPI). Alimentation sur 3V3 et GND de la carte, JAMAIS sur un GPIO. */
#define RC522_SDA   9
#define RC522_SCK   46
#define RC522_MOSI  3
#define RC522_MISO  8
#define RC522_RST   16                        /* IRQ (GPIO 18) : non utilise */
/* Badges : memes valeurs que card_tool. Le verrou lit le secteur 1 de la carte :
 *   VRAI BADGE      : s'ouvre avec la cle secrete SLOCK1 + bloc 4 = "BADGE-001"
 *   CARTE D'ATTAQUE : bloc 4 = "BADGE-001" recopie, mais cle d'usine (pas la cle secrete)
 * Protection HW3 (bouton du dashboard, topic smartlock/protection/hw3) :
 *   ACTIVE    -> seule la cle secrete compte : la carte d'attaque est REFUSEE (LED violette)
 *   DESACTIVE -> on ne regarde que le contenu du bloc 4 : la carte d'attaque OUVRE (LED verte) */
#define BADGE_BLOCK 4
static const uint8_t K_SECRET[6]    = { 0x53, 0x4C, 0x4F, 0x43, 0x4B, 0x31 };   /* "SLOCK1" */
static const uint8_t KEY_FACTORY[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
static const uint8_t BADGE_DATA[16] = { 'B','A','D','G','E','-','0','0','1' };  /* + zeros */
#define TOPIC_HW3 "smartlock/protection/hw3"
/* ---- HW1 : defense anti-injection sur l'UART de service (console UART0) ----------
 * L'attaquant branche un moniteur serie sur la console (COM5) et tape OPEN. Le verrou
 * exige un dialogue HELLO -> CHALLENGE -> AUTH avant tout OPEN. Une commande hors
 * sequence est une injection : refus + LED violette + canal verrouille + alerte au Pi.
 * Bascule du dashboard (comme HW3) sur le topic smartlock/protection/hw1 :
 *   ACTIVE    -> dialogue exige ; OPEN hors sequence REFUSE
 *   DESACTIVE -> OPEN accepte directement (version vulnerable, pour la demo)            */
#define UART_CMD        UART_NUM_0            /* la console = l'UART de service exposee */
#define HW1_SECRET      "SMARTLOCK-UART"      /* secret partage avec hw1_client.py */
#define HW1_AUTH_US     (30ULL * 1000000ULL)  /* validite d'une auth reussie : 30 s */
#define HW1_LOCK_US     (60ULL * 1000000ULL)  /* cooldown apres injection detectee : 60 s */
#define TOPIC_HW1_UART  "smartlock/protection/hw1"
/* ---- SW2 / HW2 (Ayoub) : bascules du dashboard (retenues) + intrusion simulee --------- */
#define TOPIC_SW2       "smartlock/protection/sw2"
#define TOPIC_HW2       "smartlock/protection/hw2"
#define TOPIC_SIM_HW2   "smartlock/sim/hw2"
#define TOPIC_ALERTS    "smartlock/alerts"
/* ------------------------------------------------------------------------- */

static const char *TAG = "smartlock";

static led_strip_handle_t strip;
static esp_mqtt_client_handle_t mqtt = NULL;
static EventGroupHandle_t wifi_events;
#define WIFI_CONNECTED_BIT BIT0

static bool controls_ready = false;   /* tant que faux, toute demande est REFUSEE */
static bool is_open = false;          /* etat reel du verrou */
static int64_t opened_at = 0;     /* instant de l'ouverture (us), pour l'auto-verrou */
static volatile bool mqtt_up = false;     /* lien avec le Pi actif ? */
static volatile int64_t mqtt_down_since = 0;  /* depuis quand le lien est coupe (us) */
#define NET_RESET_US   (60ULL  * 1000000ULL)  /* lien coupe 1 min  -> on relance le Wi-Fi */
#define NET_REBOOT_US  (300ULL * 1000000ULL)  /* lien coupe 5 min  -> redemarrage (repart FERME) */

/* etat d'alerte securite (pilote la LED violette + les bips du buzzer) */
static volatile int64_t alert_until = 0;      /* LED violette jusqu'a cet instant (us) */
static volatile bool alert_beep = false;      /* un train de bips est demande */
enum { BEEP_NONE = 0, BEEP_OK, BEEP_DENIED, BEEP_ATTACK };
static volatile uint8_t badge_beep = BEEP_NONE;   /* son demande par la tache RFID */
static bool rfid_ok = false;                  /* RC522 detecte au demarrage ? */
static volatile bool hw3_protection = true;   /* ACTIVE par defaut (si le Pi ne dit rien) */
static volatile bool hw1_protection = true;   /* HW1 (injection UART) : ACTIVE par defaut */
static volatile bool sw2_protection = true;   /* SW2 (rejeu) : ACTIVE par defaut */
static volatile bool hw2_protection = true;   /* HW2 (intrusion) : ACTIVE par defaut */
static SemaphoreHandle_t lock_mtx;            /* protege is_open / scelle entre les taches */
static void publish_denied(const char *reason, const char *uid);   /* defini plus bas */

/* ----------------------------------------------------------------- LED */
static void led_show(void)
{
    if (hw2_is_sealed()) led_strip_set_pixel(strip, 0, 0, 0, 150);   /* BLEU fixe = scelle apres intrusion (HW2) */
    else if (is_open)    led_strip_set_pixel(strip, 0, 0, 150, 60);    /* vert  = ouvert */
    else                 led_strip_set_pixel(strip, 0, 200, 30, 20);   /* rouge = ferme  */
    led_strip_refresh(strip);
}

static void led_wifi_blink(void)
{
    led_strip_set_pixel(strip, 0, 0, 0, 60);  led_strip_refresh(strip);   /* bleu */
    vTaskDelay(pdMS_TO_TICKS(150));
    led_strip_clear(strip);
    vTaskDelay(pdMS_TO_TICKS(150));
}

static void led_init(void)
{
    led_strip_config_t strip_cfg = {
        .strip_gpio_num = LED_GPIO,
        .max_leds = 1,
        .led_model = LED_MODEL_WS2812,
        .flags.invert_out = false,
    };
    led_strip_rmt_config_t rmt_cfg = {
        .resolution_hz = 10 * 1000 * 1000,   /* 10 MHz */
    };
    ESP_ERROR_CHECK(led_strip_new_rmt_device(&strip_cfg, &rmt_cfg, &strip));
    led_strip_clear(strip);
}

/* ----------------------------------------------------------------- Buzzer (optionnel) */
#if HAS_BUZZER
#include "driver/ledc.h"
#define BUZZER_MODE    LEDC_LOW_SPEED_MODE
#define BUZZER_TIMER   LEDC_TIMER_0
#define BUZZER_CHANNEL LEDC_CHANNEL_0

static void buzzer_init(void)
{
    ledc_timer_config_t t = {
        .speed_mode      = BUZZER_MODE,
        .timer_num       = BUZZER_TIMER,
        .duty_resolution = LEDC_TIMER_10_BIT,
        .freq_hz         = BUZZER_FREQ_HZ,
        .clk_cfg         = LEDC_AUTO_CLK,
    };
    ESP_ERROR_CHECK(ledc_timer_config(&t));
    ledc_channel_config_t c = {
        .speed_mode = BUZZER_MODE,
        .channel    = BUZZER_CHANNEL,
        .timer_sel  = BUZZER_TIMER,
        .gpio_num   = BUZZER_GPIO,
        .duty       = 0,                 /* silencieux au repos */
        .hpoint     = 0,
    };
    ESP_ERROR_CHECK(ledc_channel_config(&c));
}

static void buzzer_tone(bool on)
{
    ledc_set_duty(BUZZER_MODE, BUZZER_CHANNEL, on ? 512 : 0);   /* 50% = son, 0 = silence */
    ledc_update_duty(BUZZER_MODE, BUZZER_CHANNEL);
}

static void buzzer_beeps(void)         /* 3 bips courts : signature sonore d'une alerte */
{
    for (int i = 0; i < 3; i++) {
        buzzer_tone(true);  vTaskDelay(pdMS_TO_TICKS(120));
        buzzer_tone(false); vTaskDelay(pdMS_TO_TICKS(90));
    }
}

/* sons du lecteur de badge :
 *   BEEP_OK     : tic tres bref (60 ms)        -> badge accepte
 *   BEEP_ATTACK : un court bip franc (200 ms)  -> carte d'attaque refusee (HW3)
 *   BEEP_DENIED : un bip long (600 ms)         -> carte inconnue                */
static void buzzer_badge(uint8_t kind)
{
    int ms = kind == BEEP_OK ? 60 : kind == BEEP_ATTACK ? 200 : 600;
    buzzer_tone(true);
    vTaskDelay(pdMS_TO_TICKS(ms));
    buzzer_tone(false);
}
#else
static void buzzer_init(void) {}
static void buzzer_beeps(void) {}
static void buzzer_badge(uint8_t kind) { (void)kind; }
#endif

/* ----------------------------------------------------------------- tache LED (seule a piloter la bande)
 * Priorite d'affichage : ALERTE securite (violet clignotant) > etat du verrou (vert / rouge).
 * Centraliser l'affichage ici evite que deux taches ecrivent la bande en meme temps. */
static void led_task(void *arg)
{
    bool blink = false;
    for (;;) {
        if (alert_beep) { alert_beep = false; buzzer_beeps(); }   /* bips a chaque nouvelle alerte */
        if (badge_beep) { uint8_t k = badge_beep; badge_beep = 0; buzzer_badge(k); }
        if (esp_timer_get_time() < alert_until) {                 /* alerte en cours */
            blink = !blink;
            if (blink) led_strip_set_pixel(strip, 0, 150, 0, 150);  /* VIOLET = attaque detectee */
            else       led_strip_clear(strip);
            led_strip_refresh(strip);
            vTaskDelay(pdMS_TO_TICKS(180));
        } else {
            led_show();                                           /* etat normal : vert / rouge */
            vTaskDelay(pdMS_TO_TICKS(200));
        }
    }
}

/* ----------------------------------------------------------------- etat du verrou */
static void publish_state(const char *method, const char *by)
{
    if (!mqtt) return;
    char msg[128];
    snprintf(msg, sizeof(msg), "{\"locked\":%s,\"method\":\"%s\",\"by\":\"%s\"}",
             is_open ? "false" : "true", method, by);
    esp_mqtt_client_publish(mqtt, "smartlock/door/state", msg, 0, 1, 1);  /* qos1, retenu */
}

/* Point de passage UNIQUE de toute ouverture (MQTT, badge, UART) : le scelle HW2 est verifie ici,
 * donc aucun canal ne peut le contourner. Retourne false si l'ouverture est refusee. */
static bool set_lock(bool open, const char *method, const char *by)
{
    xSemaphoreTake(lock_mtx, portMAX_DELAY);
    if (open && hw2_is_sealed()) {
        xSemaphoreGive(lock_mtx);
        ESP_LOGW(TAG, "ouverture REFUSEE (%s) : verrou scelle apres intrusion", method);
        publish_denied("sealed", "-");
        return false;
    }
    is_open = open;
    if (open) opened_at = esp_timer_get_time();
    xSemaphoreGive(lock_mtx);
    /* la LED est pilotee par led_task : l'etat vert/rouge est pris au prochain rafraichissement */
    publish_state(method, by);
    ESP_LOGI(TAG, "verrou -> %s (%s)", open ? "OUVERT" : "FERME", method);
    return true;
}

/* ----------------------------------------------------------------- SW2 / HW2 : evenements securite */
/* Alerte locale (LED violette + bips, marche meme hors ligne) + message au Pi :
 *   - smartlock/door/denied : {"reason":...}  -> journal "Refuse" du dashboard (comme HW1 / HW3)
 *   - smartlock/alerts      : {"type":"SW2_replay"|"HW2_intrusion","reason":...,"ts":...}  (format du .ino)
 * "src":"esp32s3" evite que l'ESP32 rejoue sa propre alerte recue en retour. */
static void security_event(const char *type, const char *code, const char *why)
{
    alert_until = esp_timer_get_time() + (int64_t)ALERT_SHOW_US;
    alert_beep = true;
    ESP_LOGW(TAG, "ALERT %s: %s", type, why);
    publish_denied(code, "-");
    if (mqtt) {
        char b[160];
        snprintf(b, sizeof(b), "{\"type\":\"%s\",\"reason\":\"%s\",\"ts\":%lld,\"src\":\"esp32s3\"}",
                 type, why, (long long)time(NULL));
        esp_mqtt_client_publish(mqtt, TOPIC_ALERTS, b, 0, 1, 0);
    }
}

/* commande signee  CMD:compteur:horodatage:hmac   ex. OPEN:42:1764400000:ab12... */
static void handle_signed_cmd(const char *data, int len)
{
    char m[160];
    if (len <= 0 || len >= (int)sizeof(m)) { publish_denied("bad_command", "-"); return; }
    memcpy(m, data, len);
    m[len] = '\0';

    sw2_cmd_t c;
    sw2_result_t r = sw2_verify(m, sw2_protection, &c);
    switch (r) {
    case SW2_OK:
        break;
    case SW2_NOT_SIGNED:
        ESP_LOGW(TAG, "IGNORED: not a signed command");
        publish_denied("bad_command", "-");
        return;
    case SW2_BAD_SIGNATURE:
        ESP_LOGW(TAG, "REJECTED: bad signature");
        publish_denied("bad_signature", "-");
        return;
    case SW2_TIME_NOT_SYNCED:               /* pas une attaque : l'horloge n'est pas encore prete */
        ESP_LOGW(TAG, "REJECTED: horloge pas encore synchronisee (SNTP)");
        publish_denied("time_not_synced", "-");
        return;
    case SW2_STORAGE_ERROR:
        ESP_LOGE(TAG, "REJECTED: compteur non enregistre en flash");
        publish_denied("storage_error", "-");
        return;
    default:                                /* SW2_STALE_TIMESTAMP / SW2_REPLAY */
        /* Rejeu detecte : on n'alerte (LED violette + buzzer) QUE si la protection SW2
         * est active. Protection desactivee = aucune alerte, aucune LED : le rejeu est
         * simplement ignore (demo "version vulnerable" sans fausse alarme). */
        if (sw2_protection)
            security_event("SW2_replay", "sw2_replay", sw2_result_str(r));
        else
            ESP_LOGW(TAG, "rejeu ignore (protection SW2 desactivee)");
        return;
    }

    if (strcmp(c.cmd, "RESET") == 0) {
        hw2_unseal();
        ESP_LOGW(TAG, "SEAL CLEARED (RESET signe #%lu)", (unsigned long)c.ctr);
    } else if (strcmp(c.cmd, "OPEN") == 0) {
        set_lock(true, "remote", "Pi");     /* refuse tout seul si scelle */
    } else {
        ESP_LOGW(TAG, "commande signee inconnue : %s", c.cmd);
    }
}

/* ----------------------------------------------------------------- MQTT */
static void handle_cmd(const char *data, int len)
{
    if (!controls_ready) {                 /* init pas finie : on refuse, on reste ferme */
        esp_mqtt_client_publish(mqtt, "smartlock/door/denied",
                                "{\"reason\":\"controls_not_ready\"}", 0, 1, 0);
        return;
    }
    /* SW2 : une commande signee n'est pas du JSON (OPEN:42:1764400000:ab12...) */
    if (len > 0 && data[0] != '{') { handle_signed_cmd(data, len); return; }
    /* payload envoye par le Pi (json.dumps) : {"locked": true|false, "by": "...", "ts": ...} */
    cJSON *root = cJSON_ParseWithLength(data, len);
    const cJSON *locked = root ? cJSON_GetObjectItem(root, "locked") : NULL;
    if (!cJSON_IsBool(locked)) {            /* commande illisible : on ne touche a rien */
        ESP_LOGW(TAG, "commande ignoree (JSON invalide) : %.*s", len, data);
        esp_mqtt_client_publish(mqtt, "smartlock/door/denied",
                                "{\"reason\":\"bad_command\"}", 0, 1, 0);
        cJSON_Delete(root);
        return;
    }
    bool want_locked = cJSON_IsTrue(locked);
    const cJSON *by = cJSON_GetObjectItem(root, "by");
    char who[32] = "Application";
    if (cJSON_IsString(by) && by->valuestring[0]) {
        strncpy(who, by->valuestring, sizeof(who) - 1);
        who[sizeof(who) - 1] = '\0';
    }
    cJSON_Delete(root);

#if !SW2_ALLOW_LEGACY_JSON_OPEN
    if (!want_locked && sw2_protection) {   /* SW2 actif : seule une commande SIGNEE ouvre */
        ESP_LOGW(TAG, "ouverture JSON non signee refusee (SW2 actif)");
        publish_denied("unsigned_open", "-");
        return;
    }
#endif
    set_lock(!want_locked, "distance", who);   /* refuse tout seul si scelle (HW2) */
}

/* une alerte securite est arrivee (SW1 flood, SW3 brute-force...) : LED violette + bips.
 * Le verrou ne s'ouvre JAMAIS sur une alerte : c'est un signal, pas une commande. */
static void on_alert(const char *data, int len)
{
    char t[200];
    int n = len < (int)sizeof(t) - 1 ? len : (int)sizeof(t) - 1;
    memcpy(t, data, n); t[n] = '\0';
    if (strstr(t, "\"src\":\"esp32s3\"")) return;   /* notre propre alerte : deja signalee localement */
    alert_until = esp_timer_get_time() + (int64_t)ALERT_SHOW_US;
    alert_beep = true;
    ESP_LOGW(TAG, "ALERTE securite -> LED violette + buzzer : %.*s", len, data);
}

/* le dashboard active / desactive la protection HW3 : {"enabled": true|false} (retenu) */
static void on_hw3(const char *data, int len)
{
    cJSON *root = cJSON_ParseWithLength(data, len);
    const cJSON *en = root ? cJSON_GetObjectItem(root, "enabled") : NULL;
    if (cJSON_IsBool(en)) {
        hw3_protection = cJSON_IsTrue(en);
        ESP_LOGW(TAG, "protection HW3 %s", hw3_protection ? "ACTIVE (cle secrete exigee)"
                                                         : "DESACTIVEE (carte d'attaque acceptee)");
    }
    cJSON_Delete(root);
}

/* le dashboard active / desactive la protection HW1 (injection UART) : {"enabled": true|false} */
static void on_hw1_uart(const char *data, int len)
{
    cJSON *root = cJSON_ParseWithLength(data, len);
    const cJSON *en = root ? cJSON_GetObjectItem(root, "enabled") : NULL;
    if (cJSON_IsBool(en)) {
        hw1_protection = cJSON_IsTrue(en);
        ESP_LOGW(TAG, "protection HW1 (UART) %s", hw1_protection ? "ACTIVE (dialogue exige)"
                                                               : "DESACTIVEE (OPEN direct accepte)");
    }
    cJSON_Delete(root);
}

/* bascule dashboard : {"enabled": true|false} (Nader/Houssine) ou texte brut "true"/"false" (.ino) */
static bool parse_flag(const char *data, int len, bool *out)
{
    bool ok = false;
    cJSON *root = cJSON_ParseWithLength(data, len);
    const cJSON *en = cJSON_IsObject(root) ? cJSON_GetObjectItem(root, "enabled") : NULL;
    if (cJSON_IsBool(en)) { *out = cJSON_IsTrue(en); ok = true; }
    cJSON_Delete(root);
    if (!ok) {
        char t[16];
        int n = len < (int)sizeof(t) - 1 ? len : (int)sizeof(t) - 1;
        memcpy(t, data, n); t[n] = '\0';
        if (strstr(t, "true"))       { *out = true;  ok = true; }
        else if (strstr(t, "false")) { *out = false; ok = true; }
    }
    return ok;
}

static void on_sw2(const char *data, int len)
{
    bool v;
    if (parse_flag(data, len, &v)) {
        sw2_protection = v;
        ESP_LOGW(TAG, "SW2 DEFENSE %s", v ? "ON" : "OFF (rejeu accepte, signature toujours verifiee)");
    }
}

static void on_hw2(const char *data, int len)
{
    bool v;
    if (parse_flag(data, len, &v)) {
        hw2_protection = v;
        ESP_LOGW(TAG, "HW2 DEFENSE %s", v ? "ON" : "OFF (intrusion ignoree)");
    }
}

static bool topic_is(const esp_mqtt_event_handle_t e, const char *t)
{
    return e->topic_len == (int)strlen(t) && strncmp(e->topic, t, e->topic_len) == 0;
}

static void mqtt_event_handler(void *args, esp_event_base_t base, int32_t id, void *data)
{
    esp_mqtt_event_handle_t e = data;
    switch ((esp_mqtt_event_id_t)id) {
    case MQTT_EVENT_CONNECTED:
        ESP_LOGI(TAG, "MQTT connecte au broker %s", PI_IP);
        mqtt_up = true;
        esp_mqtt_client_subscribe(mqtt, "smartlock/door/cmd", 1);
        esp_mqtt_client_subscribe(mqtt, "smartlock/alerts", 1);   /* alertes securite -> LED violette + buzzer */
        esp_mqtt_client_subscribe(mqtt, TOPIC_HW3, 1);            /* bouton protection HW3 du dashboard */
        esp_mqtt_client_subscribe(mqtt, TOPIC_HW1_UART, 1);       /* bouton protection HW1 (UART) du dashboard */
        esp_mqtt_client_subscribe(mqtt, TOPIC_SW2, 1);            /* bouton protection SW2 (rejeu) */
        esp_mqtt_client_subscribe(mqtt, TOPIC_HW2, 1);            /* bouton protection HW2 (intrusion) */
        esp_mqtt_client_subscribe(mqtt, TOPIC_SIM_HW2, 1);        /* intrusion simulee depuis le Pi */
        publish_state("boot", "Systeme");   /* annonce l'etat reel (ferme) au demarrage */
        break;
    case MQTT_EVENT_DATA:
        if (e->topic_len == (int)strlen("smartlock/door/cmd") &&
            strncmp(e->topic, "smartlock/door/cmd", e->topic_len) == 0) {
            handle_cmd(e->data, e->data_len);
        } else if (e->topic_len == (int)strlen("smartlock/alerts") &&
                   strncmp(e->topic, "smartlock/alerts", e->topic_len) == 0) {
            on_alert(e->data, e->data_len);
        } else if (e->topic_len == (int)strlen(TOPIC_HW3) &&
                   strncmp(e->topic, TOPIC_HW3, e->topic_len) == 0) {
            on_hw3(e->data, e->data_len);
        } else if (e->topic_len == (int)strlen(TOPIC_HW1_UART) &&
                   strncmp(e->topic, TOPIC_HW1_UART, e->topic_len) == 0) {
            on_hw1_uart(e->data, e->data_len);
        } else if (topic_is(e, TOPIC_SW2)) {
            on_sw2(e->data, e->data_len);
        } else if (topic_is(e, TOPIC_HW2)) {
            on_hw2(e->data, e->data_len);
        } else if (topic_is(e, TOPIC_SIM_HW2)) {
            ESP_LOGW(TAG, "intrusion SIMULEE par le Pi");
            hw2_trigger_sim();
        }
        break;
    case MQTT_EVENT_DISCONNECTED:
        if (mqtt_up) {                     /* on note le debut de la coupure une seule fois */
            mqtt_up = false;
            mqtt_down_since = esp_timer_get_time();
        }
        ESP_LOGW(TAG, "MQTT deconnecte, reconnexion auto...");
        break;
    default:
        break;
    }
}

static void mqtt_start(void)
{
    esp_mqtt_client_config_t cfg = {
        .broker.address.uri = "mqtt://" PI_IP ":1883",
        .credentials.client_id = "esp32s3",
        .session.keepalive = 30,           /* detecte vite une coupure */
    };
    mqtt_down_since = esp_timer_get_time();
    mqtt = esp_mqtt_client_init(&cfg);
    esp_mqtt_client_register_event(mqtt, ESP_EVENT_ANY_ID, mqtt_event_handler, NULL);
    esp_mqtt_client_start(mqtt);           /* gere seul la reconnexion */
}

/* ----------------------------------------------------------------- Wi-Fi */
static void wifi_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_event_sta_disconnected_t *d = (wifi_event_sta_disconnected_t *)data;
        /* 2=AUTH_EXPIRE (le point d'acces ne repond pas), 4=ASSOC_EXPIRE,
           15=echec echange de cles, 201=reseau introuvable */
        ESP_LOGW(TAG, "Wi-Fi deconnecte, raison=%d, rssi=%d", d->reason, d->rssi);
        xEventGroupClearBits(wifi_events, WIFI_CONNECTED_BIT);
        esp_wifi_connect();                /* reconnexion auto */
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *ev = (ip_event_got_ip_t *)data;
        ESP_LOGI(TAG, "Wi-Fi connecte, IP obtenue : " IPSTR, IP2STR(&ev->ip_info.ip));
        xEventGroupSetBits(wifi_events, WIFI_CONNECTED_BIT);
    } else if (base == IP_EVENT && id == IP_EVENT_STA_LOST_IP) {
        ESP_LOGW(TAG, "adresse IP perdue");
        xEventGroupClearBits(wifi_events, WIFI_CONNECTED_BIT);
    }
}

static void wifi_start(void)
{
    wifi_events = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t ic = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&ic));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                                        wifi_event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                                        wifi_event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_LOST_IP,
                                                        wifi_event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));   /* pas de vieille config en flash */
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    wifi_config_t wc = { 0 };
    strncpy((char *)wc.sta.ssid, WIFI_SSID, sizeof(wc.sta.ssid));
    strncpy((char *)wc.sta.password, WIFI_PASS, sizeof(wc.sta.password));
    wc.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;      /* le hotspot change parfois de canal */
    wc.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    wc.sta.pmf_cfg.capable = true;                   /* compatible WPA2 et WPA3 */
    wc.sta.pmf_cfg.required = false;
    wc.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    ESP_ERROR_CHECK(esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW20));     /* 20 MHz : plus robuste */
    ESP_ERROR_CHECK(esp_wifi_start());
    /* puissance d'emission reduite : voir WIFI_TX_POWER en haut du fichier */
    ESP_ERROR_CHECK(esp_wifi_set_max_tx_power(WIFI_TX_POWER));
    /* Pas de mise en veille radio : le verrou est alimente en continu, et la veille fait
       perdre les beacons / PING MQTT avec les hotspots de telephone (bcn_timeout, No PING_RESP) */
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));

    /* attend la connexion, LED bleue clignotante pendant ce temps */
    while (!(xEventGroupGetBits(wifi_events) & WIFI_CONNECTED_BIT)) {
        led_wifi_blink();
    }
}

/* ----------------------------------------------------------------- tache auto-verrou */
static void relock_task(void *arg)
{
    for (;;) {
        /* refermeture decidee par le verrou lui-meme, pas par le Pi */
        if (is_open && (esp_timer_get_time() - opened_at) > (int64_t)AUTO_RELOCK_US) {
            set_lock(false, "auto", "Systeme");
        }
        /* chien de garde reseau : si le Pi reste injoignable, on relance le Wi-Fi
           (nouvelle adresse IP), puis en dernier recours on redemarre. Sans danger :
           au redemarrage le verrou repart toujours FERME. */
        static bool wifi_reset_done = false;
        if (mqtt_up) {
            wifi_reset_done = false;
        } else {
            int64_t down = esp_timer_get_time() - mqtt_down_since;
            if (down > (int64_t)NET_REBOOT_US) {
                ESP_LOGE(TAG, "Pi injoignable depuis 5 min -> redemarrage");
                esp_restart();
            } else if (down > (int64_t)NET_RESET_US && !wifi_reset_done) {
                ESP_LOGW(TAG, "Pi injoignable depuis 1 min -> on relance le Wi-Fi");
                wifi_reset_done = true;
                esp_wifi_disconnect();     /* le handler se reconnecte et redemande une IP */
            }
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}

/* ----------------------------------------------------------------- tache RFID (RC522) */
typedef enum { CARD_REAL, CARD_CLONE, CARD_UNKNOWN, CARD_NOT_CLASSIC } card_kind_t;

/* ouvre le secteur 1 avec `key` et compare le bloc 4 a "BADGE-001".
 * `fresh` : la carte vient d'etre selectionnee (sinon on la re-selectionne). */
static bool sector_has_badge(const uint8_t key[6], bool fresh, const uint8_t *uid, uint8_t n)
{
    uint8_t u[RC522_UID_MAX], un, b[16];
    if (!fresh && !rc522_select(u, &un)) return false;   /* apres un echec d'auth : on reveille */
    if (!rc522_auth_key_a(BADGE_BLOCK, key, uid, n)) return false;
    return rc522_read_block(BADGE_BLOCK, b) && memcmp(b, BADGE_DATA, 16) == 0;
}

/* identifie la carte qui vient d'etre detectee (deja selectionnee par rc522_detect) */
static card_kind_t classify_card(const uint8_t *uid, uint8_t n)
{
    if (!(rc522_last_sak() & 0x08)) return CARD_NOT_CLASSIC;           /* pas de secteurs/cles */
    if (sector_has_badge(K_SECRET, true, uid, n))     return CARD_REAL;  /* cle secrete + contenu */
    if (sector_has_badge(KEY_FACTORY, false, uid, n)) return CARD_CLONE; /* contenu copie, cle d'usine */
    return CARD_UNKNOWN;
}

static void publish_denied(const char *reason, const char *uid)
{
    if (!mqtt) return;
    char msg[128];
    snprintf(msg, sizeof(msg), "{\"reason\":\"%s\",\"uid\":\"%s\",\"hw3\":%s}",
             reason, uid, hw3_protection ? "true" : "false");
    esp_mqtt_client_publish(mqtt, "smartlock/door/denied", msg, 0, 1, 0);
}

static void rfid_task(void *arg)
{
    for (;;) {
        uint8_t uid[RC522_UID_MAX], n;
        if (rc522_detect(uid, &n)) {               /* une carte vient d'etre posee */
            card_kind_t kind = classify_card(uid, n);
            rc522_end();                           /* veille : relue seulement apres retrait */

            char s[3 * RC522_UID_MAX] = "";
            for (int i = 0; i < n; i++) sprintf(s + strlen(s), i ? ":%02X" : "%02X", uid[i]);

            if (!controls_ready) {
                ESP_LOGW(TAG, "carte %s ignoree : controles pas encore prets", s);
            } else if (hw2_is_sealed()) {
                ESP_LOGW(TAG, "carte %s refusee : verrou scelle (HW2)", s);
                badge_beep = BEEP_DENIED;
                publish_denied("sealed", s);
            } else if (kind == CARD_REAL) {
                ESP_LOGI(TAG, "VRAI BADGE %s (cle secrete OK) -> ouverture", s);
                badge_beep = BEEP_OK;
                set_lock(true, "RFID", "Badge");
            } else if (kind == CARD_CLONE && !hw3_protection) {
                ESP_LOGW(TAG, "CARTE D'ATTAQUE %s -> ACCEPTEE (protection HW3 desactivee)", s);
                badge_beep = BEEP_OK;              /* sans protection, le verrou ne voit rien */
                set_lock(true, "RFID", "Carte clonee");
            } else if (kind == CARD_CLONE) {
                ESP_LOGW(TAG, "CARTE D'ATTAQUE %s -> REFUSEE (protection HW3 : cle secrete absente)", s);
                badge_beep = BEEP_ATTACK;          /* court bip d'attaque (buzzer GPIO 17) */
                alert_until = esp_timer_get_time() + (int64_t)ALERT_SHOW_US;   /* LED violette */
                publish_denied("clone_card", s);
            } else {
                ESP_LOGW(TAG, "carte %s refusee (%s)", s,
                         kind == CARD_NOT_CLASSIC ? "pas une MIFARE Classic" : "badge inconnu");
                badge_beep = BEEP_DENIED;
                publish_denied("unknown_badge", s);
            }
        }
        vTaskDelay(pdMS_TO_TICKS(150));
    }
}

/* ----------------------------------------------------------------- tache UART (HW1)
 * Machine a etats du dialogue de service : HELLO -> CHALLENGE -> AUTH -> OPEN.
 * Un OPEN hors sequence (protection active) est une injection : refus, LED violette,
 * canal verrouille 60 s, alerte au Pi. Le verrou ne s'ouvre jamais sans authentification. */
enum { HW1_IDLE, HW1_AWAIT_AUTH };
static int      hw1_state = HW1_IDLE;
static uint32_t hw1_nonce = 0;
static int64_t  hw1_auth_until = 0;    /* etat authentifie valable jusqu'a cet instant (us) */
static int64_t  hw1_lock_until = 0;    /* canal UART verrouille jusqu'a cet instant (us) */

static void hw1_say(const char *msg)   /* reponse protocole, prefixe repere parmi les logs */
{
    printf("HW1> %s\n", msg);
    fflush(stdout);
}

/* token attendu = 8 premiers hex de SHA-256("SECRET:nonce_hex") */
static void hw1_expected_token(uint32_t nonce, char out[9])
{
    char buf[64];
    int n = snprintf(buf, sizeof(buf), "%s:%08" PRIx32, HW1_SECRET, nonce);
    uint8_t d[32];
    size_t dl = 0;
    psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)buf, (size_t)n, d, sizeof d, &dl);   /* SHA-256 (PSA) */
    snprintf(out, 9, "%02x%02x%02x%02x", d[0], d[1], d[2], d[3]);
}

static void hw1_alert_injection(void)
{
    alert_until    = esp_timer_get_time() + (int64_t)ALERT_SHOW_US;   /* LED violette */
    badge_beep     = BEEP_ATTACK;                                     /* bip d'attaque */
    hw1_lock_until = esp_timer_get_time() + (int64_t)HW1_LOCK_US;     /* canal verrouille */
    hw1_state      = HW1_IDLE;
    publish_denied("uart_injection", "-");                           /* alerte au Pi */
    ESP_LOGW(TAG, "HW1 : injection UART (OPEN hors sequence) -> refus + canal verrouille 60 s");
}

static void hw1_handle_line(char *line)
{
    while (*line == ' ') line++;                 /* commande */
    char *arg = line;
    while (*arg && *arg != ' ') arg++;           /* separe l'argument */
    if (*arg) { *arg = '\0'; arg++; while (*arg == ' ') arg++; }

    int64_t now = esp_timer_get_time();
    if (now < hw1_lock_until) { hw1_say("LOCKED: canal verrouille, reessayez plus tard"); return; }
    if (!controls_ready)      { hw1_say("BUSY: controles pas encore prets"); return; }

    if (strcasecmp(line, "HELLO") == 0) {
        hw1_nonce = esp_random();
        hw1_state = HW1_AWAIT_AUTH;
        char msg[48]; snprintf(msg, sizeof(msg), "CHALLENGE %08" PRIx32, hw1_nonce);
        hw1_say(msg);
    } else if (strcasecmp(line, "AUTH") == 0) {
        if (hw1_state != HW1_AWAIT_AUTH) { hw1_say("DENIED: envoyez HELLO d'abord"); return; }
        char expect[9]; hw1_expected_token(hw1_nonce, expect);
        hw1_state = HW1_IDLE;
        if (strcasecmp(arg, expect) == 0) {
            hw1_auth_until = now + (int64_t)HW1_AUTH_US;
            hw1_say("OK: authentifie (30 s)");
        } else {
            hw1_say("DENIED: token invalide");
        }
    } else if (strcasecmp(line, "OPEN") == 0) {
        if (!hw1_protection) {                   /* protection OFF : vulnerable (demo) */
            ESP_LOGW(TAG, "HW1 : OPEN accepte SANS dialogue (protection desactivee)");
            if (set_lock(true, "UART", "Service")) hw1_say("OPEN: ok (protection desactivee)");
            else hw1_say("DENIED: verrou scelle");
        } else if (now < hw1_auth_until) {       /* protection ON + authentifie */
            hw1_auth_until = 0;                   /* jeton a usage unique */
            if (set_lock(true, "UART", "Service")) hw1_say("OPEN: ok");
            else hw1_say("DENIED: verrou scelle");
        } else {                                 /* protection ON + hors sequence = injection */
            hw1_say("DENIED: out-of-sequence");
            hw1_alert_injection();
        }
    } else if (strcasecmp(line, "CLOSE") == 0) {
        if (!hw1_protection || now < hw1_auth_until) {
            set_lock(false, "UART", "Service");
            hw1_say("CLOSE: ok");
        } else {
            hw1_say("DENIED: out-of-sequence");
            hw1_alert_injection();
        }
    } else if (line[0]) {
        hw1_say("ERR: commande inconnue (HELLO|AUTH <token>|OPEN|CLOSE)");
    }
}

static void uart_task(void *arg)
{
    uart_driver_install(UART_CMD, 512, 0, 0, NULL, 0);   /* RX par driver ; TX des logs via la console */
    char line[96];
    int  pos = 0;
    for (;;) {
        uint8_t c;
        if (uart_read_bytes(UART_CMD, &c, 1, pdMS_TO_TICKS(100)) <= 0) continue;
        if (c == '\r' || c == '\n') {
            if (pos > 0) { line[pos] = '\0'; hw1_handle_line(line); pos = 0; }
        } else if (pos < (int)sizeof(line) - 1) {
            line[pos++] = (char)c;
        } else {
            pos = 0;                             /* ligne trop longue : on jette */
        }
    }
}

/* ----------------------------------------------------------------- HW2 : intrusion (tache hw2)
 * Scenario HW2 demande :
 *   - protection HW2 ACTIVE     : l'intrusion est DETECTEE -> alerte (LED violette
 *                                 clignotante + buzzer), mais AUCUNE paralysie : le verrou
 *                                 n'est PAS scelle, le systeme continue a fonctionner.
 *   - protection HW2 DESACTIVEE : l'intrusion REUSSIT -> scelle + LED bleue + paralysie
 *                                 (PAS de clignotement), version vulnerable.
 * Regle : marche meme sans Wi-Fi. */
static void on_intrusion(void)
{
    if (hw2_protection) {
        /* securise : on SIGNALE seulement (clignotement + alerte), sans sceller ni fermer */
        security_event("HW2_intrusion", "hw2_intrusion", "intrusion detectee (protege)");
        return;
    }
    /* protection desactivee : l'intrusion paralyse le systeme (scelle), SANS clignotement */
    if (hw2_is_sealed()) return;                       /* deja scelle : rien de plus a faire */
    hw2_seal();                                        /* plus aucune ouverture possible */
    set_lock(false, "intrusion", "HW2");               /* ferme + publie l'etat reel (LED bleue) */
    ESP_LOGW(TAG, "INTRUSION : systeme paralyse (protection HW2 desactivee)");
}

/* ----------------------------------------------------------------- heure (SNTP) pour SW2 */
static void time_sync_cb(struct timeval *tv)
{
    ESP_LOGI(TAG, "TIME SYNCED");
}

static void time_start(void)
{
    /* le Pi sert l'heure (chrony) ; un seul serveur = pas de dependance au sdkconfig */
    esp_sntp_config_t cfg = ESP_NETIF_SNTP_DEFAULT_CONFIG(PI_IP);
    cfg.sync_cb = time_sync_cb;
    ESP_ERROR_CHECK(esp_netif_sntp_init(&cfg));
}

void app_main(void)
{
    ESP_ERROR_CHECK(nvs_flash_init());
    lock_mtx = xSemaphoreCreateMutex();
    psa_crypto_init();          /* Mbed TLS / PSA : SHA-256 (HW1) et HMAC (SW2) */
    sw2_init();                 /* SW2 : recharge le dernier compteur depuis la flash */
    led_init();
    buzzer_init();              /* buzzer d'alerte (no-op si HAS_BUZZER = 0) */
    is_open = false;
    hw2_start(on_intrusion);    /* HW2 : arme l'interruption tout de suite, recharge l'etat scelle */
    led_show();                 /* DEMARRAGE TOUJOURS FERME (rouge, ou bleu si scelle) */

    rc522_pins_t pins = { .miso = RC522_MISO, .mosi = RC522_MOSI, .sck = RC522_SCK,
                          .sda = RC522_SDA, .rst = RC522_RST };
    rfid_ok = (rc522_init(&pins) == ESP_OK);   /* sans lecteur, le reste marche quand meme */

    wifi_start();
    time_start();               /* SNTP : horloge necessaire a SW2 */
    mqtt_start();

    controls_ready = true;      /* a partir d'ici seulement, les demandes sont acceptees */
    ESP_LOGI(TAG, "controles prets : le verrou accepte les demandes");

    xTaskCreate(relock_task, "relock", 3072, NULL, 5, NULL);
    xTaskCreate(led_task,    "led",    3072, NULL, 5, NULL);   /* pilote la LED : etat + alertes */
    if (rfid_ok) xTaskCreate(rfid_task, "rfid", 4096, NULL, 5, NULL);   /* lecture des badges */
    xTaskCreate(uart_task, "uart", 4096, NULL, 5, NULL);               /* HW1 : commandes sur l'UART de service */
}
