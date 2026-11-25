/* Pilote MFRC522 (RC522) en SPI pour ESP-IDF v5.x (meme pilote que card_tool) :
 * detection et selection de carte, authentification MIFARE Classic (cle A),
 * lecture et ecriture d'un bloc de 16 octets. */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

typedef struct {
    int miso, mosi, sck, sda, rst;   /* numeros de GPIO */
} rc522_pins_t;

#define RC522_UID_MAX 10

/* Initialise le bus SPI et le lecteur. ESP_ERR_NOT_FOUND si le RC522 ne repond pas. */
esp_err_t rc522_init(const rc522_pins_t *pins);

/* Reveille (WUPA) et selectionne la carte posee sur le lecteur, sans la mettre en
 * veille : elle reste prete pour auth / lecture / ecriture. */
bool rc522_select(uint8_t *uid, uint8_t *uid_len);

/* Comme rc522_select, mais avec REQA : seule une carte qui VIENT d'arriver repond.
 * Une carte deja traitee puis mise en veille (rc522_end) reste silencieuse tant
 * qu'elle n'est pas retiree du lecteur -> une seule lecture par passage. */
bool rc522_detect(uint8_t *uid, uint8_t *uid_len);

/* SAK de la derniere carte selectionnee : indique son type.
 * 0x08 = MIFARE Classic 1K, 0x18 = Classic 4K, 0x09 = Classic Mini,
 * 0x00 = MIFARE Ultralight / NTAG (pas de secteurs ni de cles). */
uint8_t rc522_last_sak(void);

/* Authentification cle A sur le secteur qui contient `block`. */
bool rc522_auth_key_a(uint8_t block, const uint8_t key[6], const uint8_t *uid, uint8_t uid_len);

/* Lit / ecrit un bloc de 16 octets (apres une authentification reussie). */
bool rc522_read_block(uint8_t block, uint8_t out[16]);
bool rc522_write_block(uint8_t block, const uint8_t data[16]);

/* Termine la session : coupe le chiffrement et met la carte en veille (HALT). */
void rc522_end(void);
