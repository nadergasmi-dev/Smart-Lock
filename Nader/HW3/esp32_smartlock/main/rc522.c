/* Pilote MFRC522 (RC522) en SPI (meme pilote que card_tool + detection REQA), voir rc522.h */
#include "rc522.h"

#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/spi_master.h"
#include "driver/gpio.h"
#include "esp_log.h"

static const char *TAG = "rc522";
static spi_device_handle_t dev;
static uint8_t last_sak = 0;

/* ---- registres du MFRC522 (datasheet NXP, section 9) */
#define CommandReg     0x01
#define ComIrqReg      0x04
#define DivIrqReg      0x05
#define ErrorReg       0x06
#define Status2Reg     0x08
#define FIFODataReg    0x09
#define FIFOLevelReg   0x0A
#define ControlReg     0x0C
#define BitFramingReg  0x0D
#define CollReg        0x0E
#define ModeReg        0x11
#define TxControlReg   0x14
#define TxASKReg       0x15
#define CRCResultRegH  0x21
#define CRCResultRegL  0x22
#define RFCfgReg       0x26
#define TModeReg       0x2A
#define TPrescalerReg  0x2B
#define TReloadRegH    0x2C
#define TReloadRegL    0x2D
#define VersionReg     0x37

/* ---- commandes du MFRC522 */
#define PCD_Idle       0x00
#define PCD_CalcCRC    0x03
#define PCD_Transceive 0x0C
#define PCD_MFAuthent  0x0E
#define PCD_SoftReset  0x0F

/* ---- commandes envoyees a la carte (ISO 14443A / MIFARE Classic) */
#define PICC_REQA      0x26
#define PICC_WUPA      0x52
#define PICC_SEL_CL1   0x93
#define PICC_SEL_CL2   0x95
#define PICC_HLTA      0x50
#define PICC_AUTH_A    0x60
#define PICC_READ      0x30
#define PICC_WRITE     0xA0
#define PICC_CT        0x88
#define MF_ACK         0x0A

/* ----------------------------------------------------------------- acces registres */
static void wr(uint8_t reg, uint8_t val)
{
    spi_transaction_t t = {
        .length = 16,
        .flags = SPI_TRANS_USE_TXDATA,
        .tx_data = { (uint8_t)((reg << 1) & 0x7E), val },
    };
    spi_device_polling_transmit(dev, &t);
}

static uint8_t rd(uint8_t reg)
{
    spi_transaction_t t = {
        .length = 16,
        .flags = SPI_TRANS_USE_TXDATA | SPI_TRANS_USE_RXDATA,
        .tx_data = { (uint8_t)(((reg << 1) & 0x7E) | 0x80), 0 },
    };
    spi_device_polling_transmit(dev, &t);
    return t.rx_data[1];
}

static void set_bits(uint8_t reg, uint8_t mask) { wr(reg, rd(reg) | mask); }
static void clr_bits(uint8_t reg, uint8_t mask) { wr(reg, rd(reg) & (uint8_t)~mask); }

/* ----------------------------------------------------------------- CRC_A calcule par le RC522 */
static bool calc_crc(const uint8_t *data, int len, uint8_t out[2])
{
    wr(CommandReg, PCD_Idle);
    wr(DivIrqReg, 0x04);
    set_bits(FIFOLevelReg, 0x80);
    for (int i = 0; i < len; i++) wr(FIFODataReg, data[i]);
    wr(CommandReg, PCD_CalcCRC);
    for (int i = 0; i < 100; i++) {
        if (rd(DivIrqReg) & 0x04) {
            wr(CommandReg, PCD_Idle);
            out[0] = rd(CRCResultRegL);
            out[1] = rd(CRCResultRegH);
            return true;
        }
    }
    return false;
}

/* Envoie `send` et recupere la reponse. Renvoie le nombre de BITS recus, -1 si erreur. */
static int transceive(const uint8_t *send, int send_len, uint8_t tx_last_bits,
                      uint8_t *back, int back_max)
{
    wr(CommandReg, PCD_Idle);
    wr(ComIrqReg, 0x7F);
    set_bits(FIFOLevelReg, 0x80);
    for (int i = 0; i < send_len; i++) wr(FIFODataReg, send[i]);
    wr(BitFramingReg, tx_last_bits & 0x07);
    wr(CommandReg, PCD_Transceive);
    set_bits(BitFramingReg, 0x80);       /* StartSend */

    int guard = 0;
    for (;;) {
        uint8_t irq = rd(ComIrqReg);
        if (irq & 0x30) break;           /* RxIRq | IdleIRq */
        if (irq & 0x01) return -1;       /* TimerIRq : pas de reponse */
        if (++guard > 2000) return -1;
    }
    clr_bits(BitFramingReg, 0x80);
    if (rd(ErrorReg) & 0x13) return -1;  /* BufferOvfl | ParityErr | ProtocolErr */

    int n = rd(FIFOLevelReg);
    uint8_t last_bits = rd(ControlReg) & 0x07;
    if (n > back_max) n = back_max;
    for (int i = 0; i < n; i++) back[i] = rd(FIFODataReg);
    return last_bits ? (n - 1) * 8 + last_bits : n * 8;
}

/* envoie une commande + CRC et attend l'ACK MIFARE sur 4 bits */
static bool send_with_ack(const uint8_t *data, int len)
{
    uint8_t buf[18];
    memcpy(buf, data, len);
    if (!calc_crc(buf, len, &buf[len])) return false;
    uint8_t ack[1];
    int bits = transceive(buf, len + 2, 0, ack, sizeof(ack));
    return bits == 4 && (ack[0] & 0x0F) == MF_ACK;
}

static int select_level(uint8_t sel, uint8_t uid4[4])
{
    uint8_t cmd[9] = { sel, 0x20 };
    uint8_t resp[5];
    wr(CollReg, 0x80);
    if (transceive(cmd, 2, 0, resp, sizeof(resp)) != 40) return -1;
    if ((resp[0] ^ resp[1] ^ resp[2] ^ resp[3]) != resp[4]) return -1;
    cmd[1] = 0x70;
    memcpy(&cmd[2], resp, 5);
    if (!calc_crc(cmd, 7, &cmd[7])) return -1;
    uint8_t sak[3];
    if (transceive(cmd, 9, 0, sak, sizeof(sak)) != 24) return -1;
    memcpy(uid4, resp, 4);
    return sak[0];
}

/* ----------------------------------------------------------------- API */
esp_err_t rc522_init(const rc522_pins_t *p)
{
    gpio_config_t io = { .pin_bit_mask = 1ULL << p->rst, .mode = GPIO_MODE_OUTPUT };
    gpio_config(&io);
    gpio_set_level(p->rst, 0);
    vTaskDelay(pdMS_TO_TICKS(10));
    gpio_set_level(p->rst, 1);
    vTaskDelay(pdMS_TO_TICKS(50));

    spi_bus_config_t bus = {
        .miso_io_num = p->miso, .mosi_io_num = p->mosi, .sclk_io_num = p->sck,
        .quadwp_io_num = -1, .quadhd_io_num = -1,
    };
    ESP_ERROR_CHECK(spi_bus_initialize(SPI2_HOST, &bus, SPI_DMA_DISABLED));
    spi_device_interface_config_t devcfg = {
        .clock_speed_hz = 4 * 1000 * 1000,
        .mode = 0,
        .spics_io_num = p->sda,
        .queue_size = 1,
    };
    ESP_ERROR_CHECK(spi_bus_add_device(SPI2_HOST, &devcfg, &dev));

    wr(CommandReg, PCD_SoftReset);
    vTaskDelay(pdMS_TO_TICKS(50));

    uint8_t v = rd(VersionReg);
    if (v == 0x00 || v == 0xFF) {
        ESP_LOGE(TAG, "RC522 introuvable (VersionReg=0x%02X) : verifier cablage et 3,3 V", v);
        return ESP_ERR_NOT_FOUND;
    }
    ESP_LOGI(TAG, "RC522 detecte, version 0x%02X", v);

    wr(TModeReg, 0x8D);                  /* timeout ~25 ms */
    wr(TPrescalerReg, 0x3E);
    wr(TReloadRegH, 0);
    wr(TReloadRegL, 30);
    wr(TxASKReg, 0x40);
    wr(ModeReg, 0x3D);
    wr(RFCfgReg, 0x70);
    set_bits(TxControlReg, 0x03);        /* antenne ON */
    return ESP_OK;
}

static bool select_card(uint8_t req, uint8_t *uid, uint8_t *uid_len)
{
    clr_bits(Status2Reg, 0x08);          /* coupe un chiffrement restant d'une session precedente */
    uint8_t atqa[2];
    if (transceive(&req, 1, 7, atqa, sizeof(atqa)) != 16) return false;

    uint8_t part[4];
    int sak = select_level(PICC_SEL_CL1, part);
    if (sak < 0) return false;
    if (part[0] == PICC_CT && (sak & 0x04)) {
        memcpy(uid, &part[1], 3);
        sak = select_level(PICC_SEL_CL2, part);
        if (sak < 0) return false;
        memcpy(&uid[3], part, 4);
        *uid_len = 7;
    } else {
        memcpy(uid, part, 4);
        *uid_len = 4;
    }
    last_sak = (uint8_t)sak;               /* SAK du dernier niveau = type de la carte */
    return true;
}

/* WUPA : reveille aussi une carte en veille (HALT) ou apres un echec d'authentification */
bool rc522_select(uint8_t *uid, uint8_t *uid_len) { return select_card(PICC_WUPA, uid, uid_len); }

/* REQA : seules les cartes qui viennent d'entrer dans le champ repondent */
bool rc522_detect(uint8_t *uid, uint8_t *uid_len) { return select_card(PICC_REQA, uid, uid_len); }

uint8_t rc522_last_sak(void) { return last_sak; }

bool rc522_auth_key_a(uint8_t block, const uint8_t key[6], const uint8_t *uid, uint8_t uid_len)
{
    uint8_t buf[12] = { PICC_AUTH_A, block };
    memcpy(&buf[2], key, 6);
    memcpy(&buf[8], &uid[uid_len - 4], 4);    /* les 4 derniers octets de l'UID */

    wr(CommandReg, PCD_Idle);
    wr(ComIrqReg, 0x7F);
    set_bits(FIFOLevelReg, 0x80);
    for (int i = 0; i < 12; i++) wr(FIFODataReg, buf[i]);
    wr(CommandReg, PCD_MFAuthent);

    int guard = 0;
    for (;;) {
        uint8_t irq = rd(ComIrqReg);
        if (irq & 0x10) break;           /* IdleIRq : commande terminee */
        if (irq & 0x01) return false;    /* timeout */
        if (++guard > 2000) return false;
    }
    if (rd(ErrorReg) & 0x1B) return false;
    return (rd(Status2Reg) & 0x08) != 0; /* MFCrypto1On = authentification reussie */
}

bool rc522_read_block(uint8_t block, uint8_t out[16])
{
    uint8_t cmd[4] = { PICC_READ, block };
    if (!calc_crc(cmd, 2, &cmd[2])) return false;
    uint8_t resp[18];
    if (transceive(cmd, 4, 0, resp, sizeof(resp)) != 18 * 8) return false;
    uint8_t crc[2];
    if (!calc_crc(resp, 16, crc) || crc[0] != resp[16] || crc[1] != resp[17]) return false;
    memcpy(out, resp, 16);
    return true;
}

bool rc522_write_block(uint8_t block, const uint8_t data[16])
{
    uint8_t cmd[2] = { PICC_WRITE, block };
    if (!send_with_ack(cmd, 2)) return false;      /* la carte accepte l'ecriture */
    return send_with_ack(data, 16);                /* les 16 octets sont ecrits */
}

void rc522_end(void)
{
    uint8_t hlt[4] = { PICC_HLTA, 0x00 };
    if (calc_crc(hlt, 2, &hlt[2])) {
        uint8_t dummy[2];
        transceive(hlt, 4, 0, dummy, sizeof(dummy));   /* pas de reponse attendue */
    }
    clr_bits(Status2Reg, 0x08);
}
