#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/gpio.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "nvs.h"
#include "hw2.h"
#include "smartlock_config.h"

static const char *TAG = "hw2";
static TaskHandle_t task = NULL;
static hw2_cb_t     cb = NULL;
static volatile bool sealed = false;

static void seal_store(bool v)
{
#if HW2_PERSIST_SEAL
    nvs_handle_t h;
    if (nvs_open("lock", NVS_READWRITE, &h) == ESP_OK) {
        nvs_set_u8(h, "sealed", v ? 1 : 0);
        nvs_commit(h);
        nvs_close(h);
    }
#else
    (void)v;
#endif
}

bool hw2_is_sealed(void)  { return sealed; }
void hw2_seal(void)       { sealed = true;  seal_store(true); }     /* flag RAM d'abord : effet immediat */
void hw2_unseal(void)     { sealed = false; seal_store(false); }

static void IRAM_ATTR hw2_isr(void *arg)
{
    BaseType_t woken = pdFALSE;
    vTaskNotifyGiveFromISR(task, &woken);
    if (woken) portYIELD_FROM_ISR();
}

static void hw2_task(void *arg)
{
    for (;;) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);      /* dort jusqu'a l'interruption */
        vTaskDelay(pdMS_TO_TICKS(HW2_DEBOUNCE_MS));   /* anti-rebond */
        ulTaskNotifyTake(pdTRUE, 0);                  /* rebonds accumules : on les jette */
        if (cb) cb();
    }
}

void hw2_trigger_sim(void)
{
    if (task) xTaskNotifyGive(task);
}

esp_err_t hw2_start(hw2_cb_t on_intrusion)
{
    cb = on_intrusion;
#if HW2_PERSIST_SEAL
    nvs_handle_t h;
    uint8_t v = 0;
    if (nvs_open("lock", NVS_READONLY, &h) == ESP_OK) {
        if (nvs_get_u8(h, "sealed", &v) == ESP_OK) sealed = (v != 0);
        nvs_close(h);
    }
    if (sealed) ESP_LOGW(TAG, "verrou SCELLE (intrusion precedente) : RESET signe requis");
#endif
    if (xTaskCreate(hw2_task, "hw2", 3072, NULL, 10, &task) != pdPASS) return ESP_ERR_NO_MEM;

    gpio_config_t io = {
        .pin_bit_mask = 1ULL << HW2_GPIO,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_NEGEDGE,               /* FALLING : CHANGE attraperait aussi le relachement */
    };
    ESP_ERROR_CHECK(gpio_config(&io));
    esp_err_t e = gpio_install_isr_service(0);
    if (e != ESP_OK && e != ESP_ERR_INVALID_STATE) return e;   /* deja installe : sans importance */
    return gpio_isr_handler_add(HW2_GPIO, hw2_isr, NULL);
}
