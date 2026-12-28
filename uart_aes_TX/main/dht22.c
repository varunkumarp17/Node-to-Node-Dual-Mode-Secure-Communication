#include "dht22.h"

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_rom_sys.h"
#include "esp_timer.h"

static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;

/* Wait until the pin reads `level`. Returns elapsed us, or -1 on timeout. */
static int wait_level(gpio_num_t pin, int level, int timeout_us)
{
    int64_t start = esp_timer_get_time();
    while (gpio_get_level(pin) != level) {
        if (esp_timer_get_time() - start > timeout_us) {
            return -1;
        }
    }
    return (int)(esp_timer_get_time() - start);
}

esp_err_t dht22_init(gpio_num_t pin)
{
    gpio_config_t io = {
        .pin_bit_mask = 1ULL << pin,
        .mode         = GPIO_MODE_INPUT_OUTPUT_OD,   /* open-drain: drive low or release */
        .pull_up_en   = GPIO_PULLUP_ENABLE,          /* use an external 4.7-10k pull-up as well */
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type    = GPIO_INTR_DISABLE,
    };
    esp_err_t err = gpio_config(&io);
    if (err == ESP_OK) {
        gpio_set_level(pin, 1);
    }
    return err;
}

esp_err_t dht22_read(gpio_num_t pin, float *temp_c, float *hum_pct)
{
    uint8_t d[5] = {0};
    esp_err_t result = ESP_OK;

    /* Start signal: host pulls low >= 1 ms, then releases the line */
    gpio_set_level(pin, 0);
    esp_rom_delay_us(1500);

    /* Timing-critical part: keep interrupts off on this core (~5 ms) */
    portENTER_CRITICAL(&s_mux);
    gpio_set_level(pin, 1);

    if (wait_level(pin, 0, 100) < 0 ||      /* sensor pulls low  (~80 us) */
        wait_level(pin, 1, 100) < 0 ||      /* sensor releases   (~80 us) */
        wait_level(pin, 0, 100) < 0) {      /* start of first bit         */
        result = ESP_ERR_TIMEOUT;
    } else {
        for (int i = 0; i < 40; i++) {
            /* every bit: ~50 us low, then high for ~27 us ('0') or ~70 us ('1') */
            if (wait_level(pin, 1, 100) < 0) { result = ESP_ERR_TIMEOUT; break; }
            int high_us = wait_level(pin, 0, 120);
            if (high_us < 0)                 { result = ESP_ERR_TIMEOUT; break; }
            d[i / 8] <<= 1;
            if (high_us > 40) d[i / 8] |= 1;
        }
    }
    portEXIT_CRITICAL(&s_mux);

    if (result != ESP_OK) return result;

    if (((d[0] + d[1] + d[2] + d[3]) & 0xFF) != d[4]) return ESP_ERR_INVALID_CRC;

    uint16_t raw_h = ((uint16_t)d[0] << 8) | d[1];
    uint16_t raw_t = ((uint16_t)(d[2] & 0x7F) << 8) | d[3];
    float t = raw_t * 0.1f;
    if (d[2] & 0x80) t = -t;

    *hum_pct = raw_h * 0.1f;
    *temp_c  = t;
    return ESP_OK;
}
