#pragma once
#include "esp_err.h"
#include "driver/gpio.h"

esp_err_t dht22_init(gpio_num_t pin);

/* Blocking read (~5 ms). Call at most once every 2 s.
 * Returns ESP_OK, ESP_ERR_TIMEOUT (no/garbled response) or ESP_ERR_INVALID_CRC. */
esp_err_t dht22_read(gpio_num_t pin, float *temp_c, float *hum_pct);
