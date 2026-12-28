idf_component_register(
    SRCS "main.c" "dht22.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES bt nvs_flash driver esp_timer esp_rom mbedtls
)
