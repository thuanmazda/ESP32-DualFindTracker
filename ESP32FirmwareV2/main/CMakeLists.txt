set(MAIN_SRCS
    "main.c"
    "crypto_compat.c"
    "fmdn.c"
    "apple_findmy.c"
    "wifi_sntp.c"
    "serial_prov.c"
    "fmdn_gatt.c"
    "dult.c"
)

set(MAIN_REQUIRES
    nvs_flash
    bt
    mbedtls
    esp_timer
    esp_hw_support
    esp_pm
    secp160r1
)

if(NOT IDF_TARGET STREQUAL "esp32h2")
    list(APPEND MAIN_REQUIRES esp_wifi esp_netif esp_event lwip)
endif()

if(IDF_VERSION_MAJOR GREATER_EQUAL 6)
    list(APPEND MAIN_REQUIRES esp_driver_gpio esp_driver_ledc esp_driver_uart)
    if(IDF_TARGET STREQUAL "esp32c3" OR IDF_TARGET STREQUAL "esp32c6" OR IDF_TARGET STREQUAL "esp32h2" OR IDF_TARGET STREQUAL "esp32s3")
        list(APPEND MAIN_REQUIRES esp_driver_usb_serial_jtag)
    endif()
else()
    list(APPEND MAIN_REQUIRES driver)
endif()

idf_component_register(
    SRCS ${MAIN_SRCS}
    INCLUDE_DIRS "."
    REQUIRES ${MAIN_REQUIRES}
)
