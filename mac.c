#include <stdio.h>
#include "nvs_flash.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_mac.h"     // provides esp_read_mac + constants

void app_main(void)
{
    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    ESP_ERROR_CHECK(esp_wifi_start());

    uint8_t mac_sta[6];
    uint8_t mac_ap[6];
    uint8_t mac_bt[6];
    uint8_t mac_ieee[6];

    esp_read_mac(mac_sta, ESP_MAC_WIFI_STA);
    esp_read_mac(mac_ap, ESP_MAC_WIFI_SOFTAP);   // <-- renamed for ESP32-C6
#if CONFIG_BT_ENABLED
    esp_read_mac(mac_bt, ESP_MAC_BT);
#endif
    esp_read_mac(mac_ieee, ESP_MAC_IEEE802154);

    ESP_LOGI("MAC", "-------------------------------------");
    ESP_LOGI("MAC", "Device MAC addresses:");
    ESP_LOGI("MAC", "WiFi STA   : %02X:%02X:%02X:%02X:%02X:%02X",
             mac_sta[0], mac_sta[1], mac_sta[2],
             mac_sta[3], mac_sta[4], mac_sta[5]);
    ESP_LOGI("MAC", "WiFi SOFTAP: %02X:%02X:%02X:%02X:%02X:%02X",
             mac_ap[0], mac_ap[1], mac_ap[2],
             mac_ap[3], mac_ap[4], mac_ap[5]);
#if CONFIG_BT_ENABLED
    ESP_LOGI("MAC", "Bluetooth  : %02X:%02X:%02X:%02X:%02X:%02X",
             mac_bt[0], mac_bt[1], mac_bt[2],
             mac_bt[3], mac_bt[4], mac_bt[5]);
#endif
    ESP_LOGI("MAC", "IEEE802154 : %02X:%02X:%02X:%02X:%02X:%02X",
             mac_ieee[0], mac_ieee[1], mac_ieee[2],
             mac_ieee[3], mac_ieee[4], mac_ieee[5]);
    ESP_LOGI("MAC", "-------------------------------------");
}
