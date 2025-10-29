// print_mac.c  (ESP-IDF)
#include <stdio.h>
#include <string.h>
#include "esp_wifi.h"
#include "esp_log.h"
#include "esp_mac.h" 

static void print_mac(const uint8_t *mac) {
    printf("%02X:%02X:%02X:%02X:%02X:%02X\n",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void app_main(void) {
    uint8_t mac[6];

    // STA interface MAC
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    printf("STA MAC: ");
    print_mac(mac);

    // AP interface MAC
    esp_read_mac(mac, ESP_MAC_WIFI_SOFTAP);
    printf("AP MAC: ");
    print_mac(mac);

    // Also possible via esp_wifi_get_mac(WIFI_IF_STA, mac);
}
