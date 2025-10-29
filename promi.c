#include <stdio.h>
#include <string.h>
#include "nvs_flash.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_log.h"

static const char *TAG = "sniffer";

// Friend's AP MAC address (BSSID)
static const uint8_t ap_bssid[6] = {0x58, 0x8C, 0x81, 0x42, 0x0F, 0x31};

static void wifi_sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
    const wifi_promiscuous_pkt_t *ppkt = (wifi_promiscuous_pkt_t *)buf;
    const uint8_t *pkt = ppkt->payload;
    if (ppkt->rx_ctrl.sig_len < 24) return;

    uint16_t frame_ctrl = pkt[0] | (pkt[1] << 8);
    uint8_t ftype   = (frame_ctrl & 0x0C) >> 2;   // bits 2–3: type
    uint8_t subtype = (frame_ctrl & 0xF0) >> 4;   // bits 4–7: subtype

    // Only management frames (type 0)
    if (ftype != 0) return;

    const uint8_t *addr1 = pkt + 4;   // Receiver
    const uint8_t *addr2 = pkt + 10;  // Transmitter
    const uint8_t *addr3 = pkt + 16;  // BSSID

    // Only frames related to our friend's AP
    if (memcmp(addr3, ap_bssid, 6) != 0) return;

    // Only Association Request (0) or Authentication (11)
    if (subtype == 0 || subtype == 11) {
        ESP_LOGI(TAG,
                 "Client %02X:%02X:%02X:%02X:%02X:%02X -> AP %02X:%02X:%02X:%02X:%02X:%02X [subtype=%s]",
                 addr2[0],addr2[1],addr2[2],addr2[3],addr2[4],addr2[5],
                 addr3[0],addr3[1],addr3[2],addr3[3],addr3[4],addr3[5],
                 (subtype == 0 ? "AssocReq" : "Auth"));
    }
}

void app_main(void) {
    // 1. Init NVS
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ESP_ERROR_CHECK(nvs_flash_init());
    }

    // 2. Init netif + event loop
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    // 3. Init Wi-Fi
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    // 4. Start in NULL mode (no STA/AP)
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_NULL));
    ESP_ERROR_CHECK(esp_wifi_start());

    // 5. Lock to AP’s channel (adjust if needed)
    ESP_ERROR_CHECK(esp_wifi_set_channel(1, WIFI_SECOND_CHAN_NONE));

    // 6. Enable promiscuous mode
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous(true));
    esp_wifi_set_promiscuous_rx_cb(&wifi_sniffer_cb);

    ESP_LOGI(TAG, "Sniffer started. Watching for clients to AP %02X:%02X:%02X:%02X:%02X:%02X",
             ap_bssid[0],ap_bssid[1],ap_bssid[2],ap_bssid[3],ap_bssid[4],ap_bssid[5]);
}
