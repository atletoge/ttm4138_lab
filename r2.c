#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include "nvs_flash.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_mac.h"
#include "esp_now.h"
#include "esp_wifi.h"
#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/gpio.h"
#include "aead.h"

// -----------------------------------------------------------------------------
// CONFIGURATION
// -----------------------------------------------------------------------------
#define ROLE_INITIATOR   0      // set to 0 on the responder board
#define USE_ENCRYPTION   1
#define LED_GPIO         8
#define WIFI_CHANNEL     1
#define TAG "LAB6"

static const uint8_t KEY[16] = {
    0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
    0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F
};

//  🔁 CHANGE THESE before flashing each board
#if ROLE_INITIATOR
static uint8_t peer_mac[6] = {0x58,0x8C,0x81,0x42,0x0F,0x31};   // responder's SOFTAP MAC
#else
static uint8_t peer_mac[6] = {0x58,0x8C,0x81,0x42,0x06,0x65};   // initiator's SOFTAP MAC
#endif

// -----------------------------------------------------------------------------
// MESSAGE STRUCTURE
// -----------------------------------------------------------------------------
#define NONCE_LEN 16
#define TAG_LEN   16

typedef struct {
    uint8_t  type;
    uint32_t counter;
    uint8_t  mac[6];
} __attribute__((packed)) frame_t;

enum msg_type { MSG_INIT=0, MSG_ACK, MSG_PING, MSG_PONG };
typedef enum { STATE_IDLE=0, STATE_WAIT_ACK, STATE_WAIT_PONG, STATE_DONE } state_t;

// -----------------------------------------------------------------------------
// GLOBAL CONTEXT
// -----------------------------------------------------------------------------
static uint8_t my_mac[6];
static state_t state = STATE_IDLE;
static uint32_t counter = 0;

// -----------------------------------------------------------------------------
// UTILITY FUNCTIONS
// -----------------------------------------------------------------------------
static void build_nonce(uint8_t *nonce, uint32_t ctr, const uint8_t *mac) {
    memset(nonce, 0, NONCE_LEN);
    for (int i=0;i<4;i++) nonce[i] = (ctr >> (24-8*i)) & 0xFF;
    memcpy(nonce + 8, mac, 6);
}

static void led_blink(void) {
    gpio_set_level(LED_GPIO, 1);
    vTaskDelay(pdMS_TO_TICKS(80));
    gpio_set_level(LED_GPIO, 0);
}

static void add_peer(const uint8_t *mac) {
    esp_now_peer_info_t p = {0};
    memcpy(p.peer_addr, mac, 6);
    p.channel = WIFI_CHANNEL;
    p.encrypt = false;
    p.ifidx = ESP_IF_WIFI_AP;    // ✅ use AP interface for ESP-NOW
    esp_now_del_peer(mac);       // safe cleanup before add
    ESP_ERROR_CHECK(esp_now_add_peer(&p));
    ESP_LOGI(TAG, "Peer added %02X:%02X:%02X:%02X:%02X:%02X",
             mac[0],mac[1],mac[2],mac[3],mac[4],mac[5]);
}

static void send_encrypted(const frame_t *f) {
    uint8_t nonce[NONCE_LEN], ad[12], ct[sizeof(frame_t)+TAG_LEN];
    unsigned long long clen = 0ULL;
    build_nonce(nonce, f->counter, f->mac);
    memcpy(ad, my_mac, 6);
    memcpy(ad+6, peer_mac, 6);
    ascon_aead_encrypt(ct, &clen, (unsigned char*)f, sizeof(frame_t),
                       ad, sizeof(ad), nonce, KEY);
    esp_now_send(peer_mac, ct, (size_t)clen);
}

static void send_frame(uint8_t type, uint32_t ctr) {
    frame_t f = {.type = type, .counter = ctr};
    memcpy(f.mac, my_mac, 6);
#if USE_ENCRYPTION
    send_encrypted(&f);
#else
    esp_now_send(peer_mac, (uint8_t*)&f, sizeof(f));
#endif
    ESP_LOGI(TAG, "TX type=%d ctr=%u", type, ctr);
}

// -----------------------------------------------------------------------------
// RECEIVE CALLBACK
// -----------------------------------------------------------------------------
static void recv_cb(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
    frame_t f;
    unsigned long long plen = 0ULL;
    uint8_t pt[sizeof(frame_t)], nonce[NONCE_LEN], ad[12];

#if USE_ENCRYPTION
    build_nonce(nonce, 0, info->src_addr);
    memcpy(ad, info->src_addr, 6);
    memcpy(ad+6, my_mac, 6);
    if (ascon_aead_decrypt(pt, &plen, (unsigned char*)data, len,
                           ad, sizeof(ad), nonce, KEY) != 0)
        return;
    if (plen != sizeof(frame_t)) return;
    memcpy(&f, pt, sizeof(f));
#else
    memcpy(&f, data, sizeof(f));
#endif

    ESP_LOGI(TAG, "RX type=%d ctr=%u", f.type, f.counter);
    led_blink();

#if ROLE_INITIATOR
    switch (state) {
        case STATE_WAIT_ACK:
            if (f.type == MSG_ACK && f.counter == counter + 1) {
                counter = f.counter;
                send_frame(MSG_PING, ++counter);
                state = STATE_WAIT_PONG;
            }
            break;
        case STATE_WAIT_PONG:
            if (f.type == MSG_PONG && f.counter == counter + 1) {
                counter = f.counter;
                if (counter > 5) state = STATE_DONE;
                else send_frame(MSG_PING, ++counter);
            }
            break;
        default: break;
    }
#else
    switch (state) {
        case STATE_IDLE:
            if (f.type == MSG_INIT) {
                counter = f.counter;
                send_frame(MSG_ACK, ++counter);
            }
            break;
        default:
            if (f.type == MSG_PING && f.counter == counter) {
                send_frame(MSG_PONG, ++counter);
            }
            break;
    }
#endif
}

// -----------------------------------------------------------------------------
// MAIN
// -----------------------------------------------------------------------------
void app_main(void) {
    gpio_reset_pin(LED_GPIO);
    gpio_set_direction(LED_GPIO, GPIO_MODE_OUTPUT);

    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    ESP_ERROR_CHECK(esp_now_init());               // ⚠️ init BEFORE start on C6
    ESP_ERROR_CHECK(esp_now_register_recv_cb(recv_cb));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_channel(WIFI_CHANNEL, WIFI_SECOND_CHAN_NONE));
    esp_wifi_set_ps(WIFI_PS_NONE);

    // ✅ Use SOFTAP MAC as the device identity
    esp_read_mac(my_mac, ESP_MAC_WIFI_SOFTAP);
    ESP_LOGI(TAG, "My SOFTAP MAC %02X:%02X:%02X:%02X:%02X:%02X",
             my_mac[0],my_mac[1],my_mac[2],my_mac[3],my_mac[4],my_mac[5]);

    add_peer(peer_mac);

#if ROLE_INITIATOR
    ESP_LOGI(TAG, "Role: Initiator");
    counter = esp_random() % 1000;
    send_frame(MSG_INIT, counter);
    state = STATE_WAIT_ACK;
    while (state != STATE_DONE) vTaskDelay(pdMS_TO_TICKS(500));
    ESP_LOGI(TAG, "Protocol finished after 5 exchanges");
#else
    ESP_LOGI(TAG, "Role: Responder waiting...");
    state = STATE_IDLE;
    while (1) vTaskDelay(pdMS_TO_TICKS(1000));
#endif
}
