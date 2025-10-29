#include <stdio.h>
#include <string.h>
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_random.h"          // for esp_fill_random()
#include "global_variables.h"    // for fsm_event_queue, received_frame_info_t

#include "aead.h"                // from aead.md
#include "hash.h"                // from hash.md
#include "ttm4138_setup.h"       // setup_initiator()
#include "ttm4138_utils.h"       // cycle_light(), start_timeout_timer()
#include "ttm4138_communication.h" // transmit(), frame structures

#define TAG "INITIATOR"
#define TIMEOUT_MS 5000

typedef struct {
    uint8_t msg_id;
    uint8_t sender[6];
    uint8_t receiver[6];
    uint8_t payload[64];
    uint16_t payload_len;
} protocol_message_t;

int GetMessage(protocol_message_t* protocol_message);

static uint8_t K[16] = { 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
                         0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F };

static uint8_t local_mac[6];
static uint8_t peer_mac[6];

enum State { IDLE, SEND_M1, WAIT_M2, SEND_M3, WAIT_M4, SEND_M5, WAIT_M6, DONE, ERROR };
static enum State current_state = IDLE;

static uint32_t r1 = 0, r2 = 0;
static uint8_t session_key[32];

static void send_message(protocol_message_t *m) {
    esp_err_t err = transmit(m->receiver, (uint8_t*)m, sizeof(*m));
    if (err != ESP_OK)
        ESP_LOGE(TAG, "Transmit failed (%d)", err);
}

static int receive_message(protocol_message_t *m) {
    return GetMessage(m);
}

// Implementation per documentation — receives frames from FSM queue
int GetMessage(protocol_message_t* protocol_message) {
    received_frame_info_t received_frame_info;

    if (xQueueReceive(fsm_event_queue, &received_frame_info, portMAX_DELAY)) {
        if (received_frame_info.contains_frame == 0) {
            return 0;
        }
        memcpy(protocol_message,
               received_frame_info.frame->data,
               sizeof(*protocol_message));
        free(received_frame_info.frame);
        return 1;
    }
    return -1;
}

void app_main(void) {
    ESP_LOGI(TAG, "Starting Initiator...");
    // set peer MAC = responder (58:8C:81:42:0F:30)
    setup_initiator(TIMEOUT_MS, "58:8C:81:42:0F:30");
    memcpy(local_mac, local_mac_addr, 6);
    memcpy(peer_mac, remote_mac_addr, 6);

    protocol_message_t msg;
    protocol_message_t rcv;
    unsigned long long clen;
    uint8_t nonce[16] = {0};

    current_state = SEND_M1;

    while (1) {
        switch (current_state) {
            case IDLE:
                vTaskDelay(pdMS_TO_TICKS(500));
                break;

            case SEND_M1:
                ESP_LOGI(TAG, "→ M1 Ready?");
                msg.msg_id = 1;
                memcpy(msg.sender, local_mac, 6);
                memcpy(msg.receiver, peer_mac, 6);
                strcpy((char*)msg.payload, "Ready?");
                msg.payload_len = strlen("Ready?") + 1;
                send_message(&msg);
                start_timeout_timer();
                current_state = WAIT_M2;
                break;

            case WAIT_M2:
                if (receive_message(&rcv) > 0 && rcv.msg_id == 2) {
                    ESP_LOGI(TAG, "← M2 Go!");
                    current_state = SEND_M3;
                }
                break;

            case SEND_M3:
                ESP_LOGI(TAG, "→ M3 Challenge");
                esp_fill_random(&r1, sizeof(r1));
                msg.msg_id = 3;
                memcpy(msg.sender, local_mac, 6);
                memcpy(msg.receiver, peer_mac, 6);
                memcpy(msg.payload, &r1, sizeof(r1));
                msg.payload_len = sizeof(r1);
                ascon_aead_encrypt(msg.payload, &clen, (uint8_t*)&r1, sizeof(r1),
                                   (uint8_t*)&msg.msg_id, 1, nonce, K);
                msg.payload_len = clen;
                send_message(&msg);
                current_state = WAIT_M4;
                break;

            case WAIT_M4:
                if (receive_message(&rcv) > 0 && rcv.msg_id == 4) {
                    ESP_LOGI(TAG, "← M4 Response");
                    uint8_t plain[64];
                    unsigned long long plen;
                    if (ascon_aead_decrypt(plain, &plen, rcv.payload, rcv.payload_len,
                                           (uint8_t*)&rcv.msg_id, 1, nonce, K) == 0) {
                        uint32_t s1, r2_recv;
                        memcpy(&s1, plain, 4);
                        memcpy(&r2_recv, plain + 4, 4);
                        if (s1 == r1) {
                            r2 = r2_recv;
                            current_state = SEND_M5;
                        } else current_state = ERROR;
                    } else current_state = ERROR;
                }
                break;

            case SEND_M5:
                ESP_LOGI(TAG, "→ M5 Confirmation");
                msg.msg_id = 5;
                memcpy(msg.sender, local_mac, 6);
                memcpy(msg.receiver, peer_mac, 6);
                ascon_aead_encrypt(msg.payload, &clen, (uint8_t*)&r2, sizeof(r2),
                                   (uint8_t*)&msg.msg_id, 1, nonce, K);
                msg.payload_len = clen;
                send_message(&msg);
                current_state = WAIT_M6;
                break;

            case WAIT_M6:
                if (receive_message(&rcv) > 0 && rcv.msg_id == 6) {
                    ESP_LOGI(TAG, "← M6 Session key");
                    uint8_t plain[64];
                    unsigned long long plen;
                    if (ascon_aead_decrypt(plain, &plen, rcv.payload, rcv.payload_len,
                                           (uint8_t*)&rcv.msg_id, 1, nonce, K) == 0) {
                        // Compute expected session key: hash(K||A||B||r1||r2)
                        uint8_t input[16 + 6 + 6 + 4 + 4];
                        memcpy(input, K, 16);
                        memcpy(input + 16, local_mac, 6);
                        memcpy(input + 22, peer_mac, 6);
                        memcpy(input + 28, &r1, 4);
                        memcpy(input + 32, &r2, 4);
                        hash(session_key, input, sizeof(input));
                        ESP_LOGI(TAG, "Session key derived:");
                        ESP_LOG_BUFFER_HEX(TAG, session_key, 32);
                        current_state = DONE;
                    } else current_state = ERROR;
                }
                break;

            case DONE:
                ESP_LOGI(TAG, "✅ Authentication complete");
                cycle_light();
                vTaskDelay(pdMS_TO_TICKS(2000));
                break;

            case ERROR:
                ESP_LOGE(TAG, "❌ Protocol error");
                vTaskDelay(pdMS_TO_TICKS(3000));
                break;
        }
        vTaskDelay(pdMS_TO_TICKS(200));
    }
}
