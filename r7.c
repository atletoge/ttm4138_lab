#include <stdio.h>
#include <string.h>
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_random.h"          // for esp_fill_random()
#include "global_variables.h"    // for fsm_event_queue, received_frame_info_t

#include "aead.h"                // from aead.md
#include "hash.h"                // from hash.md
#include "ttm4138_setup.h"       // setup_responder()
#include "ttm4138_utils.h"       // cycle_light(), start_timeout_timer()
#include "ttm4138_communication.h" // transmit(), frame structs

#define TAG "RESPONDER"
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
static uint8_t session_key[32];

enum State { WAIT_M1, SEND_M2, WAIT_M3, SEND_M4, WAIT_M5, SEND_M6, DONE, ERROR };
static enum State current_state = WAIT_M1;

static uint32_t r1_recv = 0, r2 = 0;
static uint8_t nonce[16] = {0};

static void send_message(protocol_message_t *m) {
    esp_err_t err = transmit(m->receiver, (uint8_t*)m, sizeof(*m));
    if (err != ESP_OK)
        ESP_LOGE(TAG, "Transmit failed (%d)", err);
}

static int receive_message(protocol_message_t *m) {
    return GetMessage(m);
}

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
    ESP_LOGI(TAG, "Starting Responder...");
    // set peer MAC = initiator (58:8C:81:42:06:64)
    setup_responder(TIMEOUT_MS, "58:8C:81:42:06:64");
    memcpy(local_mac, local_mac_addr, 6);
    memcpy(peer_mac, remote_mac_addr, 6);

    protocol_message_t msg;
    protocol_message_t rcv;
    unsigned long long clen;

    while (1) {
        switch (current_state) {
            case WAIT_M1:
                if (receive_message(&rcv) > 0 && rcv.msg_id == 1) {
                    ESP_LOGI(TAG, "← M1 Ready?");
                    current_state = SEND_M2;
                }
                break;

            case SEND_M2:
                ESP_LOGI(TAG, "→ M2 Go!");
                msg.msg_id = 2;
                memcpy(msg.sender, local_mac, 6);
                memcpy(msg.receiver, peer_mac, 6);
                strcpy((char*)msg.payload, "Go!");
                msg.payload_len = strlen("Go!") + 1;
                send_message(&msg);
                current_state = WAIT_M3;
                break;

            case WAIT_M3:
                if (receive_message(&rcv) > 0 && rcv.msg_id == 3) {
                    ESP_LOGI(TAG, "← M3 Challenge");
                    uint8_t plain[64];
                    unsigned long long plen;
                    if (ascon_aead_decrypt(plain, &plen, rcv.payload, rcv.payload_len,
                                           (uint8_t*)&rcv.msg_id, 1, nonce, K) == 0) {
                        memcpy(&r1_recv, plain, 4);
                        current_state = SEND_M4;
                    } else current_state = ERROR;
                }
                break;

            case SEND_M4: {
                ESP_LOGI(TAG, "→ M4 Response");
                esp_fill_random(&r2, sizeof(r2));
                uint8_t plain[8];
                memcpy(plain, &r1_recv, 4);
                memcpy(plain + 4, &r2, 4);
                msg.msg_id = 4;
                memcpy(msg.sender, local_mac, 6);
                memcpy(msg.receiver, peer_mac, 6);
                ascon_aead_encrypt(msg.payload, &clen, plain, sizeof(plain),
                                   (uint8_t*)&msg.msg_id, 1, nonce, K);
                msg.payload_len = clen;
                send_message(&msg);
                current_state = WAIT_M5;
                break;
            }

            case WAIT_M5:
                if (receive_message(&rcv) > 0 && rcv.msg_id == 5) {
                    ESP_LOGI(TAG, "← M5 Confirmation");
                    uint8_t plain[64];
                    unsigned long long plen;
                    if (ascon_aead_decrypt(plain, &plen, rcv.payload, rcv.payload_len,
                                           (uint8_t*)&rcv.msg_id, 1, nonce, K) == 0) {
                        uint32_t s2;
                        memcpy(&s2, plain, 4);
                        if (s2 == r2)
                            current_state = SEND_M6;
                        else
                            current_state = ERROR;
                    } else current_state = ERROR;
                }
                break;

            case SEND_M6: {
                ESP_LOGI(TAG, "→ M6 Session key");
                uint8_t input[16 + 6 + 6 + 4 + 4];
                memcpy(input, K, 16);
                memcpy(input + 16, peer_mac, 6);
                memcpy(input + 22, local_mac, 6);
                memcpy(input + 28, &r1_recv, 4);
                memcpy(input + 32, &r2, 4);
                hash(session_key, input, sizeof(input));
                msg.msg_id = 6;
                memcpy(msg.sender, local_mac, 6);
                memcpy(msg.receiver, peer_mac, 6);
                ascon_aead_encrypt(msg.payload, &clen, session_key, 32,
                                   (uint8_t*)&msg.msg_id, 1, nonce, K);
                msg.payload_len = clen;
                send_message(&msg);
                current_state = DONE;
                break;
            }

            case DONE:
                ESP_LOGI(TAG, "✅ Authentication complete");
                ESP_LOG_BUFFER_HEX(TAG, session_key, 32);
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
