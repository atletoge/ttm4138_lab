#include <stdio.h>
#include <string.h>
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_random.h"
#include "global_variables.h"

#include "aead.h"
#include "hash.h"
#include "ttm4138_setup.h"
#include "ttm4138_utils.h"
#include "ttm4138_communication.h"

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

static uint8_t K[16] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
                        0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F};

static uint8_t local_mac[6];
static uint8_t peer_mac[6];
static uint8_t session_key[32];
static uint32_t r1_recv = 0, r2 = 0;
static uint8_t nonce[16] = {0};

enum State {
    WAIT_M1, SEND_M2, WAIT_M3, SEND_M4, WAIT_M5,
    SEND_M6, WAIT_SECURE_DATA, SEND_SECURE_ACK, DONE, ERROR
};
static enum State current_state = WAIT_M1;

static void send_message(protocol_message_t *m) {
    esp_err_t err = transmit(m->receiver, (uint8_t*)m, sizeof(*m));
    if (err != ESP_OK)
        ESP_LOGE(TAG, "Transmit failed (%d)", err);
}

int GetMessage(protocol_message_t* protocol_message) {
    received_frame_info_t received_frame_info;
    if (xQueueReceive(fsm_event_queue, &received_frame_info, portMAX_DELAY)) {
        if (received_frame_info.contains_frame == 0) return 0;
        memcpy(protocol_message,
               received_frame_info.frame->data,
               sizeof(*protocol_message));
        free(received_frame_info.frame);
        return 1;
    }
    return -1;
}

static int receive_message(protocol_message_t *m) {
    return GetMessage(m);
}

void app_main(void) {
    ESP_LOGI(TAG, "Starting Responder...");
    setup_responder(TIMEOUT_MS, "58:8C:81:42:06:64"); // peer = initiator
    memcpy(local_mac, local_mac_addr, 6);
    memcpy(peer_mac, remote_mac_addr, 6);

    protocol_message_t msg, rcv;
    unsigned long long clen;

    while (1) {
        switch (current_state) {
            // --- SESSION 7 AUTHENTICATION ---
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
                    uint8_t plain[64]; unsigned long long plen;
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
                memcpy(plain+4, &r2, 4);
                msg.msg_id = 4;
                memcpy(msg.sender, local_mac, 6);
                memcpy(msg.receiver, peer_mac, 6);
                ascon_aead_encrypt(msg.payload, &clen, plain, 8,
                                   (uint8_t*)&msg.msg_id, 1, nonce, K);
                msg.payload_len = clen;
                send_message(&msg);
                current_state = WAIT_M5;
                break;
            }

            case WAIT_M5:
                if (receive_message(&rcv) > 0 && rcv.msg_id == 5) {
                    ESP_LOGI(TAG, "← M5 Confirmation");
                    uint8_t plain[64]; unsigned long long plen;
                    if (ascon_aead_decrypt(plain, &plen, rcv.payload, rcv.payload_len,
                                           (uint8_t*)&rcv.msg_id, 1, nonce, K) == 0) {
                        uint32_t s2; memcpy(&s2, plain, 4);
                        if (s2 == r2) current_state = SEND_M6;
                        else current_state = ERROR;
                    } else current_state = ERROR;
                }
                break;

            case SEND_M6: {
                ESP_LOGI(TAG, "→ M6 Session key");
                uint8_t input[16+6+6+4+4];
                memcpy(input, K, 16);
                memcpy(input+16, peer_mac, 6);
                memcpy(input+22, local_mac, 6);
                memcpy(input+28, &r1_recv, 4);
                memcpy(input+32, &r2, 4);
                hash(session_key, input, sizeof(input));
                msg.msg_id = 6;
                memcpy(msg.sender, local_mac, 6);
                memcpy(msg.receiver, peer_mac, 6);
                ascon_aead_encrypt(msg.payload, &clen, session_key, 32,
                                   (uint8_t*)&msg.msg_id, 1, nonce, K);
                msg.payload_len = clen;
                send_message(&msg);
                current_state = WAIT_SECURE_DATA;
                break;
            }

            // --- SESSION 8 SECURE DATA EXCHANGE ---
            case WAIT_SECURE_DATA:
                if (receive_message(&rcv) > 0 && rcv.msg_id == 7) {
                    ESP_LOGI(TAG, "← D1 Secure data message");
                    uint8_t plain[64]; unsigned long long plen;
                    if (ascon_aead_decrypt(plain, &plen, rcv.payload, rcv.payload_len,
                                           (uint8_t*)&rcv.msg_id, 1, (uint8_t[16]){0}, session_key) == 0) {
                        ESP_LOGI(TAG, "Decrypted message: %s", plain);
                        current_state = SEND_SECURE_ACK;
                    } else current_state = ERROR;
                }
                break;

            case SEND_SECURE_ACK: {
                ESP_LOGI(TAG, "→ D2 Secure ACK");
                const char* ack_msg = "ACK from responder";
                uint8_t cipher[80]; unsigned long long clen2;

                msg.msg_id = 8;
                memcpy(msg.sender, local_mac, 6);
                memcpy(msg.receiver, peer_mac, 6);
                ascon_aead_encrypt(cipher, &clen2, (uint8_t*)ack_msg, strlen(ack_msg)+1,
                                   (uint8_t*)&msg.msg_id, 1, (uint8_t[16]){0}, session_key);
                memcpy(msg.payload, cipher, clen2);
                msg.payload_len = clen2;
                send_message(&msg);
                current_state = DONE;
                break;
            }

            case DONE:
                ESP_LOGI(TAG, "✅ Secure data exchange complete");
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
