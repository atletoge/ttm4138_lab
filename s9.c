// standard C library headers
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

// ESP headers
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/queue.h>
#include <driver/gpio.h>
#include <esp_log.h>
#include <esp_random.h>
#include <esp_wifi.h>
#include <esp_mac.h>
#include <led_strip.h>
#include <nvs_flash.h>
#include <sdkconfig.h>

// crypto primitive headers
#include "auth.h"
#include "aead.h"
#include "hash.h"
#include "ecc.h"
#include "printstate.h"
#include "test_helper.h"

// project headers
#include "global_variables.h"
#include "ttm4138_ecc.h"
#include "ttm4138_setup.h"
#include "ttm4138_utils.h"
#include "ttm4138_communication.h"

#pragma pack(1)

// protocol specific
#define TIMEOUT_MS 30000

#define CRYPTO_WORDS_NUM 8
#define H_SIZE 16
#define KEY_LEN 16

uint8_t pmk[KEY_LEN] = {0, 0, 0, 0, 0, 0, 0, 0};
typedef uint8_t hash_t[H_SIZE];

// enums
typedef enum {
    R_STATE_1,
    R_STATE_2,
    R_STATE_ERROR,
    R_STATE_FINISHED,
} responder_state_t;

typedef enum {
    I_STATE_1,
    I_STATE_2,
    I_STATE_3,
    I_STATE_ERROR,
    I_STATE_FINISHED,
} initiator_state_t;

typedef enum MessageType{
    POINT_MESSAGE,
    HASH_MESSAGE,
} message_type_t;

typedef struct ResultType {
    result_t result;
    message_type_t msg_type;
} result_type_t;

typedef struct {
    uint32_t x[CRYPTO_WORDS_NUM+1];
    uint32_t y[CRYPTO_WORDS_NUM+1];
} curve_point_t;

typedef struct {
    message_type_t message_type;
    uint32_t s[CRYPTO_WORDS_NUM+1];
    curve_point_t E;
} point_message_t;

typedef struct {
    message_type_t message_type;
    hash_t hash;
} hash_message_t;

typedef struct PrfSeed{
    uint32_t k[CRYPTO_WORDS_NUM+1];
    uint32_t s1[CRYPTO_WORDS_NUM+1];
    curve_point_t E1;
    uint32_t s2[CRYPTO_WORDS_NUM+1];
    curve_point_t E2;
} prf_seed_t;
// global variables
initiator_state_t current_state_initiator;
responder_state_t current_state_responder;
// curve_point_t P;
curve_point_t P = {
    .x = {0xD898C296, 0xF4A13945, 0x2DEB33A0, 0x77037D81,
          0x63A440F2, 0xF8BCE6E5, 0xE12C4247, 0x6B17D1F2},
    .y = {0x37BF51F5, 0xCBB64068, 0x6B315ECE, 0x2BCE3357,
          0x7C0F9E16, 0x8EE7EB4A, 0xFE1A7F9B, 0x4FE342E2}
};

// initiator's variables
uint32_t r_a[CRYPTO_WORDS_NUM+1];
uint32_t m_a[CRYPTO_WORDS_NUM+1];
uint32_t s_a[CRYPTO_WORDS_NUM+1];
curve_point_t E_a;
curve_point_t K_1a;
curve_point_t K_2a;
curve_point_t K_a;
hash_t h_a;

// responder's variables
uint32_t r_b[CRYPTO_WORDS_NUM+1];
uint32_t m_b[CRYPTO_WORDS_NUM+1];
uint32_t s_b[CRYPTO_WORDS_NUM+1];
curve_point_t E_b;
curve_point_t K_1b;
curve_point_t K_2b;
curve_point_t K_b;

// shared variables
point_message_t rcvd_point_msg;
point_message_t point_msg;
hash_message_t rcvd_hash_msg;
hash_message_t hash_message;

int compearHash(hash_t a, hash_t b){
    for (int i = 0; i < H_SIZE; i++) {
        if (a[i] != b[i]){
            return 0;
        }
    }
    return 1;
}

result_type_t parse_frame(received_frame_info_t frame_info) {
    message_type_t* m_type = (message_type_t*)frame_info.frame->data;
    result_type_t result_type = {.msg_type = *m_type};
    switch (*m_type) {
    case POINT_MESSAGE:
        point_message_t* point_message = (point_message_t*)frame_info.frame->data;
        // The following imporvements can be made:
            // Check if point on curve
            // Chek if s < q
        result_type.result = RESULT_VALID_FORMAT;
        break;
    case HASH_MESSAGE:
        result_type.result = RESULT_VALID_FORMAT;
        break;
    }

    return result_type;
}


// void fsm_handler_initiator(result_t result, received_frame_info_t received_frame_info) {
void initiator_state_machine(result_type_t result_type, received_frame_info_t received_frame_info){
    switch (current_state_initiator) {
    case I_STATE_1:
        switch (result_type.result) {
        case RESULT_VALID_FORMAT:
            cycle_light();
            // calculations
            ecc_setRandom(r_a);
            ecc_fieldModO(r_a, r_a, CRYPTO_WORDS_NUM);
            ecc_setRandom(m_a);
            ecc_fieldModO(m_a, m_a, CRYPTO_WORDS_NUM);
            ecc_fieldAddModO(r_a, m_a, s_a, CRYPTO_WORDS_NUM);
            uint32_t m_a_inv[CRYPTO_WORDS_NUM];
            ecc_fieldNegationModO(m_a, m_a_inv, CRYPTO_WORDS_NUM);
            ecc_ec_mult(P.x, P.y, m_a_inv, E_a.x, E_a.y);
            ecc_setZero(m_a, CRYPTO_WORDS_NUM);
            ecc_setZero(m_a_inv, CRYPTO_WORDS_NUM);

            // format data
            point_msg.message_type = POINT_MESSAGE;
            memcpy(point_msg.s, s_a, sizeof(point_msg.s));
            memcpy(&point_msg.E, &E_a, sizeof(point_msg.E));

            // transmit
            transmit(remote_mac_addr, (uint8_t*)&point_msg, sizeof(point_msg));
            start_timeout_timer();

            // transition
            current_state_initiator = I_STATE_2;
            // logging
            ESP_LOGI(TAG_FSM, "Transitioning to STATE_2");
            break;
        case RESULT_INVALID_FORMAT:
            ESP_LOGE("current_state_responder", "Invalid format");
            current_state_responder = R_STATE_ERROR;
            break;
        case RESULT_TIMEOUT:
            ESP_LOGE("current_state_responder", "Timeout");
            current_state_responder = R_STATE_ERROR;
            break;
        }
        break;
    case I_STATE_2:
        switch (result_type.result) {
        case RESULT_VALID_FORMAT:
            cycle_light();
            // GetProtocollMessage(&rcvd_point_msg);
            if (result_type.msg_type != POINT_MESSAGE){
                ESP_LOGE("station_state_machine", "Invalid message type for state");
                current_state_initiator = I_STATE_ERROR;
                break;
            }
            memcpy(&rcvd_point_msg, received_frame_info.frame->data, sizeof(rcvd_point_msg));
            ecc_ec_mult(P.x, P.y, rcvd_point_msg.s, K_1a.x, K_1a.y);
            ecc_ec_add(K_1a.x, K_1a.y, rcvd_point_msg.E.x, rcvd_point_msg.E.y, K_2a.x, K_2a.y);
            ecc_ec_mult(K_2a.x, K_2a.y, r_a, K_a.x, K_a.y);
            prf_seed_t p_seed = {0};
            ecc_copy(K_a.x, p_seed.k, CRYPTO_WORDS_NUM);
            ecc_copy(s_a, p_seed.s1, CRYPTO_WORDS_NUM);
            ecc_copy(rcvd_point_msg.s, p_seed.s2, CRYPTO_WORDS_NUM);
            memcpy(&p_seed.E1, &E_a, sizeof(p_seed.E1));
            memcpy(&p_seed.E2, &rcvd_point_msg.E, sizeof(p_seed.E2));
            prf(h_a, sizeof(h_a), (uint8_t*) &p_seed, sizeof(p_seed), pmk);
            hash_message.message_type = HASH_MESSAGE;
            memcpy(hash_message.hash, h_a, sizeof(hash_message.hash));

            // transmit
            transmit(remote_mac_addr, (uint8_t*)&hash_message, sizeof(hash_message));
            start_timeout_timer();

            // transition
            current_state_initiator = I_STATE_3;
            // logging
            ESP_LOGI(TAG_FSM, "Transitioning to STATE_3");
            break;
        case RESULT_INVALID_FORMAT:
            ESP_LOGE("current_state_responder", "Invalid format");
            current_state_responder = R_STATE_ERROR;
            break;
        case RESULT_TIMEOUT:
            ESP_LOGE("current_state_responder", "Timeout");
            current_state_responder = R_STATE_ERROR;
            break;
        }
        break;
    case I_STATE_3:
        switch (result_type.result) {
        case RESULT_VALID_FORMAT:
            cycle_light();
            // GetHashMessage(&rcvd_hash_msg);
            if (result_type.msg_type != HASH_MESSAGE){
                ESP_LOGE("station_state_machine", "Invalid message type for state");
                current_state_initiator = I_STATE_ERROR;
                break;
            }
            memcpy(&rcvd_hash_msg, received_frame_info.frame->data, sizeof(rcvd_hash_msg));
            print("h_a: ");
            for (size_t i = 0; i < sizeof(h_a); i++) {
                printf("%02X ", h_a[i]);  // Print each byte as two hex digits
            }
            printf("\n");
            print("rcvd_hash_msg.hash: ");
            for (size_t i = 0; i < sizeof(rcvd_hash_msg.hash); i++) {
                printf("%02X ", rcvd_hash_msg.hash[i]);  // Print each byte as two hex digits
            }
            printf("\n");
            if(compearHash(rcvd_hash_msg.hash, h_a)){
                ESP_LOGI("responder_state_machine", "Hashes are matching");
                // transition
                current_state_initiator = I_STATE_FINISHED;
            }else{
                ESP_LOGE("responder_state_machine", "Hashes does not match");
                // transition
                current_state_initiator = I_STATE_ERROR;
            }
            ESP_LOGI(TAG_FSM, "Transitioning to STATE_FINISHED or STATE_ERROR");
            // logging
            break;
        case RESULT_INVALID_FORMAT:
            ESP_LOGE("current_state_responder", "Invalid format");
            current_state_responder = R_STATE_ERROR;
            break;
        case RESULT_TIMEOUT:
            ESP_LOGE("current_state_responder", "Timeout");
            current_state_responder = R_STATE_ERROR;
            break;
        }
        break;
    case I_STATE_FINISHED:
        ESP_LOGI(TAG_FSM, "In finished state waiting for reload");
        vTaskDelay(100);
        break;
    case I_STATE_ERROR:
        ESP_LOGE(TAG_FSM, "In error state waiting for reload");
        vTaskDelay(100);
        break;
    }
     vTaskDelay(1);
}

//void fsm_handler_responder(result_t result, received_frame_info_t received_frame_info) {
void responder_state_machine(result_type_t result_type, received_frame_info_t received_frame_info){
    switch (current_state_responder) {
    case R_STATE_1:
        switch (result_type.result) {
        case RESULT_VALID_FORMAT:
            cycle_light();
            // GetProtocollMessage(&rcvd_point_msg);
            if (result_type.msg_type != POINT_MESSAGE){
                ESP_LOGE("station_state_machine", "Invalid message type for state");
                current_state_initiator = R_STATE_ERROR;
                break;
            }
            memcpy(&rcvd_point_msg, received_frame_info.frame->data, sizeof(rcvd_point_msg));
            ecc_setRandom(r_b);
            ecc_fieldModO(r_b, r_b, CRYPTO_WORDS_NUM);
            ecc_setRandom(m_b);
            ecc_fieldModO(m_b, m_b, CRYPTO_WORDS_NUM);
            ecc_fieldAddModO(r_b, m_b, s_b, CRYPTO_WORDS_NUM);
            ecc_fieldModO(s_b, s_b, CRYPTO_WORDS_NUM);
            uint32_t m_b_inv[CRYPTO_WORDS_NUM];
            ecc_fieldNegationModO(m_b, m_b_inv, CRYPTO_WORDS_NUM);
            ecc_ec_mult(P.x, P.y, m_b_inv, E_b.x, E_b.y);
            ecc_setZero(m_b, CRYPTO_WORDS_NUM);
            ecc_setZero(m_b_inv, CRYPTO_WORDS_NUM);

            // format data
            point_msg.message_type = POINT_MESSAGE;
            memcpy(point_msg.s, s_b, sizeof(point_msg.s));
            memcpy(&point_msg.E, &E_b, sizeof(point_msg.E));

            // transmit
            transmit(remote_mac_addr, (uint8_t*)&point_msg, sizeof(point_msg));
            start_timeout_timer();
            // transition
            current_state_responder = R_STATE_2;
            // logging
            ESP_LOGI(TAG_FSM, "Transitioning to STATE_2");
            break;
        case RESULT_INVALID_FORMAT:
            ESP_LOGE("current_state_responder", "Invalid format");
            current_state_responder = R_STATE_ERROR;
            break;
        case RESULT_TIMEOUT:
            ESP_LOGE("current_state_responder", "Timeout");
            current_state_responder = R_STATE_ERROR;
            break;
        }
        break;
    case R_STATE_2:
        switch (result_type.result) {
        case RESULT_VALID_FORMAT:
            cycle_light();
            // GetHashMessage(&rcvd_hash_msg);
            if (result_type.msg_type != HASH_MESSAGE){
                ESP_LOGE("station_state_machine", "Invalid message type for state");
                current_state_initiator = R_STATE_ERROR;
                break;
            }
            memcpy(&rcvd_hash_msg, received_frame_info.frame->data, sizeof(rcvd_hash_msg));
            ecc_ec_mult(P.x, P.y, rcvd_point_msg.s, K_1b.x, K_1b.y);
            ecc_ec_add(K_1b.x, K_1b.y, rcvd_point_msg.E.x, rcvd_point_msg.E.y, K_2b.x, K_2b.y);
            ecc_ec_mult(K_2b.x, K_2b.y, r_b, K_b.x, K_b.y);
            prf_seed_t p_seed = {0};
            ecc_copy(K_b.x, p_seed.k, CRYPTO_WORDS_NUM);
            ecc_copy(s_b, p_seed.s2, CRYPTO_WORDS_NUM);
            ecc_copy(rcvd_point_msg.s, p_seed.s1, CRYPTO_WORDS_NUM);
            memcpy(&p_seed.E2, &E_b, sizeof(p_seed.E2));
            memcpy(&p_seed.E1, &rcvd_point_msg.E, sizeof(p_seed.E1));
            hash_message.message_type = HASH_MESSAGE;
            hash_t h_b;
            prf(h_b, sizeof(h_b), (uint8_t*) &p_seed, sizeof(p_seed), pmk);
            memcpy(hash_message.hash, h_b, sizeof(hash_message.hash));

            print("h_b: ");
            for (size_t i = 0; i < sizeof(h_b); i++) {
                printf("%02X ", h_b[i]);  // Print each byte as two hex digits
            }
            printf("\n");
            print("rcvd_hash_msg.hash: ");
            for (size_t i = 0; i < sizeof(rcvd_hash_msg.hash); i++) {
                printf("%02X ", rcvd_hash_msg.hash[i]);  // Print each byte as two hex digits
            }
            printf("\n");
            if(compearHash(rcvd_hash_msg.hash, h_b)){
                ESP_LOGI("responder_state_machine", "Hashes are matching");
                // transition
                current_state_responder = R_STATE_FINISHED;
            }else{
                ESP_LOGE("responder_state_machine", "Hashes does not match");
                // transition
                current_state_responder = R_STATE_ERROR;
            }

            // transmit
            transmit(remote_mac_addr, (uint8_t*)&hash_message, sizeof(hash_message));
            start_timeout_timer();

            ESP_LOGI(TAG_FSM, "Transitioning to STATE_FINISHED or STATE_ERROR");
            // logging
            break;
        case RESULT_INVALID_FORMAT:
            ESP_LOGE("current_state_responder", "Invalid format");
            current_state_responder = R_STATE_ERROR;
            break;
        case RESULT_TIMEOUT:
            ESP_LOGE("current_state_responder", "Timeout");
            current_state_responder = R_STATE_ERROR;
            break;
        }
        break;
    case R_STATE_FINISHED:
        ESP_LOGI(TAG_FSM, "In finished state waiting for reload");
        vTaskDelay(100);
        break;
    case R_STATE_ERROR:
        ESP_LOGE(TAG_FSM, "In error state waiting for reload");
        vTaskDelay(100);
        break;
    }
    vTaskDelay(1);
}

void fsm_task(void* arg) {
    received_frame_info_t received_frame_info;
    result_type_t result_type;
    while (1) {
        if (xQueueReceive(fsm_event_queue, &received_frame_info, pdMS_TO_TICKS(TIMEOUT_MS))) {
            xTimerStop(timeout_timer, 0);
            xQueueReset(fsm_event_queue);
            if (received_frame_info.contains_frame == 0) { // timeout
                result_type.result = RESULT_TIMEOUT;
            } else {
                result_type = parse_frame(received_frame_info);
            }

            if (device_communication_role == ROLE_INITIATOR) {
                initiator_state_machine(result_type, received_frame_info);
            } else if (device_communication_role == ROLE_RESPONDER) {
                responder_state_machine(result_type, received_frame_info);
            }
            if (received_frame_info.contains_frame) {
                free(received_frame_info.frame); // id 1
            }
        }
    }
}

void start_initiator_fsm() {
    received_frame_info_t dummy = { .contains_frame = 0 };
    result_type_t result_type= {.msg_type = POINT_MESSAGE};
    initiator_state_machine(result_type,dummy);
}


void app_main(void) {
    strcpy(initiator_mac_addr_string, "58:8C:81:42:0F:30");
    strcpy(responder_mac_addr_string, "58:8C:81:42:06:64");
    setup(TIMEOUT_MS, REC_UNICAST);

    if (device_communication_role == ROLE_INITIATOR) {
        // initiator program
        printf("\n");
        ESP_LOGI("app_main", "This device acts an initiator");
        printf("\n");

        current_state_initiator = I_STATE_1;
        xTaskCreate(fsm_task, "initiator_state_machine", 4096, NULL, 10, NULL);
        start_initiator_fsm();

    } else if (device_communication_role == ROLE_RESPONDER) {
        // responder program
        printf("\n");
        ESP_LOGI("app_main", "This device acts a responder");
        printf("\n");

        current_state_responder = R_STATE_1;
        xTaskCreate(fsm_task, "responder_state_machine", 4096, NULL, 10, NULL);

    } else {
        ESP_LOGE("app_main", "Device's MAC address doesn't match setup");
    }
}