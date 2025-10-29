#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdbool.h>

#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"

#include "ttm4138_setup.h"
#include "ttm4138_communication.h"
#include "ttm4138_utils.h"
#include "global_variables.h"
#include "auth.h"
#include "hash.h"

#ifndef CRYPTO_BYTES
#define CRYPTO_BYTES 16   // default to 128-bit if not provided by auth.h
#endif

#define TIMEOUT_MS   3000
#define AUTH_IN_LEN  (1 + 6 + 8)
#define PRF_IN_LEN   (6 + 6 + 8 + 8)

#pragma pack(push, 1)
typedef struct {
    uint8_t step;
    uint8_t sender_mac[6];
    uint8_t nonce[8];
    uint8_t tag[CRYPTO_BYTES];
} handshake_msg_t;
#pragma pack(pop)

static const uint8_t PMK[16] = {
    0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
    0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x10
};

// Wrapper that obeys README semantics (0 == success), with a safe fallback.
static int verify_tag(const uint8_t *tag, const uint8_t *msg, size_t len, const uint8_t *key) {
    int rv = auth_verify(tag, msg, (unsigned long long)len, key);
    if (rv == 0) return 0; // README: 0 == tag matches (success)

    // Fallback: recompute and constant-time compare
    uint8_t t[CRYPTO_BYTES];
    auth(t, msg, (unsigned long long)len, key);
    unsigned diff = 0;
    for (size_t i = 0; i < CRYPTO_BYTES; i++) diff |= (unsigned)(t[i] ^ tag[i]);
    if (diff == 0) {
        printf("S: auth_verify() returned %d, but recomputed tag matched (accepting)\n", rv);
        return 0;
    }
    return -1;
}

static int get_message(handshake_msg_t *out) {
    received_frame_info_t rfi;
    if (xQueueReceive(fsm_event_queue, &rfi, portMAX_DELAY)) {
        if (!rfi.contains_frame) return 0;
        memcpy(out, rfi.frame->data, sizeof(*out));
        free(rfi.frame);
        return 1;
    }
    return -1;
}

void app_main(void) {
    printf("=== Station (S) starting ===\n");
    setup_initiator(TIMEOUT_MS, "58:8c:81:42:0f:30");  // AP MAC

    // ---- receive m1 ----
    handshake_msg_t m1 = (handshake_msg_t){0};
    if (get_message(&m1) != 1) { printf("S: Failed to receive m1\n"); return; }
    printf("S: Received m1 (nA)\n");

    // ---- nS ----
    uint8_t nS[8];
    esp_fill_random(nS, sizeof(nS));

    // KS = prf(PMK, S||A||nA||nS)
    uint8_t KS[16];
    uint8_t prf_in[PRF_IN_LEN];
    memcpy(prf_in + 0,  local_mac_addr, 6);
    memcpy(prf_in + 6,  m1.sender_mac, 6);
    memcpy(prf_in + 12, m1.nonce, 8);
    memcpy(prf_in + 20, nS, 8);
    prf(KS, sizeof(KS), prf_in, sizeof(prf_in), PMK);

    // ---- m2 ----
    handshake_msg_t m2 = (handshake_msg_t){0};
    m2.step = 2;
    memcpy(m2.sender_mac, local_mac_addr, 6);
    memcpy(m2.nonce, nS, 8);

    uint8_t auth_in[AUTH_IN_LEN];
    memcpy(auth_in + 0, &m2.step, 1);
    memcpy(auth_in + 1, m2.sender_mac, 6);
    memcpy(auth_in + 7, m2.nonce, 8);
    auth(m2.tag, auth_in, sizeof(auth_in), KS);
    transmit(remote_mac_addr, (uint8_t*)&m2, sizeof(m2));
    printf("S: Sent m2\n");

    // ---- receive m3 ----
    handshake_msg_t m3 = (handshake_msg_t){0};
    if (get_message(&m3) != 1) { printf("S: Failed to receive m3\n"); return; }

    memcpy(auth_in + 0, &m3.step, 1);
    memcpy(auth_in + 1, m3.sender_mac, 6);
    memcpy(auth_in + 7, m3.nonce, 8);
    if (verify_tag(m3.tag, auth_in, sizeof(auth_in), KS) == 0)
        printf("S: Auth OK for m3\n");
    else { printf("S: Auth FAIL for m3\n"); return; }

    // ---- m4 ----
    handshake_msg_t m4 = (handshake_msg_t){0};
    m4.step = 4;
    memcpy(m4.sender_mac, local_mac_addr, 6);
    memset(m4.nonce, 0, sizeof(m4.nonce));
    memcpy(auth_in + 0, &m4.step, 1);
    memcpy(auth_in + 1, m4.sender_mac, 6);
    memcpy(auth_in + 7, m4.nonce, 8);
    auth(m4.tag, auth_in, sizeof(auth_in), KS);
    transmit(remote_mac_addr, (uint8_t*)&m4, sizeof(m4));
    printf("S: Sent m4 — handshake complete.\n");

    cycle_light();
}
