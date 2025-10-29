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
        printf("A: auth_verify() returned %d, but recomputed tag matched (accepting)\n", rv);
        return 0;
    }
    return -1;
}

void app_main(void) {
    printf("=== Access Point (A) starting ===\n");
    setup_responder(TIMEOUT_MS, "58:8c:81:42:06:64");  // Station MAC

    uint8_t nA[8];
    esp_fill_random(nA, sizeof(nA));

    // ---- m1 ----
    handshake_msg_t m1 = (handshake_msg_t){0};
    m1.step = 1;
    memcpy(m1.sender_mac, local_mac_addr, 6);
    memcpy(m1.nonce, nA, 8);
    transmit(remote_mac_addr, (uint8_t*)&m1, sizeof(m1));
    printf("A: Sent m1 (nA)\n");

    // ---- receive m2 ----
    handshake_msg_t m2 = {0};
    if (get_message(&m2) != 1) { printf("A: Failed to receive m2\n"); return; }
    printf("A: Received m2 from S\n");

    // KA = prf(PMK, S||A||nA||nS)
    uint8_t KA[16];
    uint8_t prf_in[PRF_IN_LEN];
    memcpy(prf_in + 0,  m2.sender_mac, 6);
    memcpy(prf_in + 6,  local_mac_addr, 6);
    memcpy(prf_in + 12, nA, 8);
    memcpy(prf_in + 20, m2.nonce, 8);
    prf(KA, sizeof(KA), prf_in, sizeof(prf_in), PMK);

    // verify m2 over (step||sender_mac||nonce)
    uint8_t auth_in[AUTH_IN_LEN];
    memcpy(auth_in + 0, &m2.step, 1);
    memcpy(auth_in + 1, m2.sender_mac, 6);
    memcpy(auth_in + 7, m2.nonce, 8);
    if (verify_tag(m2.tag, auth_in, sizeof(auth_in), KA) == 0)
        printf("A: Auth OK for m2\n");
    else { printf("A: Auth FAIL for m2\n"); return; }

    // ---- m3 ----
    handshake_msg_t m3 = (handshake_msg_t){0};
    m3.step = 3;
    memcpy(m3.sender_mac, local_mac_addr, 6);
    memcpy(m3.nonce, nA, 8);
    memcpy(auth_in + 0, &m3.step, 1);
    memcpy(auth_in + 1, m3.sender_mac, 6);
    memcpy(auth_in + 7, m3.nonce, 8);
    auth(m3.tag, auth_in, sizeof(auth_in), KA);
    transmit(remote_mac_addr, (uint8_t*)&m3, sizeof(m3));
    printf("A: Sent m3\n");

    // ---- receive m4 ----
    handshake_msg_t m4 = {0};
    if (get_message(&m4) != 1) { printf("A: Failed to receive m4\n"); return; }
    memcpy(auth_in + 0, &m4.step, 1);
    memcpy(auth_in + 1, m4.sender_mac, 6);
    memcpy(auth_in + 7, m4.nonce, 8);
    if (verify_tag(m4.tag, auth_in, sizeof(auth_in), KA) == 0)
        printf("A: Auth OK for m4 — handshake complete.\n");
    else { printf("A: Auth FAIL for m4\n"); return; }

    cycle_light();
}
