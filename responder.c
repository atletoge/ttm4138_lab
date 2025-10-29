#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include "ttm4138_setup.h"
#include "ttm4138_communication.h"
#include "ttm4138_utils.h"
#include "aead.h"

#define ID_INIT "INITIAT"
#define ID_RESP "RESPOND"

typedef struct __attribute__((packed)) {
    uint32_t n;
    char id[8];
} proto_msg_t;

extern QueueHandle_t fsm_event_queue;

static const unsigned char key[16] = {
    't','t','m','4','1','3','8','_','s','e','c','r','e','t','k','y'
};

int GetMessage(uint8_t* buffer, uint16_t* received_len) {
    received_frame_info_t info;
    if (xQueueReceive(fsm_event_queue, &info, portMAX_DELAY)) {
        if (info.contains_frame == 0) return 0;
        *received_len = sizeof(proto_msg_t) + 16;
        memcpy(buffer, info.frame->data, *received_len);
        free(info.frame);
        return 1;
    }
    return -1;
}

void app_main(void) {
    uint8_t dest_mac[6];
    uint32_t n0 = 12345;
    strmac_to_mac(dest_mac, "58:8C:81:42:06:64");

    setup_responder(2000, "58:8C:81:42:06:64");
    printf("Responder started (MAC 58:8C:81:42:0F:30).\n");

    unsigned char nonce[16] = {0};
    uint8_t recv_buf[80];
    uint16_t recv_len;

    for (int round = 0; round < 6; round++) {
        nonce[15] = round;
        if (!GetMessage(recv_buf, &recv_len)) continue;

        printf("\n[Round %d] Received ciphertext:\n", round);
        print_bytes(recv_buf, recv_len);

        unsigned char plaintext[80];
        unsigned long long mlen;
        int res = ascon_aead_decrypt(plaintext, &mlen,
                                     recv_buf, recv_len,
                                     NULL, 0, nonce, key);

        if (res != 0) {
            printf("Decryption failed (round %d).\n", round);
            continue;
        }

        printf("Decrypted plaintext:\n");
        print_bytes(plaintext, (uint16_t)mlen);

        proto_msg_t* msg_in = (proto_msg_t*)plaintext;
        printf("Decrypted values: n=%" PRIu32 " id=%s\n", msg_in->n, msg_in->id);

        if (round == 0 && msg_in->n != n0) {
            printf("Unexpected n0, expected %" PRIu32 " got %" PRIu32 "\n", n0, msg_in->n);
            continue;
        }

        if (strcmp(msg_in->id, ID_INIT) != 0) {
            printf("Invalid sender ID.\n");
            continue;
        }

        proto_msg_t msg_out = { .n = msg_in->n + 1 };
        memcpy(msg_out.id, ID_RESP, sizeof(ID_RESP));

        printf("Plaintext response:\n");
        print_bytes((uint8_t*)&msg_out, sizeof(msg_out));

        unsigned char ciphertext[80];
        unsigned long long clen;
        ascon_aead_encrypt(ciphertext, &clen,
                           (unsigned char*)&msg_out, sizeof(msg_out),
                           NULL, 0, nonce, key);

        printf("Ciphertext to transmit:\n");
        print_bytes(ciphertext, (uint16_t)clen);

        transmit(dest_mac, ciphertext, (uint16_t)clen);
        printf("Encrypted response sent.\n");
    }

    printf("\nEncrypted protocol exchange complete.\n");
}
