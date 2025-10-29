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

// exactly 16 bytes key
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
    uint32_t n = 12345;
    strmac_to_mac(dest_mac, "58:8C:81:42:0F:30");

    setup_initiator(2000, "58:8C:81:42:0F:30");
    printf("Initiator started (MAC 58:8C:81:42:06:64).\n");

    proto_msg_t msg_out = { .n = n };
    memcpy(msg_out.id, ID_INIT, sizeof(ID_INIT));

    unsigned char nonce[16] = {0};
    unsigned char ciphertext[80];
    unsigned long long clen;

    for (int round = 0; round < 6; round++) {
        nonce[15] = round;

        printf("\n[Round %d] Plaintext to encrypt:\n", round);
        print_bytes((uint8_t*)&msg_out, sizeof(msg_out));

        ascon_aead_encrypt(ciphertext, &clen,
                           (unsigned char*)&msg_out, sizeof(msg_out),
                           NULL, 0, nonce, key);

        printf("Ciphertext (encrypted + tag):\n");
        print_bytes(ciphertext, (uint16_t)clen);

        transmit(dest_mac, ciphertext, (uint16_t)clen);
        printf("Transmitted encrypted frame.\n");

        uint8_t recv_buf[80];
        uint16_t recv_len;
        if (!GetMessage(recv_buf, &recv_len)) continue;

        unsigned char plaintext[80];
        unsigned long long mlen;
        int res = ascon_aead_decrypt(plaintext, &mlen,
                                     recv_buf, recv_len,
                                     NULL, 0, nonce, key);

        if (res != 0) {
            printf("Decryption failed!\n");
            continue;
        }

        printf("Decrypted response bytes:\n");
        print_bytes(plaintext, (uint16_t)mlen);

        proto_msg_t* msg_in = (proto_msg_t*)plaintext;
        printf("Received decrypted: n=%" PRIu32 " id=%s\n", msg_in->n, msg_in->id);

        if (strcmp(msg_in->id, ID_RESP) != 0 || msg_in->n != n + 1 + round * 2)
            break;

        msg_out.n = msg_in->n + 1;
        memcpy(msg_out.id, ID_INIT, sizeof(ID_INIT));
    }

    printf("\nEncrypted protocol exchange complete.\n");
}
