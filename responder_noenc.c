#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>  // for PRIu32
#include "ttm4138_setup.h"
#include "ttm4138_communication.h"
#include "ttm4138_utils.h"

#define ID_INIT "INITIAT"
#define ID_RESP "RESPOND"

typedef struct __attribute__((packed)) {
    uint32_t n;
    char id[8];
} proto_msg_t;

extern QueueHandle_t fsm_event_queue;

// Helper for receiving messages from queue
int GetMessage(proto_msg_t* msg) {
    received_frame_info_t info;
    if (xQueueReceive(fsm_event_queue, &info, portMAX_DELAY)) {
        if (info.contains_frame == 0) return 0;
        memcpy(msg, info.frame->data, sizeof(*msg));
        free(info.frame);
        return 1;
    }
    return -1;
}

void app_main(void) {
    uint8_t dest_mac[6];
    uint32_t n0 = 12345; // preshared n0

    // The initiator’s MAC address
    strmac_to_mac(dest_mac, "58:8C:81:42:06:64");

    setup_responder(2000, "58:8C:81:42:06:64");
    printf("Responder started (MAC 58:8C:81:42:0F:30).\n");

    proto_msg_t msg_in, msg_out;

    for (int round = 0; round < 5; round++) {
        if (GetMessage(&msg_in) <= 0) continue;
        printf("Received: n=%" PRIu32 " id=%s\n", msg_in.n, msg_in.id);

        if (strcmp(msg_in.id, ID_INIT) != 0) {
            printf("Invalid sender.\n");
            continue;
        }

        if (round == 0 && msg_in.n != n0) {
            printf("Unexpected n0.\n");
            continue;
        }

        msg_out.n = msg_in.n + 1;
        memcpy(msg_out.id, ID_RESP, sizeof(ID_RESP));
        printf("Sending: n=%" PRIu32 " id=%s\n", msg_out.n, msg_out.id);
        transmit(dest_mac, (uint8_t*)&msg_out, sizeof(msg_out));
    }

    printf("Protocol exchange complete.\n");
}
