// ieee80211_frame.h
#include <stdint.h>

#define MAC_ADDR_LEN 6

typedef struct {
    uint8_t frame_ctrl[2];    // Frame control
    uint8_t duration_id[2];   // Duration / ID
    uint8_t addr1[MAC_ADDR_LEN]; // Receiver address
    uint8_t addr2[MAC_ADDR_LEN]; // Transmitter address
    uint8_t addr3[MAC_ADDR_LEN]; // BSSID or addr3
    uint8_t seq_ctrl[2];      // Sequence control
    uint8_t *data;            // Pointer to payload (frame body)
    // Note: FCS (4 bytes) is usually handled by radio hardware and not present
    // in the buffer delivered to upper layers. Adjust as needed.
} ieee80211_frame_header_t;
