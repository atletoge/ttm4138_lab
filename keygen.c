#include <stdio.h>
#include <stdint.h>
#include "esp_system.h"   // For esp_random()

void gen_key_128(uint8_t *key) {
    for (int i = 0; i < 16; i += 4) {
        uint32_t r = esp_random();  // 32 bits from TRNG
        key[i]   = (r >> 24) & 0xFF;
        key[i+1] = (r >> 16) & 0xFF;
        key[i+2] = (r >> 8) & 0xFF;
        key[i+3] = r & 0xFF;
    }
}

void print_hex(const uint8_t *buf, int len) {
    for (int i = 0; i < len; i++) printf("%02X", buf[i]);
    printf("\n");
}

void test_keygen() {
    uint8_t key[16];
    gen_key_128(key);
    printf("Random 128-bit key: ");
    print_hex(key, 16);
}
