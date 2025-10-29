#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "esp_system.h"   // For esp_random()
#include "esp_random.h" 

// ==============================
// Utility functions
// ==============================
void print_hex(const uint8_t *buf, int len) {
    for (int i = 0; i < len; i++) {
        printf("%02X", buf[i]);
    }
    printf("\n");
}

// ==============================
// Task 3: Generate 128-bit key
// ==============================
void gen_key_128(uint8_t *key) {
    for (int i = 0; i < 16; i += 4) {
        uint32_t r = esp_random();
        key[i]   = (r >> 24) & 0xFF;
        key[i+1] = (r >> 16) & 0xFF;
        key[i+2] = (r >> 8) & 0xFF;
        key[i+3] = r & 0xFF;
    }
}

void test_keygen() {
    uint8_t key[16];
    gen_key_128(key);
    printf("\n[Task 3] Random 128-bit key: ");
    print_hex(key, 16);
}

// ==============================
// Task 4: Uniform sampling modulo prime p
// ==============================
// Example prime p (66 decimal digits, as hex string in big-endian)
static const uint8_t prime_p[32] = {
    0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x01,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
}; // NIST P-256 prime, 256 bits

// Compare big integers (big-endian), return <0 if a<b, 0 if equal, >0 if a>b
int bigint_cmp(const uint8_t *a, const uint8_t *b, int len) {
    for (int i = 0; i < len; i++) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

void random_mod_p(uint8_t *out, int len, const uint8_t *p, int plen) {
    while (1) {
        // Fill candidate with TRNG
        for (int i = 0; i < len; i += 4) {
            uint32_t r = esp_random();
            out[i]   = (r >> 24) & 0xFF;
            out[i+1] = (r >> 16) & 0xFF;
            out[i+2] = (r >> 8) & 0xFF;
            out[i+3] = r & 0xFF;
        }

        // Accept if out < p
        if (bigint_cmp(out, p, plen) < 0) break;
    }
}

void test_mod_p() {
    uint8_t rnd[32];
    random_mod_p(rnd, 32, prime_p, 32);
    printf("\n[Task 4] Random number mod p: ");
    print_hex(rnd, 32);
}

// ==============================
// Task 5: Simple NIST Frequency Test
// ==============================
void frequency_test(int n_bits) {
    int ones = 0, zeros = 0;
    for (int i = 0; i < n_bits; i += 32) {
        uint32_t r = esp_random();
        for (int b = 0; b < 32 && (i+b)<n_bits; b++) {
            if (r & (1u << b)) ones++;
            else zeros++;
        }
    }
    printf("\n[Task 5] Frequency test (%d bits):\n", n_bits);
    printf("Ones: %d, Zeros: %d\n", ones, zeros);
    double ratio = (double)ones / (ones + zeros);
    printf("Ratio of ones: %.4f (expected ~0.5)\n", ratio);
}

// ==============================
// MAIN
// ==============================
void app_main() {
    printf("\n===== Session 4: Random Number Generation =====\n");

    // Task 3
    test_keygen();

    // Task 4
    test_mod_p();

    // Task 5
    frequency_test(100000);  // Test 100k bits
}
