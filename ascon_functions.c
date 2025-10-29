#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "defs.h"
#include "printstate.h"
#include "../components/aead/aead.c"
#define CRYPTO_KEYBYTES 16
#define CRYPTO_NPUBBYTES 16
#define CRYPTO_ABYTES 16

int app_main() {
    const unsigned char key[CRYPTO_KEYBYTES] = "MySecretKey12345"; // 16 bytes
    const unsigned char nonce[CRYPTO_NPUBBYTES] = "UniqueNonce12345"; // 16 bytes
    const unsigned char ad[] = "AssociatedData"; // Example associated data
    const unsigned char message[] = "This is a secret message using ASCON AEAD!";

    unsigned long long mlen = sizeof(message) - 1;
    unsigned long long adlen = sizeof(ad) - 1;

    // Allocate buffer for ciphertext (message + tag)
    unsigned char *ciphertext = malloc(mlen + CRYPTO_ABYTES);
    if (!ciphertext) {
        fprintf(stderr, "Memory allocation failed for ciphertext\n");
        return 1;
    }
    unsigned long long clen;

    // Encrypt
    if (ascon_aead_encrypt(ciphertext, &clen,
                           message, mlen,
                           ad, adlen,
                           nonce, key) != 0) {
        fprintf(stderr, "Encryption failed\n");
        free(ciphertext);
        return 1;
    }

    printf("Ciphertext (hex): ");
    for (unsigned long long i = 0; i < clen; i++)
        printf("%02X", ciphertext[i]);
    printf("\n");

    // Allocate buffer for decrypted message
    unsigned char *decrypted = malloc(mlen + 1);
    if (!decrypted) {
        fprintf(stderr, "Memory allocation failed for decrypted message\n");
        free(ciphertext);
        return 1;
    }
    unsigned long long decrypted_len;

    // Decrypt
    if (ascon_aead_decrypt(decrypted, &decrypted_len,
                            ciphertext, clen,
                            ad, adlen,
                            nonce, key) != 0) {
        fprintf(stderr, "Decryption failed or authentication tag invalid\n");
        free(ciphertext);
        free(decrypted);
        return 1;
    }

    decrypted[decrypted_len] = '\0'; // Null-terminate for printing
    printf("Decrypted message: %s\n", decrypted);

    free(ciphertext);
    free(decrypted);

    return 0;
}
