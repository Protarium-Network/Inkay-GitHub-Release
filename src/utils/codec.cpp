#include "codec.h"

#include <cstring>
#include <cstdint>
#include <string>

static const char b64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
    "0123456789+/";

void xor_obf_str(char *str, size_t len) {
    const char *key = SECRET_KEY;
    size_t key_len = strlen(key);
    if (!str || len == 0 || key_len == 0) {
        return;
    }
    for (size_t i = 0; i < len; i++) {
        str[i] ^= key[i % key_len];
    }
}

std::string base64_encode(const uint8_t *data, size_t len) {
    std::string out;
    if (!data || len == 0) {
        return out;
    }
    for (size_t i = 0; i < len; i += 3) {
        uint32_t b0 = data[i];
        uint32_t b1 = (i + 1 < len) ? data[i + 1] : 0;
        uint32_t b2 = (i + 2 < len) ? data[i + 2] : 0;
        uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(b64[(triple >> 18) & 0x3F]);
        out.push_back(b64[(triple >> 12) & 0x3F]);
        out.push_back((i + 1 < len) ? b64[(triple >> 6) & 0x3F] : '=');
        out.push_back((i + 2 < len) ? b64[triple & 0x3F] : '=');
    }
    return out;
}
