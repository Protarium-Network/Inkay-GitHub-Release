#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#define SECRET_KEY "placeholder"

void xor_obf_str(char* str, std::size_t len);

std::string base64_encode(const uint8_t* data, size_t len);