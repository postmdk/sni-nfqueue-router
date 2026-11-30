#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

std::string_view extract_tls_sni(const uint8_t* data, std::size_t len);
std::string_view extract_http_host(const uint8_t* data, std::size_t len);
