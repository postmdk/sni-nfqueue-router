#include "l7_parser.hpp"

std::string_view extract_tls_sni(const uint8_t* data, std::size_t len) {
    if (len < 5 || data[0] != 0x16) {
        return {};
    }
    const uint16_t record_len = static_cast<uint16_t>((data[3] << 8) | data[4]);
    if (len < 5 + static_cast<std::size_t>(record_len) || record_len < 4) {
        return {};
    }

    const uint8_t* p = data + 5;
    std::size_t rem = record_len;

    if (p[0] != 0x01) {
        return {};
    }
    const std::size_t hs_len = (static_cast<std::size_t>(p[1]) << 16) |
                               (static_cast<std::size_t>(p[2]) << 8)  |
                                static_cast<std::size_t>(p[3]);
    p += 4;
    rem -= 4;
    if (rem < hs_len || rem < 34) {
        return {};
    }

    // ClientHello: legacy_version (2) + random (32)
    p += 34;
    rem -= 34;

    if (rem < 1) return {};
    const uint8_t sid_len = p[0];
    p += 1;
    rem -= 1;
    if (rem < sid_len) return {};
    p += sid_len;
    rem -= sid_len;

    if (rem < 2) return {};
    const uint16_t cs_len = static_cast<uint16_t>((p[0] << 8) | p[1]);
    p += 2;
    rem -= 2;
    if (rem < cs_len) return {};
    p += cs_len;
    rem -= cs_len;

    if (rem < 1) return {};
    const uint8_t cm_len = p[0];
    p += 1;
    rem -= 1;
    if (rem < cm_len) return {};
    p += cm_len;
    rem -= cm_len;

    if (rem < 2) return {};
    const uint16_t ext_total = static_cast<uint16_t>((p[0] << 8) | p[1]);
    p += 2;
    rem -= 2;
    if (rem < ext_total) return {};
    rem = ext_total;

    while (rem >= 4) {
        const uint16_t ext_type = static_cast<uint16_t>((p[0] << 8) | p[1]);
        const uint16_t ext_len  = static_cast<uint16_t>((p[2] << 8) | p[3]);
        p += 4;
        rem -= 4;
        if (rem < ext_len) {
            break;
        }

        if (ext_type == 0x0000 && ext_len >= 5) {
            const uint16_t list_len = static_cast<uint16_t>((p[0] << 8) | p[1]);
            if (static_cast<std::size_t>(list_len) + 2 <= ext_len && p[2] == 0x00) {
                const uint16_t name_len = static_cast<uint16_t>((p[3] << 8) | p[4]);
                if (5 + static_cast<std::size_t>(name_len) <= ext_len) {
                    return std::string_view(reinterpret_cast<const char*>(p + 5), name_len);
                }
            }
        }

        p += ext_len;
        rem -= ext_len;
    }

    return {};
}

std::string_view extract_http_host(const uint8_t* data, std::size_t len) {
    const std::string_view payload(reinterpret_cast<const char*>(data), len);
    std::size_t pos = 0;

    while (pos < payload.size()) {
        const std::size_t eol = payload.find("\r\n", pos);
        if (eol == std::string_view::npos || eol == pos) {
            break;
        }
        const std::string_view line = payload.substr(pos, eol - pos);
        if (line.size() > 5 &&
            (line[0] == 'H' || line[0] == 'h') &&
            (line[1] == 'O' || line[1] == 'o') &&
            (line[2] == 'S' || line[2] == 's') &&
            (line[3] == 'T' || line[3] == 't') &&
            line[4] == ':') {
            std::string_view val = line.substr(5);
            while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
                val.remove_prefix(1);
            }
            while (!val.empty() && (val.back() == ' ' || val.back() == '\t')) {
                val.remove_suffix(1);
            }
            if (!val.empty() && val.front() == '[') {
                const std::size_t rbracket = val.find(']');
                if (rbracket != std::string_view::npos) {
                    return val.substr(1, rbracket - 1);
                }
            }
            const std::size_t colon = val.find(':');
            if (colon != std::string_view::npos) {
                val = val.substr(0, colon);
            }
            return val;
        }
        pos = eol + 2;
    }

    return {};
}
