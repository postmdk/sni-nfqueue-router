#pragma once

#include "flow_assembler.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <unordered_map>
#include <vector>

struct Ipv6AddrKey {
    uint8_t bytes[16]{};

    bool operator==(const Ipv6AddrKey& other) const noexcept {
        return std::memcmp(bytes, other.bytes, sizeof(bytes)) == 0;
    }
};

struct Ipv6AddrKeyHash {
    std::size_t operator()(const Ipv6AddrKey& k) const noexcept {
        uint64_t h1 = 0;
        uint64_t h2 = 0;
        std::memcpy(&h1, k.bytes, sizeof(h1));
        std::memcpy(&h2, k.bytes + 8, sizeof(h2));
        h1 ^= h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2);
        return static_cast<std::size_t>(h1);
    }
};

struct FlowKey6 {
    Ipv6AddrKey src{};
    Ipv6AddrKey dst{};
    uint16_t    src_port = 0;
    uint16_t    dst_port = 0;

    bool operator==(const FlowKey6& other) const noexcept {
        return src_port == other.src_port &&
               dst_port == other.dst_port &&
               src == other.src &&
               dst == other.dst;
    }
};

struct FlowKey6Hash {
    std::size_t operator()(const FlowKey6& k) const noexcept {
        const std::size_t hs = Ipv6AddrKeyHash{}(k.src);
        const std::size_t hd = Ipv6AddrKeyHash{}(k.dst);
        const uint64_t ports = (static_cast<uint64_t>(k.src_port) << 16) | k.dst_port;
        uint64_t seed = hs ^ (hd + 0x9e3779b97f4a7c15ULL + (hs << 6) + (hs >> 2));
        seed ^= ports + 0x9e3779b97f4a7c15ULL + (seed << 6) + (seed >> 2);
        return static_cast<std::size_t>(seed);
    }
};

class FlowAssembler6 {
public:
    static constexpr std::size_t kDefaultMaxBufferBytes = FlowAssembler::kDefaultMaxBufferBytes;
    static constexpr std::size_t kDefaultMaxFlows       = FlowAssembler::kDefaultMaxFlows;
    static constexpr int64_t     kDefaultTtlSeconds     = FlowAssembler::kDefaultTtlSeconds;

    explicit FlowAssembler6(std::size_t max_buffer_bytes = kDefaultMaxBufferBytes,
                            std::size_t max_flows        = kDefaultMaxFlows,
                            int64_t     ttl_seconds      = kDefaultTtlSeconds);

    const std::vector<uint8_t>& push_segment(const FlowKey6& key,
                                             uint32_t seq,
                                             const uint8_t* data,
                                             std::size_t len,
                                             int64_t now_sec);

    void erase(const FlowKey6& key);
    void prune_expired(int64_t now_sec);
    std::size_t size() const noexcept;
    std::size_t max_buffer_bytes() const noexcept { return max_buffer_bytes_; }

private:
    struct FlowEntry6 {
        bool     has_base_seq = false;
        uint32_t base_seq     = 0;
        int64_t  last_seen    = 0;
        std::vector<uint8_t> buf;
    };

    static int32_t seq_diff(uint32_t a, uint32_t b) noexcept;
    void evict_if_needed(int64_t now_sec);

    std::size_t max_buffer_bytes_;
    std::size_t max_flows_;
    int64_t     ttl_seconds_;
    std::unordered_map<FlowKey6, FlowEntry6, FlowKey6Hash> flows_;
};
