#pragma once

#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <vector>

struct FlowKey {
    uint32_t src_ip = 0;
    uint32_t dst_ip = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;

    bool operator==(const FlowKey& other) const noexcept {
        return src_ip == other.src_ip &&
               dst_ip == other.dst_ip &&
               src_port == other.src_port &&
               dst_port == other.dst_port;
    }
};

struct FlowKeyHash {
    std::size_t operator()(const FlowKey& k) const noexcept {
        std::size_t h = static_cast<std::size_t>(k.src_ip) * 2654435761u;
        h ^= static_cast<std::size_t>(k.dst_ip) + 0x9e3779b9u + (h << 6) + (h >> 2);
        h ^= (static_cast<std::size_t>(k.src_port) << 16) | k.dst_port;
        h *= 2654435761u;
        return h;
    }
};

class FlowAssembler {
public:
    static constexpr std::size_t kDefaultMaxBufferBytes = 4096;
    static constexpr std::size_t kDefaultMaxFlows       = 4096;
    static constexpr int64_t     kDefaultTtlSeconds     = 10;

    explicit FlowAssembler(std::size_t max_buffer_bytes = kDefaultMaxBufferBytes,
                           std::size_t max_flows        = kDefaultMaxFlows,
                           int64_t     ttl_seconds      = kDefaultTtlSeconds);

    // Добавляет сегмент потока и возвращает текущее склеенное начало потока.
    // Если поток уже помечен как завершённый/решённый (erase/mark_done), возвращает пустой span.
    const std::vector<uint8_t>& push_segment(const FlowKey& key,
                                             uint32_t seq,
                                             const uint8_t* data,
                                             std::size_t len,
                                             int64_t now_sec);

    void erase(const FlowKey& key);
    void prune_expired(int64_t now_sec);
    std::size_t size() const noexcept;

private:
    struct FlowEntry {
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
    std::unordered_map<FlowKey, FlowEntry, FlowKeyHash> flows_;
};
