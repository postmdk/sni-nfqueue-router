#include "flow_assembler.hpp"

#include <algorithm>
#include <cstring>

namespace {
const std::vector<uint8_t> kEmptyBuf{};
} // namespace

FlowAssembler::FlowAssembler(std::size_t max_buffer_bytes,
                             std::size_t max_flows,
                             int64_t     ttl_seconds)
    : max_buffer_bytes_(max_buffer_bytes),
      max_flows_(max_flows),
      ttl_seconds_(ttl_seconds) {}

int32_t FlowAssembler::seq_diff(uint32_t a, uint32_t b) noexcept {
    return static_cast<int32_t>(a - b);
}

void FlowAssembler::evict_if_needed(int64_t now_sec) {
    prune_expired(now_sec);
    if (flows_.size() < max_flows_ || flows_.empty()) {
        return;
    }

    auto oldest = flows_.begin();
    for (auto it = flows_.begin(); it != flows_.end(); ++it) {
        if (it->second.last_seen < oldest->second.last_seen) {
            oldest = it;
        }
    }
    flows_.erase(oldest);
}

const std::vector<uint8_t>& FlowAssembler::push_segment(const FlowKey& key,
                                                        uint32_t seq,
                                                        const uint8_t* data,
                                                        std::size_t len,
                                                        int64_t now_sec) {
    if (data == nullptr || len == 0 || max_buffer_bytes_ == 0) {
        return kEmptyBuf;
    }

    auto it = flows_.find(key);
    if (it == flows_.end()) {
        evict_if_needed(now_sec);
        FlowEntry entry;
        entry.has_base_seq = true;
        entry.base_seq = seq;
        entry.last_seen = now_sec;

        const std::size_t copy_len = std::min(len, max_buffer_bytes_);
        entry.buf.reserve(copy_len);
        entry.buf.insert(entry.buf.end(), data, data + copy_len);

        auto [inserted, _] = flows_.emplace(key, std::move(entry));
        return inserted->second.buf;
    }

    FlowEntry& entry = it->second;
    entry.last_seen = now_sec;

    if (!entry.has_base_seq) {
        entry.has_base_seq = true;
        entry.base_seq = seq;
    }

    const int32_t offset = seq_diff(seq, entry.base_seq);
    if (offset < 0) {
        const std::size_t dist = static_cast<std::size_t>(-static_cast<int64_t>(offset));
        if (dist >= max_buffer_bytes_) {
            return entry.buf;
        }

        const std::size_t prepend_len = std::min(len, dist);
        entry.buf.insert(entry.buf.begin(), data, data + prepend_len);
        if (entry.buf.size() > max_buffer_bytes_) {
            entry.buf.resize(max_buffer_bytes_);
        }
        entry.base_seq = static_cast<uint32_t>(static_cast<int64_t>(entry.base_seq) -
                                                static_cast<int64_t>(prepend_len));
        return entry.buf;
    }

    const std::size_t uoffset = static_cast<std::size_t>(offset);
    if (uoffset >= max_buffer_bytes_) {
        return entry.buf;
    }

    const std::size_t needed = std::min(uoffset + len, max_buffer_bytes_);
    if (entry.buf.size() < needed) {
        entry.buf.resize(needed, 0);
    }

    const std::size_t copy_len = needed - uoffset;
    std::memcpy(entry.buf.data() + uoffset, data, copy_len);
    return entry.buf;
}

void FlowAssembler::erase(const FlowKey& key) {
    flows_.erase(key);
}

void FlowAssembler::prune_expired(int64_t now_sec) {
    if (ttl_seconds_ <= 0) {
        return;
    }
    for (auto it = flows_.begin(); it != flows_.end(); ) {
        if (now_sec - it->second.last_seen >= ttl_seconds_) {
            it = flows_.erase(it);
        } else {
            ++it;
        }
    }
}

std::size_t FlowAssembler::size() const noexcept {
    return flows_.size();
}
