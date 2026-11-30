#include "domain_matcher.hpp"
#include "flow_assembler.hpp"
#include "l7_parser.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iostream>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <unordered_map>
#include <vector>

extern "C" {
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <linux/netfilter.h>
}

namespace {

constexpr uint32_t    kDefaultTunnelMark = 0x10;
constexpr uint16_t    kDefaultQueueNum   = 200;
constexpr std::size_t kNfqCopyBufSize    = 65535;
constexpr int         kNfqRecvBufSize    = 131072;
constexpr int64_t     kNftAddCooldownSec = 300;

volatile std::sig_atomic_t g_running = 1;
int g_nfq_fd = -1;

void handle_signal(int) {
    g_running = 0;
    if (g_nfq_fd >= 0) {
        shutdown(g_nfq_fd, SHUT_RDWR);
    }
}

int64_t monotonic_sec() {
    struct timespec ts {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return static_cast<int64_t>(ts.tv_sec);
    }
    return 0;
}

struct Config {
    std::string hostlist_path;
    uint16_t    queue_num   = kDefaultQueueNum;
    uint32_t    tunnel_mark = kDefaultTunnelMark;
    bool        verbose     = false;
};

struct Ipv6AddrKey {
    uint8_t bytes[16];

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
    Ipv6AddrKey src;
    Ipv6AddrKey dst;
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

struct FlowState6 {
    bool                 has_base_seq = false;
    uint32_t             base_seq     = 0;
    std::vector<uint8_t> buffer;
    int64_t              last_seen    = 0;
};

class FlowAssembler6 {
public:
    static constexpr std::size_t kDefaultMaxBufferBytes = FlowAssembler::kDefaultMaxBufferBytes;
    static constexpr int64_t     kIdleTimeoutSec        = 30;

    const std::vector<uint8_t>& push_segment(const FlowKey6& key,
                                             uint32_t seq,
                                             const uint8_t* payload,
                                             std::size_t payload_len,
                                             int64_t now) {
        auto& st = flows_[key];
        st.last_seen = now;

        if (!st.has_base_seq) {
            st.has_base_seq = true;
            st.base_seq = seq;
        }

        const uint32_t rel_offset = seq - st.base_seq;
        if (payload == nullptr || payload_len == 0 || rel_offset > kDefaultMaxBufferBytes) {
            return st.buffer;
        }

        const std::size_t off = static_cast<std::size_t>(rel_offset);
        const std::size_t allowed = std::min(payload_len, kDefaultMaxBufferBytes - off);
        if (allowed == 0) {
            return st.buffer;
        }

        if (st.buffer.size() < off + allowed) {
            st.buffer.resize(off + allowed, 0);
        }
        std::memcpy(st.buffer.data() + off, payload, allowed);

        if (flows_.size() > 4096) {
            flows_.erase(flows_.begin());
        }
        return st.buffer;
    }

    void erase(const FlowKey6& key) {
        flows_.erase(key);
    }

    void prune_expired(int64_t now) {
        for (auto it = flows_.begin(); it != flows_.end(); ) {
            if (now - it->second.last_seen >= kIdleTimeoutSec) {
                it = flows_.erase(it);
            } else {
                ++it;
            }
        }
    }

private:
    std::unordered_map<FlowKey6, FlowState6, FlowKey6Hash> flows_;
};

class NftSetUpdater {
public:
    bool add_ipv4(uint32_t net_order_ip, int64_t now_sec, bool verbose) {
        prune_expired(now_sec);

        auto it = added_at_.find(net_order_ip);
        if (it != added_at_.end() && (now_sec - it->second) < kNftAddCooldownSec) {
            return true;
        }

        char ip_str[INET_ADDRSTRLEN] = {0};
        struct in_addr addr {};
        addr.s_addr = net_order_ip;
        if (inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str)) == nullptr) {
            return false;
        }

        const std::string cmd =
            "nft add element inet sni_router tunnel_ips { " + std::string(ip_str) + " } >/dev/null 2>&1";
        const int rc = std::system(cmd.c_str());
        if (rc == 0) {
            added_at_[net_order_ip] = now_sec;
            return true;
        }

        if (verbose) {
            std::cerr << "[WARN] failed to add " << ip_str << " to tunnel_ips (rc=" << rc << ")\n";
            std::cerr.flush();
        }
        return false;
    }

    void prune_expired(int64_t now_sec) {
        for (auto it = added_at_.begin(); it != added_at_.end(); ) {
            if (now_sec - it->second >= kNftAddCooldownSec) {
                it = added_at_.erase(it);
            } else {
                ++it;
            }
        }
    }

private:
    std::unordered_map<uint32_t, int64_t> added_at_;
};

struct AppContext {
    const Config*        cfg        = nullptr;
    const DomainMatcher* matcher    = nullptr;
    FlowAssembler*       assembler4 = nullptr;
    FlowAssembler6*      assembler6 = nullptr;
    NftSetUpdater*       nft_set    = nullptr;
    std::string*         scratch    = nullptr;
};

bool parse_args(int argc, char* argv[], Config& cfg) {
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        auto take_val = [&](std::string_view& out) -> bool {
            const std::size_t eq = arg.find('=');
            if (eq != std::string_view::npos) {
                out = arg.substr(eq + 1);
                return !out.empty();
            }
            if (i + 1 >= argc) {
                return false;
            }
            out = std::string_view(argv[++i]);
            return !out.empty();
        };

        if (arg == "-h" || arg == "--help") {
            return false;
        } else if (arg == "-v" || arg == "--verbose") {
            cfg.verbose = true;
        } else if (arg == "--hostlist" || arg.rfind("--hostlist=", 0) == 0) {
            std::string_view val;
            if (!take_val(val)) return false;
            cfg.hostlist_path = std::string(val);
        } else if (arg == "--queue" || arg.rfind("--queue=", 0) == 0) {
            std::string_view val;
            if (!take_val(val)) return false;
            cfg.queue_num = static_cast<uint16_t>(
                std::strtoul(std::string(val).c_str(), nullptr, 10));
        } else if (arg == "--mark" || arg.rfind("--mark=", 0) == 0) {
            std::string_view val;
            if (!take_val(val)) return false;
            cfg.tunnel_mark = static_cast<uint32_t>(
                std::strtoul(std::string(val).c_str(), nullptr, 0));
        } else {
            return false;
        }
    }
    return !cfg.hostlist_path.empty();
}

void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog
              << " --hostlist <file> [--queue <num>] [--mark <hex/dec>] [--verbose]\n";
}

std::string_view extract_host_from_buf(const std::vector<uint8_t>& assembled) {
    if (assembled.empty()) {
        return {};
    }
    std::string_view host = extract_tls_sni(assembled.data(), assembled.size());
    if (host.empty()) {
        host = extract_http_host(assembled.data(), assembled.size());
    }
    return host;
}

int packet_cb(struct nfq_q_handle* qh, struct nfgenmsg*, struct nfq_data* nfa, void* data) {
    const auto* ctx = static_cast<const AppContext*>(data);
    struct nfqnl_msg_packet_hdr* ph = nfq_get_msg_packet_hdr(nfa);
    const uint32_t id = ph ? ntohl(ph->packet_id) : 0;

    unsigned char* pkt = nullptr;
    const int pkt_len = nfq_get_payload(nfa, &pkt);
    if (pkt == nullptr || pkt_len < static_cast<int>(sizeof(struct iphdr))) {
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
    }

    const auto* iph = reinterpret_cast<const struct iphdr*>(pkt);
    const int64_t now = monotonic_sec();

    if (iph->version == 4) {
        if (iph->protocol != IPPROTO_TCP) {
            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
        }

        const std::size_t ip_hdr_len = static_cast<std::size_t>(iph->ihl) * 4;
        if (ip_hdr_len < sizeof(struct iphdr) ||
            static_cast<std::size_t>(pkt_len) < ip_hdr_len + sizeof(struct tcphdr)) {
            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
        }

        const auto* tcph = reinterpret_cast<const struct tcphdr*>(pkt + ip_hdr_len);
        const std::size_t tcp_hdr_len = static_cast<std::size_t>(tcph->doff) * 4;
        if (tcp_hdr_len < sizeof(struct tcphdr) ||
            static_cast<std::size_t>(pkt_len) < ip_hdr_len + tcp_hdr_len) {
            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
        }

        FlowKey key{};
        key.src_ip = iph->saddr;
        key.dst_ip = iph->daddr;
        key.src_port = tcph->source;
        key.dst_port = tcph->dest;

        if (tcph->fin || tcph->rst) {
            if (ctx->assembler4) {
                ctx->assembler4->erase(key);
            }
            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
        }

        const uint8_t* payload = pkt + ip_hdr_len + tcp_hdr_len;
        const std::size_t payload_len =
            static_cast<std::size_t>(pkt_len) - ip_hdr_len - tcp_hdr_len;
        if (payload_len == 0 || ctx->assembler4 == nullptr) {
            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
        }

        const uint32_t seq = ntohl(tcph->seq);
        const std::vector<uint8_t>& assembled =
            ctx->assembler4->push_segment(key, seq, payload, payload_len, now);

        const std::string_view host = extract_host_from_buf(assembled);
        if (!host.empty()) {
            const bool matched = ctx->scratch
                ? ctx->matcher->match(host, *ctx->scratch)
                : ctx->matcher->match(host);
            ctx->assembler4->erase(key);
            if (ctx->cfg->verbose) {
                char dst_str[INET_ADDRSTRLEN] = {0};
                struct in_addr addr4 {};
                addr4.s_addr = iph->daddr;
                inet_ntop(AF_INET, &addr4, dst_str, sizeof(dst_str));
                std::cout << "[HOST] v4 dst=" << dst_str
                          << " host=" << host
                          << " matched=" << (matched ? "yes" : "no") << "\n";
                std::cout.flush();
            }
            if (matched) {
                if (ctx->nft_set) {
                    ctx->nft_set->add_ipv4(iph->daddr, now, ctx->cfg->verbose);
                }
                if (ctx->cfg->verbose) {
                    char dst_str[INET_ADDRSTRLEN] = {0};
                    struct in_addr addr4 {};
                    addr4.s_addr = iph->daddr;
                    inet_ntop(AF_INET, &addr4, dst_str, sizeof(dst_str));
                    std::cout << "[MATCH] v4 dst=" << dst_str
                              << " host=" << host
                              << " mark=0x" << std::hex << ctx->cfg->tunnel_mark << std::dec << "\n";
                    std::cout.flush();
                }
                return nfq_set_verdict2(qh, id, NF_ACCEPT, ctx->cfg->tunnel_mark, 0, nullptr);
            }
            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
        }

        if (assembled.size() >= FlowAssembler::kDefaultMaxBufferBytes) {
            ctx->assembler4->erase(key);
        }
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
    }

    if (iph->version == 6) {
        if (static_cast<std::size_t>(pkt_len) < sizeof(struct ip6_hdr) + sizeof(struct tcphdr)) {
            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
        }

        const auto* ip6 = reinterpret_cast<const struct ip6_hdr*>(pkt);
        if (ip6->ip6_nxt != IPPROTO_TCP) {
            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
        }

        const std::size_t ip_hdr_len = sizeof(struct ip6_hdr);
        const auto* tcph = reinterpret_cast<const struct tcphdr*>(pkt + ip_hdr_len);
        const std::size_t tcp_hdr_len = static_cast<std::size_t>(tcph->doff) * 4;
        if (tcp_hdr_len < sizeof(struct tcphdr) ||
            static_cast<std::size_t>(pkt_len) < ip_hdr_len + tcp_hdr_len) {
            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
        }

        FlowKey6 key6{};
        std::memcpy(key6.src.bytes, ip6->ip6_src.s6_addr, sizeof(key6.src.bytes));
        std::memcpy(key6.dst.bytes, ip6->ip6_dst.s6_addr, sizeof(key6.dst.bytes));
        key6.src_port = tcph->source;
        key6.dst_port = tcph->dest;

        if (tcph->fin || tcph->rst) {
            if (ctx->assembler6) {
                ctx->assembler6->erase(key6);
            }
            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
        }

        const uint8_t* payload = pkt + ip_hdr_len + tcp_hdr_len;
        const std::size_t payload_len =
            static_cast<std::size_t>(pkt_len) - ip_hdr_len - tcp_hdr_len;
        if (payload_len == 0 || ctx->assembler6 == nullptr) {
            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
        }

        const uint32_t seq = ntohl(tcph->seq);
        const std::vector<uint8_t>& assembled =
            ctx->assembler6->push_segment(key6, seq, payload, payload_len, now);

        const std::string_view host = extract_host_from_buf(assembled);
        if (!host.empty()) {
            const bool matched = ctx->scratch
                ? ctx->matcher->match(host, *ctx->scratch)
                : ctx->matcher->match(host);
            ctx->assembler6->erase(key6);
            if (matched) {
                if (ctx->cfg->verbose) {
                    char dst_str[INET6_ADDRSTRLEN] = {0};
                    inet_ntop(AF_INET6, &ip6->ip6_dst, dst_str, sizeof(dst_str));
                    std::cout << "[MATCH] v6 dst=" << dst_str
                              << " host=" << host
                              << " mark=0x" << std::hex << ctx->cfg->tunnel_mark << std::dec << "\n";
                    std::cout.flush();
                }
                return nfq_set_verdict2(qh, id, NF_ACCEPT, ctx->cfg->tunnel_mark, 0, nullptr);
            }
            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
        }

        if (assembled.size() >= FlowAssembler6::kDefaultMaxBufferBytes) {
            ctx->assembler6->erase(key6);
        }
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
    }

    return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
}

} // namespace

int main(int argc, char* argv[]) {
    Config cfg;
    if (!parse_args(argc, argv, cfg)) {
        print_usage(argv[0]);
        return 1;
    }

    DomainMatcher matcher;
    if (!matcher.load(cfg.hostlist_path)) {
        std::cerr << "Failed to load hostlist: " << cfg.hostlist_path << "\n";
        return 1;
    }

    FlowAssembler assembler4;
    FlowAssembler6 assembler6;
    NftSetUpdater nft_set;

    if (cfg.verbose) {
        std::cout << "Loaded " << matcher.size() << " domains from " << cfg.hostlist_path
                  << ", queue=" << cfg.queue_num
                  << ", mark=0x" << std::hex << cfg.tunnel_mark << std::dec << "\n";
        std::cout.flush();
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    struct nfq_handle* h = nfq_open();
    if (!h) {
        std::cerr << "nfq_open() failed\n";
        return 1;
    }

    if (nfq_unbind_pf(h, AF_INET) < 0) {
        std::cerr << "nfq_unbind_pf(AF_INET) failed\n";
        nfq_close(h);
        return 1;
    }

    if (nfq_bind_pf(h, AF_INET) < 0) {
        std::cerr << "nfq_bind_pf(AF_INET) failed\n";
        nfq_close(h);
        return 1;
    }

    if (nfq_unbind_pf(h, AF_INET6) < 0 && cfg.verbose) {
        std::cerr << "Warning: nfq_unbind_pf(AF_INET6) failed\n";
    }
    if (nfq_bind_pf(h, AF_INET6) < 0 && cfg.verbose) {
        std::cerr << "Warning: nfq_bind_pf(AF_INET6) failed\n";
    }

    std::string norm_scratch;
    norm_scratch.reserve(256);
    AppContext ctx{&cfg, &matcher, &assembler4, &assembler6, &nft_set, &norm_scratch};

    struct nfq_q_handle* qh = nfq_create_queue(h, cfg.queue_num, &packet_cb, &ctx);
    if (!qh) {
        std::cerr << "nfq_create_queue() failed\n";
        nfq_close(h);
        return 1;
    }

    if (nfq_set_mode(qh, NFQNL_COPY_PACKET, kNfqCopyBufSize) < 0) {
        std::cerr << "nfq_set_mode() failed\n";
        nfq_destroy_queue(qh);
        nfq_close(h);
        return 1;
    }

    const int fd = nfq_fd(h);
    g_nfq_fd = fd;
    nfnl_rcvbufsiz(nfq_nfnlh(h), kNfqRecvBufSize);

    int64_t last_prune = monotonic_sec();
    std::vector<char> buf(kNfqRecvBufSize);

    while (g_running) {
        const ssize_t rv = recv(fd, buf.data(), buf.size(), 0);
        if (!g_running) {
            break;
        }
        if (rv < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (cfg.verbose) {
                std::cerr << "recv() error: " << std::strerror(errno) << "\n";
            }
            break;
        }
        if (rv > 0) {
            nfq_handle_packet(h, buf.data(), static_cast<int>(rv));
        }

        const int64_t now = monotonic_sec();
        if (now - last_prune >= 2) {
            assembler4.prune_expired(now);
            assembler6.prune_expired(now);
            nft_set.prune_expired(now);
            last_prune = now;
        }
    }

    g_nfq_fd = -1;
    nfq_destroy_queue(qh);
    nfq_close(h);
    return 0;
}
