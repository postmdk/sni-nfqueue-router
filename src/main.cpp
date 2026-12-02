#include "domain_matcher.hpp"
#include "flow_assembler.hpp"
#include "flow_assembler6.hpp"
#include "l7_parser.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iostream>
#include <mutex>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <syslog.h>
#include <thread>
#include <unordered_set>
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
    uint16_t    queue_num    = kDefaultQueueNum;
    uint32_t    tunnel_mark  = kDefaultTunnelMark;
    bool        drop_matched = false;
    bool        verbose      = false;
};

class NftSetUpdater {
public:
    explicit NftSetUpdater(bool verbose) : verbose_(verbose) {
        worker_ = std::thread(&NftSetUpdater::worker_loop, this);
    }

    ~NftSetUpdater() {
        stop();
    }

    NftSetUpdater(const NftSetUpdater&) = delete;
    NftSetUpdater& operator=(const NftSetUpdater&) = delete;

    void enqueue_ipv4(uint32_t net_order_ip) {
        char ip_str[INET_ADDRSTRLEN] = {0};
        struct in_addr addr {};
        addr.s_addr = net_order_ip;
        if (inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str)) == nullptr) {
            return;
        }
        enqueue_entry(false, std::string(ip_str));
    }

    void enqueue_ipv6(const uint8_t raw_ip[16]) {
        char ip_str[INET6_ADDRSTRLEN] = {0};
        if (inet_ntop(AF_INET6, raw_ip, ip_str, sizeof(ip_str)) == nullptr) {
            return;
        }
        enqueue_entry(true, std::string(ip_str));
    }

    void stop() {
        {
            std::lock_guard<std::mutex> lock(mtx_);
            if (stopped_) {
                return;
            }
            stopped_ = true;
        }
        cv_.notify_all();
        if (worker_.joinable()) {
            worker_.join();
        }
    }

private:
    struct PendingItem {
        bool is_v6 = false;
        std::string addr;
    };

    static std::string make_key(const PendingItem& item) {
        return (item.is_v6 ? "6:" : "4:") + item.addr;
    }

    void enqueue_entry(bool is_v6, std::string addr) {
        {
            std::lock_guard<std::mutex> lock(mtx_);
            if (stopped_) {
                return;
            }
            PendingItem item{is_v6, std::move(addr)};
            if (!queued_keys_.insert(make_key(item)).second) {
                return;
            }
            queue_.push_back(std::move(item));
        }
        cv_.notify_one();
    }

    void apply_batch(const std::vector<PendingItem>& batch) {
        if (batch.empty()) {
            return;
        }

        std::string v4_elems;
        std::string v6_elems;

        for (const auto& item : batch) {
            std::string& target = item.is_v6 ? v6_elems : v4_elems;
            if (!target.empty()) {
                target += ", ";
            }
            target += item.addr;
        }

        auto run_add = [&](const char* set_name, const std::string& elems) {
            if (elems.empty()) {
                return;
            }
            const std::string cmd =
                "nft add element inet sni_router " + std::string(set_name) +
                " { " + elems + " } >/dev/null 2>&1";
            const int rc = std::system(cmd.c_str());
            if (rc != 0) {
                syslog(LOG_WARNING, "failed to add to %s: { %s } (rc=%d)",
                       set_name, elems.c_str(), rc);
                if (verbose_) {
                    std::cerr << "[WARN] failed to add to " << set_name
                              << ": { " << elems << " } (rc=" << rc << ")\n"
                              << std::flush;
                }
            }
        };

        run_add("tunnel_ips", v4_elems);
        run_add("tunnel_ips6", v6_elems);
    }

    void worker_loop() {
        std::vector<PendingItem> batch;
        while (true) {
            batch.clear();
            {
                std::unique_lock<std::mutex> lock(mtx_);
                cv_.wait(lock, [this] { return stopped_ || !queue_.empty(); });
                if (stopped_ && queue_.empty()) {
                    break;
                }
                batch.swap(queue_);
            }

            apply_batch(batch);

            {
                std::lock_guard<std::mutex> lock(mtx_);
                for (const auto& item : batch) {
                    queued_keys_.erase(make_key(item));
                }
            }
        }
    }

    bool verbose_ = false;
    bool stopped_ = false;
    std::mutex mtx_;
    std::condition_variable cv_;
    std::vector<PendingItem> queue_;
    std::unordered_set<std::string> queued_keys_;
    std::thread worker_;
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
        } else if (arg == "--drop-matched") {
            cfg.drop_matched = true;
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
              << " --hostlist <file> [--queue <num>] [--mark <hex/dec>] [--drop-matched] [--verbose]\n"
              << std::flush;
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
                const int hlen = static_cast<int>(host.size());
                syslog(LOG_INFO, "[HOST] v4 dst=%s host=%.*s matched=%s",
                       dst_str, hlen, host.data(), matched ? "yes" : "no");
                std::cout << "[HOST] v4 dst=" << dst_str
                          << " host=" << host
                          << " matched=" << (matched ? "yes" : "no") << "\n"
                          << std::flush;
            }

            if (matched) {
                if (ctx->nft_set) {
                    ctx->nft_set->enqueue_ipv4(iph->daddr);
                }
                if (ctx->cfg->verbose) {
                    char dst_str[INET_ADDRSTRLEN] = {0};
                    struct in_addr addr4 {};
                    addr4.s_addr = iph->daddr;
                    inet_ntop(AF_INET, &addr4, dst_str, sizeof(dst_str));
                    const int hlen = static_cast<int>(host.size());
                    syslog(LOG_INFO, "[MATCH] v4 dst=%s host=%.*s action=%s mark=0x%x",
                           dst_str, hlen, host.data(),
                           ctx->cfg->drop_matched ? "DROP" : "ACCEPT",
                           ctx->cfg->tunnel_mark);
                    std::cout << "[MATCH] v4 dst=" << dst_str
                              << " host=" << host
                              << (ctx->cfg->drop_matched ? " action=DROP" : " action=ACCEPT")
                              << " mark=0x" << std::hex << ctx->cfg->tunnel_mark << std::dec << "\n"
                              << std::flush;
                }
                if (ctx->cfg->drop_matched) {
                    return nfq_set_verdict(qh, id, NF_DROP, 0, nullptr);
                }
                return nfq_set_verdict2(qh, id, NF_ACCEPT, ctx->cfg->tunnel_mark, 0, nullptr);
            }

            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
        }

        if (assembled.size() >= ctx->assembler4->max_buffer_bytes()) {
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

            if (ctx->cfg->verbose) {
                char dst_str[INET6_ADDRSTRLEN] = {0};
                inet_ntop(AF_INET6, &ip6->ip6_dst, dst_str, sizeof(dst_str));
                const int hlen = static_cast<int>(host.size());
                syslog(LOG_INFO, "[HOST] v6 dst=%s host=%.*s matched=%s",
                       dst_str, hlen, host.data(), matched ? "yes" : "no");
                std::cout << "[HOST] v6 dst=" << dst_str
                          << " host=" << host
                          << " matched=" << (matched ? "yes" : "no") << "\n"
                          << std::flush;
            }

            if (matched) {
                if (ctx->nft_set) {
                    ctx->nft_set->enqueue_ipv6(ip6->ip6_dst.s6_addr);
                }
                if (ctx->cfg->verbose) {
                    char dst_str[INET6_ADDRSTRLEN] = {0};
                    inet_ntop(AF_INET6, &ip6->ip6_dst, dst_str, sizeof(dst_str));
                    const int hlen = static_cast<int>(host.size());
                    syslog(LOG_INFO, "[MATCH] v6 dst=%s host=%.*s action=%s mark=0x%x",
                           dst_str, hlen, host.data(),
                           ctx->cfg->drop_matched ? "DROP" : "ACCEPT",
                           ctx->cfg->tunnel_mark);
                    std::cout << "[MATCH] v6 dst=" << dst_str
                              << " host=" << host
                              << (ctx->cfg->drop_matched ? " action=DROP" : " action=ACCEPT")
                              << " mark=0x" << std::hex << ctx->cfg->tunnel_mark << std::dec << "\n"
                              << std::flush;
                }
                if (ctx->cfg->drop_matched) {
                    return nfq_set_verdict(qh, id, NF_DROP, 0, nullptr);
                }
                return nfq_set_verdict2(qh, id, NF_ACCEPT, ctx->cfg->tunnel_mark, 0, nullptr);
            }

            return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
        }

        if (assembled.size() >= ctx->assembler6->max_buffer_bytes()) {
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

    openlog("sni_router", LOG_PID | LOG_NDELAY, LOG_DAEMON);

    DomainMatcher matcher;
    if (!matcher.load(cfg.hostlist_path)) {
        syslog(LOG_ERR, "Failed to load hostlist: %s", cfg.hostlist_path.c_str());
        std::cerr << "Failed to load hostlist: " << cfg.hostlist_path << "\n" << std::flush;
        closelog();
        return 1;
    }

    FlowAssembler assembler4;
    FlowAssembler6 assembler6;
    NftSetUpdater nft_set(cfg.verbose);

    if (cfg.verbose) {
        syslog(LOG_INFO, "Loaded %zu domains from %s, queue=%u, mark=0x%x, drop_matched=%s",
               matcher.size(), cfg.hostlist_path.c_str(), cfg.queue_num,
               cfg.tunnel_mark, cfg.drop_matched ? "yes" : "no");
        std::cout << "Loaded " << matcher.size() << " domains from " << cfg.hostlist_path
                  << ", queue=" << cfg.queue_num
                  << ", mark=0x" << std::hex << cfg.tunnel_mark << std::dec
                  << ", drop_matched=" << (cfg.drop_matched ? "yes" : "no") << "\n"
                  << std::flush;
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    struct nfq_handle* h = nfq_open();
    if (!h) {
        syslog(LOG_ERR, "nfq_open() failed");
        std::cerr << "nfq_open() failed\n" << std::flush;
        nft_set.stop();
        closelog();
        return 1;
    }

    if (nfq_unbind_pf(h, AF_INET) < 0) {
        syslog(LOG_ERR, "nfq_unbind_pf(AF_INET) failed");
        std::cerr << "nfq_unbind_pf(AF_INET) failed\n" << std::flush;
        nfq_close(h);
        nft_set.stop();
        closelog();
        return 1;
    }

    if (nfq_bind_pf(h, AF_INET) < 0) {
        syslog(LOG_ERR, "nfq_bind_pf(AF_INET) failed");
        std::cerr << "nfq_bind_pf(AF_INET) failed\n" << std::flush;
        nfq_close(h);
        nft_set.stop();
        closelog();
        return 1;
    }

    if (nfq_unbind_pf(h, AF_INET6) < 0) {
        syslog(LOG_WARNING, "nfq_unbind_pf(AF_INET6) failed");
        if (cfg.verbose) {
            std::cerr << "Warning: nfq_unbind_pf(AF_INET6) failed\n" << std::flush;
        }
    }
    if (nfq_bind_pf(h, AF_INET6) < 0) {
        syslog(LOG_WARNING, "nfq_bind_pf(AF_INET6) failed");
        if (cfg.verbose) {
            std::cerr << "Warning: nfq_bind_pf(AF_INET6) failed\n" << std::flush;
        }
    }

    std::string norm_scratch;
    norm_scratch.reserve(256);
    AppContext ctx{&cfg, &matcher, &assembler4, &assembler6, &nft_set, &norm_scratch};

    struct nfq_q_handle* qh = nfq_create_queue(h, cfg.queue_num, &packet_cb, &ctx);
    if (!qh) {
        syslog(LOG_ERR, "nfq_create_queue() failed");
        std::cerr << "nfq_create_queue() failed\n" << std::flush;
        nfq_close(h);
        nft_set.stop();
        closelog();
        return 1;
    }

    if (nfq_set_mode(qh, NFQNL_COPY_PACKET, kNfqCopyBufSize) < 0) {
        syslog(LOG_ERR, "nfq_set_mode() failed");
        std::cerr << "nfq_set_mode() failed\n" << std::flush;
        nfq_destroy_queue(qh);
        nfq_close(h);
        nft_set.stop();
        closelog();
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
            if (errno == EINTR || errno == ENOBUFS) {
                if (errno == ENOBUFS) {
                    syslog(LOG_WARNING, "recv() warning: ENOBUFS (dropped netlink messages)");
                    if (cfg.verbose) {
                        std::cerr << "recv() warning: ENOBUFS (dropped netlink messages)\n"
                                  << std::flush;
                    }
                }
                continue;
            }
            syslog(LOG_ERR, "recv() error: %s", std::strerror(errno));
            if (cfg.verbose) {
                std::cerr << "recv() error: " << std::strerror(errno) << "\n"
                          << std::flush;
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
            last_prune = now;
        }
    }

    g_nfq_fd = -1;
    nfq_destroy_queue(qh);
    nfq_close(h);
    nft_set.stop();
    closelog();
    return 0;
}
