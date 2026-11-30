#include <arpa/inet.h>
#include <cstring>
#include <fstream>
#include <iostream>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

extern "C" {
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <linux/netfilter.h>
}

constexpr uint32_t TUNNEL_MARK = 0x10;
constexpr uint16_t QUEUE_NUM   = 200;

class DomainMatcher {
public:
    bool load(const std::string& path) {
        std::ifstream file(path);
        if (!file.is_open()) return false;
        std::string line;
        while (std::getline(file, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' '))
                line.pop_back();
            if (line.empty() || line[0] == '#') continue;
            for (char& c : line) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            domains_.insert(line);
        }
        return true;
    }

    bool match(std::string_view host) const {
        if (host.empty()) return false;
        std::string lower(host);
        for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));

        std::string_view sv(lower);
        while (true) {
            if (domains_.count(std::string(sv)) > 0) return true;
            size_t dot = sv.find('.');
            if (dot == std::string_view::npos) break;
            sv.remove_prefix(dot + 1);
        }
        return false;
    }

private:
    std::unordered_set<std::string> domains_;
};

// Извлечение SNI из TLS ClientHello
std::string_view extract_tls_sni(const uint8_t* data, size_t len) {
    // TLS Record Header: ContentType(1)=0x16 (Handshake), Version(2), Length(2)
    if (len < 5 || data[0] != 0x16) return {};
    uint16_t record_len = (data[3] << 8) | data[4];
    if (len < 5 + record_len || record_len < 4) return {};

    const uint8_t* p = data + 5;
    size_t rem = record_len;

    // Handshake Header: MsgType(1)=0x01 (ClientHello), Length(3)
    if (p[0] != 0x01) return {};
    size_t hs_len = (p[1] << 16) | (p[2] << 8) | p[3];
    p += 4;
    rem -= 4;
    if (rem < hs_len || rem < 34) return {};

    // ClientVersion(2) + Random(32)
    p += 34;
    rem -= 34;

    // SessionID
    if (rem < 1) return {};
    uint8_t sid_len = p[0];
    p += 1;
    rem -= 1;
    if (rem < sid_len) return {};
    p += sid_len;
    rem -= sid_len;

    // CipherSuites
    if (rem < 2) return {};
    uint16_t cs_len = (p[0] << 8) | p[1];
    p += 2;
    rem -= 2;
    if (rem < cs_len) return {};
    p += cs_len;
    rem -= cs_len;

    // CompressionMethods
    if (rem < 1) return {};
    uint8_t cm_len = p[0];
    p += 1;
    rem -= 1;
    if (rem < cm_len) return {};
    p += cm_len;
    rem -= cm_len;

    // Extensions
    if (rem < 2) return {};
    uint16_t ext_total = (p[0] << 8) | p[1];
    p += 2;
    rem -= 2;
    if (rem < ext_total) return {};
    rem = ext_total;

    while (rem >= 4) {
        uint16_t ext_type = (p[0] << 8) | p[1];
        uint16_t ext_len  = (p[2] << 8) | p[3];
        p += 4;
        rem -= 4;
        if (rem < ext_len) break;

        if (ext_type == 0x0000 && ext_len >= 5) { // server_name
            uint16_t list_len = (p[0] << 8) | p[1];
            if (list_len + 2 <= ext_len && p[2] == 0x00) { // host_name
                uint16_t name_len = (p[3] << 8) | p[4];
                if (5 + name_len <= ext_len) {
                    return std::string_view(reinterpret_cast<const char*>(p + 5), name_len);
                }
            }
        }
        p += ext_len;
        rem -= ext_len;
    }
    return {};
}

// Извлечение заголовка Host из HTTP/1.x
std::string_view extract_http_host(const uint8_t* data, size_t len) {
    std::string_view payload(reinterpret_cast<const char*>(data), len);
    size_t pos = 0;
    while (pos < payload.size()) {
        size_t eol = payload.find("\r\n", pos);
        if (eol == std::string_view::npos || eol == pos) break;
        std::string_view line = payload.substr(pos, eol - pos);
        if (line.size() > 5 &&
            (line[0] == 'H' || line[0] == 'h') &&
            (line[1] == 'O' || line[1] == 'o') &&
            (line[2] == 'S' || line[2] == 's') &&
            (line[3] == 'T' || line[3] == 't') &&
            line[4] == ':') {
            std::string_view val = line.substr(5);
            while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) val.remove_prefix(1);
            size_t colon = val.find(':');
            if (colon != std::string_view::npos) val = val.substr(0, colon);
            return val;
        }
        pos = eol + 2;
    }
    return {};
}

struct AppContext {
    DomainMatcher matcher;
};

static int packet_cb(struct nfq_q_handle* qh, struct nfgenmsg*, struct nfq_data* nfa, void* data) {
    auto* ctx = static_cast<AppContext*>(data);
    struct nfqnl_msg_packet_hdr* ph = nfq_get_msg_packet_hdr(nfa);
    uint32_t id = ph ? ntohl(ph->packet_id) : 0;

    unsigned char* pkt = nullptr;
    int pkt_len = nfq_get_payload(nfa, &pkt);
    if (pkt_len < static_cast<int>(sizeof(struct iphdr))) {
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
    }

    const auto* iph = reinterpret_cast<const struct iphdr*>(pkt);
    if (iph->version != 4 || iph->protocol != IPPROTO_TCP) {
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
    }

    size_t ip_hdr_len = iph->ihl * 4;
    if (static_cast<size_t>(pkt_len) < ip_hdr_len + sizeof(struct tcphdr)) {
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
    }

    const auto* tcph = reinterpret_cast<const struct tcphdr*>(pkt + ip_hdr_len);
    size_t tcp_hdr_len = tcph->doff * 4;
    if (static_cast<size_t>(pkt_len) <= ip_hdr_len + tcp_hdr_len) {
        return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
    }

    const uint8_t* payload = pkt + ip_hdr_len + tcp_hdr_len;
    size_t payload_len = static_cast<size_t>(pkt_len) - ip_hdr_len - tcp_hdr_len;

    std::string_view host = extract_tls_sni(payload, payload_len);
    if (host.empty()) {
        host = extract_http_host(payload, payload_len);
    }

    if (!host.empty() && ctx->matcher.match(host)) {
        std::cout << "[MATCH] " << host << " -> mark 0x" << std::hex << TUNNEL_MARK << std::dec << "\n";
        // Вариант А: вернуть с меткой (nftables добавит IP в set; для первого коннекта можно вернуть NF_DROP,
        // чтобы браузер мгновенно открыл новый TCP-сеанс уже с SYN в туннель)
        return nfq_set_verdict2(qh, id, NF_ACCEPT, TUNNEL_MARK, 0, nullptr);
    }

    return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <domains.txt>\n";
        return 1;
    }

    AppContext ctx;
    if (!ctx.matcher.load(argv[1])) {
        std::cerr << "Failed to load domain list: " << argv[1] << "\n";
        return 1;
    }

    struct nfq_handle* h = nfq_open();
    if (!h) return 1;

    nfq_unbind_pf(h, AF_INET);
    if (nfq_bind_pf(h, AF_INET) < 0) return 1;

    struct nfq_q_handle* qh = nfq_create_queue(h, QUEUE_NUM, &packet_cb, &ctx);
    if (!qh) return 1;

    if (nfq_set_mode(qh, NFQNL_COPY_PACKET, 2048) < 0) return 1;

    int fd = nfq_fd(h);
    std::vector<char> buf(4096);
    while (true) {
        ssize_t rv = recv(fd, buf.data(), buf.size(), 0);
        if (rv >= 0) {
            nfq_handle_packet(h, buf.data(), static_cast<int>(rv));
        }
    }

    nfq_destroy_queue(qh);
    nfq_close(h);
    return 0;
}
