#include "domain_matcher.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <utility>

namespace {

void normalize_into(std::string_view sv, std::string& out) {
    while (!sv.empty() &&
           (sv.front() == ' ' || sv.front() == '\t' ||
            sv.front() == '\r' || sv.front() == '\n')) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() &&
           (sv.back() == ' ' || sv.back() == '\t' ||
            sv.back() == '\r' || sv.back() == '\n')) {
        sv.remove_suffix(1);
    }
    while (!sv.empty() && sv.back() == '.') {
        sv.remove_suffix(1);
    }

    out.clear();
    out.reserve(sv.size());
    for (char c : sv) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
}

struct DomainLess {
    bool operator()(const std::string& lhs, std::string_view rhs) const noexcept {
        return std::string_view(lhs) < rhs;
    }
    bool operator()(std::string_view lhs, const std::string& rhs) const noexcept {
        return lhs < std::string_view(rhs);
    }
    bool operator()(const std::string& lhs, const std::string& rhs) const noexcept {
        return lhs < rhs;
    }
};

} // namespace

bool DomainMatcher::load(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        return false;
    }

    domains_.clear();
    std::string line;
    std::string norm;
    while (std::getline(file, line)) {
        if (!line.empty() && line.front() == '#') {
            continue;
        }
        normalize_into(line, norm);
        if (norm.empty() || norm.front() == '#') {
            continue;
        }
        domains_.push_back(norm);
    }

    std::sort(domains_.begin(), domains_.end(), DomainLess{});
    domains_.erase(
        std::unique(domains_.begin(), domains_.end()),
        domains_.end());
    return true;
}

bool DomainMatcher::match(std::string_view host) const {
    std::string scratch;
    return match(host, scratch);
}

bool DomainMatcher::match(std::string_view host, std::string& scratch) const {
    if (host.empty() || domains_.empty()) {
        return false;
    }

    normalize_into(host, scratch);
    if (scratch.empty()) {
        return false;
    }

    std::string_view sv(scratch);
    while (!sv.empty()) {
        if (std::binary_search(domains_.begin(), domains_.end(), sv, DomainLess{})) {
            return true;
        }
        const std::size_t dot = sv.find('.');
        if (dot == std::string_view::npos) {
            break;
        }
        sv.remove_prefix(dot + 1);
    }
    return false;
}

std::size_t DomainMatcher::size() const noexcept {
    return domains_.size();
}
