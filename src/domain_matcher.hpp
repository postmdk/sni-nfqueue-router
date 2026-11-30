#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

class DomainMatcher {
public:
    bool load(const std::string& path);
    bool match(std::string_view host) const;
    bool match(std::string_view host, std::string& scratch) const;
    std::size_t size() const noexcept;

private:
    std::vector<std::string> domains_;
};
