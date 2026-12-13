#pragma once

#include "transport.h"
#include <filesystem>
#include <algorithm>
#include <string_view>

namespace Example {
inline constexpr char greeting[] = "LocalAuth 1.0";

inline std::string readCommand(Lines& wire) {
    auto line = wire.receive();
    if (line.ends_with('\r')) line.pop_back();
    return line;
}

inline void validateField(std::string_view value) {
    if (value.empty() || value.size() > 32767 ||
        std::any_of(value.begin(), value.end(), [](unsigned char c) { return c < 32 || c == 127; })) {
        throw std::runtime_error("Invalid protocol field");
    }
}

inline std::string argument(std::string line, std::string_view prefix) {
    if (!line.starts_with(prefix)) throw std::runtime_error("Unexpected command");
    line.erase(0, prefix.size());
    validateField(line);
    return line;
}

inline std::filesystem::path pathFromUtf8(const std::string& text) {
    return std::filesystem::path(std::u8string(text.begin(), text.end()));
}

inline std::string pathToUtf8(const std::filesystem::path& path) {
    const auto text = path.u8string();
    return std::string(text.begin(), text.end());
}
} // namespace Example
