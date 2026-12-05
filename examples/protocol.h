#pragma once

#include "transport.h"
#include <nlohmann/json.hpp>
#include <filesystem>
#include <initializer_list>
#include <set>

namespace Example {
using Json = nlohmann::json;

inline Json receiveMessage(Lines& wire)
{
    const auto line = wire.receive();
    if (line.find('\0') != std::string::npos) {
        throw std::runtime_error("NUL in JSON line");
    }

    // All v1 messages are flat objects. Reject duplicate keys and nested values
    // during parsing, before a peer can build a deeply nested JSON structure.
    std::set<std::string> keys;
    auto message = Json::parse(line, [&](int depth, Json::parse_event_t event, Json& value) {
        if (event == Json::parse_event_t::array_start ||
            (event == Json::parse_event_t::object_start && depth != 0)) {
            throw std::runtime_error("Expected a flat JSON object");
        }

        if (event == Json::parse_event_t::key &&
            (!keys.insert(value.get<std::string>()).second || keys.size() > 4)) {
            throw std::runtime_error("Duplicate or excessive JSON fields");
        }

        return true;
    });

    if (!message.is_object()) {
        throw std::runtime_error("Expected a JSON object");
    }

    return message;
}

inline void expectFields(const Json& message, std::string_view type,
                         std::initializer_list<const char*> fields)
{
    if (message.size() != fields.size() || !message.contains("type") || message["type"] != type) {
        throw std::runtime_error("Unexpected message type or fields");
    }

    for (const char* field : fields) {
        if (!message.contains(field)) throw std::runtime_error("Missing JSON field");
    }
}

inline std::string stringField(const Json& message, const char* field, std::size_t maximum)
{
    const auto& value = message.at(field);
    if (!value.is_string()) throw std::runtime_error("Expected a JSON string");
    auto text = value.get<std::string>();
    if (text.empty() || text.size() > maximum || text.find('\0') != std::string::npos)
        throw std::runtime_error("Invalid string length or embedded NUL");
    return text;
}

inline std::string hexField(const Json& message, const char* field, std::size_t length)
{
    auto text = stringField(message, field, length);

    if (text.size() != length || !std::all_of(text.begin(), text.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        })) throw std::runtime_error("Invalid hexadecimal field");

    return text;
}

inline bool readResult(const Json& message) {
    expectFields(message, "result", {"type", "ok"});
    if (!message["ok"].is_boolean()) {
        throw std::runtime_error("Expected a boolean result");
    }

    return message["ok"].get<bool>();
}

inline void sendResult(Lines& wire, bool ok) {
    wire.send(Json{{"type", "result"}, {"ok", ok}}.dump());
}

inline std::filesystem::path pathFromUtf8(const std::string& text) {
    return std::filesystem::path(std::u8string(text.begin(), text.end()));
}

inline std::string pathToUtf8(const std::filesystem::path& path) {
    const auto text = path.u8string();
    return std::string(text.begin(), text.end());
}
} // namespace Example
