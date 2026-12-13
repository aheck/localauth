#pragma once

#include "transport.h"
#include <filesystem>
#include <charconv>
#include <optional>
#include <set>
#include <vector>
#if defined(_WIN32)
#include <shellapi.h>
#endif

namespace Example {
inline std::vector<std::string> arguments(int argc, char** argv) {
    std::vector<std::string> result;
#if defined(_WIN32)
    // Preserve Unicode account names and paths even with a non-UTF-8 code page.
    (void)argc;
    (void)argv;
    int count = 0;
    auto wide = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!wide) throw std::runtime_error("Cannot read command line");
    struct FreeArguments {
        wchar_t** value;
        ~FreeArguments() { LocalFree(value); }
    } freeArguments{wide};
    for (int i = 1; i < count; ++i) {
        const int length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide[i], -1,
                                               nullptr, 0, nullptr, nullptr);
        if (length == 0) throw std::runtime_error("Cannot encode command line as UTF-8");
        std::string text(static_cast<std::size_t>(length), '\0');
        if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide[i], -1,
                                text.data(), length, nullptr, nullptr) != length)
            throw std::runtime_error("Cannot encode command line as UTF-8");
        text.pop_back();
        result.push_back(std::move(text));
    }
#else
    for (int i = 1; i < argc; ++i) result.emplace_back(argv[i]);
#endif
    return result;
}

inline unsigned number(const std::string& text, unsigned minimum, unsigned maximum) {
    unsigned value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || value < minimum || value > maximum)
        throw std::runtime_error("Invalid numeric option: " + text);
    return value;
}

struct Options {
    std::uint16_t port = 4242;
    std::chrono::seconds timeout{10};
    std::optional<std::filesystem::path> directory;
    std::vector<std::string> allowed;
    std::string user;
    std::string trustedServer;
    bool once = false;
    bool help = false;
};

enum class Program { Client, Wrapper, AcceptWrapper, EchoServer, HttpServer };

inline Options parseOptions(int argc, char** argv, Program program) {
    const bool listener = program == Program::EchoServer || program == Program::HttpServer;
    const bool server = listener || program == Program::AcceptWrapper;
    const auto args = arguments(argc, argv);
    Options options;
    if (program == Program::HttpServer) options.port = 8080;
    if (listener) options.timeout = std::chrono::seconds(300);
    std::set<std::string> seen;
    for (std::size_t i = 0; i < args.size(); ++i) {
        const auto& option = args[i];
        if (option == "--help") { options.help = true; continue; }
        if (program == Program::EchoServer && option == "--once") { options.once = true; continue; }
        const bool known = (option == "--port" && program != Program::AcceptWrapper) ||
            option == "--timeout" || option == "--directory" ||
            (server ? option == "--allow" : option == "--user" || option == "--trusted-server");
        if (!known) throw std::runtime_error("Unknown option: " + option);
        if (!seen.insert(option).second && option != "--allow")
            throw std::runtime_error("Repeated option: " + option);
        if (++i == args.size() || args[i].empty()) throw std::runtime_error("Missing value for " + option);
        const auto& value = args[i];
        if (option == "--port") options.port = static_cast<std::uint16_t>(number(value, server ? 0 : 1, 65535));
        else if (option == "--timeout") options.timeout = std::chrono::seconds(number(value, 1, 300));
        else if (option == "--directory") options.directory = std::filesystem::path(std::u8string(value.begin(), value.end()));
        else if (option == "--allow") options.allowed.push_back(value);
        else if (option == "--user") options.user = value;
        else if (option == "--trusted-server") options.trustedServer = value;
    }
    if (!options.help && (server ? options.allowed.empty() : (program == Program::Client && options.user.empty())))
        throw std::runtime_error(server ? "Specify at least one --allow USER" : "Specify --user USER");
    return options;
}
} // namespace Example
