#pragma once

// Optional LocalAuth 1.0 line protocol. The caller owns framing, I/O and deadlines.
#include "LocalAuth.h"
#include <stdexcept>

namespace LocalAuth {
namespace Protocol {
inline constexpr char greeting[] = "LocalAuth 1.0";
inline constexpr char success[] = "AUTH OK";
inline constexpr char failure[] = "AUTH FAILED";
inline constexpr std::size_t maximumLine = 65536; // Excludes LF, includes optional CR.

inline void validateField(std::string_view value) {
    if (value.empty() || value.size() > 32767 ||
        std::any_of(value.begin(), value.end(), [](unsigned char c) { return c < 32 || c == 127; })) {
        throw std::invalid_argument("Invalid LocalAuth field");
    }
}

inline std::string_view command(std::string_view line) {
    if (line.size() > maximumLine) throw std::invalid_argument("LocalAuth line too long");
    if (line.ends_with('\r')) line.remove_suffix(1);
    return line;
}

inline std::string_view argument(std::string_view line, std::string_view prefix) {
    if (!line.starts_with(prefix)) throw std::invalid_argument("Unexpected LocalAuth command");
    line.remove_prefix(prefix.size());
    validateField(line);
    return line;
}
} // namespace Protocol

// One session per connection. The configured AuthServer must outlive the session.
class ServerSession {
    enum class State { Request, Response, Authenticated, Failed };
    State state_ = State::Request;
    AuthServer& server_;
    AuthChallenge challenge_;
    AuthResult result_;

    void cancelPending() {
        if (state_ == State::Response) server_.cancelChallenge(challenge_.id());
    }

public:
    explicit ServerSession(AuthServer& server) : server_(server) {}
    ServerSession(const ServerSession&) = delete;
    ServerSession& operator=(const ServerSession&) = delete;
    ~ServerSession() { cancelPending(); }

    static constexpr const char* greeting() noexcept { return Protocol::greeting; }
    bool authenticated() const noexcept { return state_ == State::Authenticated; }
    bool finished() const noexcept { return authenticated() || state_ == State::Failed; }
    const std::string& userName() const noexcept { return result_.userName(); }

    // Local diagnostics only. Send just the returned protocol line to the peer.
    std::string errorString() const {
        if (state_ != State::Failed) return {};
        return challenge_ ? result_.errorString() : challenge_.errorString();
    }

    // Pass one line without LF. Send the final AUTH OK or AUTH FAILED before switching or closing.
    [[nodiscard]] std::string receive(std::string_view line) {
        if (finished()) throw std::logic_error("LocalAuth session already finished");
        try {
            line = Protocol::command(line);
            if (state_ == State::Request) {
                const auto user = Protocol::argument(line, "AUTH ");
                challenge_ = server_.createChallenge(std::string(user));
                if (!challenge_) {
                    state_ = State::Failed;
                    return Protocol::failure;
                }
                state_ = State::Response;
                const auto bytes = challenge_.filePath().u8string();
                const std::string path(bytes.begin(), bytes.end());
                Protocol::validateField(path);
                return "CHALLENGE " + path;
            }

            const auto token = Protocol::argument(line, "RESPONSE ");
            result_ = server_.verifyResponse(challenge_.id(), token);
            state_ = result_ ? State::Authenticated : State::Failed;
            return result_ ? Protocol::success : Protocol::failure;
        } catch (...) {
            cancelPending();
            state_ = State::Failed;
            throw;
        }
    }
};

// Snapshot the client's trusted configuration when the connection starts.
class ClientSession {
    enum class State { Greeting, Challenge, Result, Authenticated, Failed };
    State state_ = State::Greeting;
    AuthClient client_;
    std::string user_;

public:
    ClientSession(AuthClient client, std::string user)
        : client_(std::move(client)), user_(std::move(user)) {
        Protocol::validateField(user_);
    }
    ClientSession(const ClientSession&) = delete;
    ClientSession& operator=(const ClientSession&) = delete;

    bool authenticated() const noexcept { return state_ == State::Authenticated; }
    bool finished() const noexcept { return authenticated() || state_ == State::Failed; }

    // No outgoing line after the final result or a denial.
    [[nodiscard]] std::optional<std::string> receive(std::string_view line) {
        if (finished()) throw std::logic_error("LocalAuth session already finished");
        const auto previous = std::exchange(state_, State::Failed);
        line = Protocol::command(line);
        if (previous == State::Greeting) {
            if (line != Protocol::greeting) throw std::invalid_argument("Unsupported LocalAuth greeting");
            auto request = "AUTH " + user_;
            state_ = State::Challenge;
            return request;
        }
        if (line == Protocol::failure) return std::nullopt;
        if (previous == State::Challenge) {
            const auto path = Protocol::argument(line, "CHALLENGE ");
            const auto response = client_.createResponse(std::filesystem::path(
                std::u8string(path.begin(), path.end())));
            if (!response) throw std::runtime_error(response.errorString());
            auto reply = "RESPONSE " + response.token();
            state_ = State::Result;
            return reply;
        }
        if (line != Protocol::success) throw std::invalid_argument("Unexpected LocalAuth result");
        state_ = State::Authenticated;
        return std::nullopt;
    }
};
} // namespace LocalAuth
