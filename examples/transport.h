// Example-only IPv4 loopback transport. LocalAuth itself has no socket dependency.
#pragma once
#include <optional>

// Winsock must precede LocalAuth.h (which includes windows.h).
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace Example {
using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;
inline constexpr std::size_t maximumLine = 64 * 1024; // Excludes the LF delimiter.

#if defined(_WIN32)
using NativeSocket = SOCKET;
using SocketLength = int;
inline constexpr NativeSocket invalidSocket = INVALID_SOCKET;
inline int socketError() { return WSAGetLastError(); }
inline bool interrupted(int error) { return error == WSAEINTR; }
inline bool wouldBlock(int error) { return error == WSAEWOULDBLOCK; }
inline void closeSocket(NativeSocket socket) { closesocket(socket); }
#else
using NativeSocket = int;
using SocketLength = socklen_t;
inline constexpr NativeSocket invalidSocket = -1;
inline int socketError() { return errno; }
inline bool interrupted(int error) { return error == EINTR; }
inline bool wouldBlock(int error) { return error == EAGAIN || error == EWOULDBLOCK; }
inline void closeSocket(NativeSocket socket) { close(socket); }
#endif

[[noreturn]] inline void socketFailure(const char* operation, int error = socketError()) {
    throw std::system_error(error, std::system_category(), operation);
}

class Network {
public:
    Network() {
#if defined(_WIN32)
        WSADATA data{};
        const int error = WSAStartup(MAKEWORD(2, 2), &data);
        if (error != 0) socketFailure("WSAStartup", error);
#endif
    }
    Network(const Network&) = delete;
    Network& operator=(const Network&) = delete;
    ~Network() {
#if defined(_WIN32)
        WSACleanup();
#endif
    }
};

class Socket {
    NativeSocket handle_ = invalidSocket;
public:
    explicit Socket(NativeSocket handle) : handle_(handle) {
        if (handle_ == invalidSocket) socketFailure("socket/accept");
    }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& other) noexcept : handle_(std::exchange(other.handle_, invalidSocket)) {}
    ~Socket() { if (handle_ != invalidSocket) closeSocket(handle_); }
    NativeSocket get() const { return handle_; }

    void nonblocking() const {
#if defined(_WIN32)
        u_long enabled = 1;
        if (ioctlsocket(handle_, FIONBIO, &enabled) != 0) socketFailure("ioctlsocket");
#else
        const int flags = fcntl(handle_, F_GETFL, 0);
        if (flags == -1 || fcntl(handle_, F_SETFL, flags | O_NONBLOCK) == -1)
            socketFailure("fcntl");
#if defined(__APPLE__)
        const int enabled = 1;
        if (setsockopt(handle_, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) != 0)
            socketFailure("SO_NOSIGPIPE");
#endif
#endif
    }
};

inline void checkDeadline(Deadline deadline) {
    if (Clock::now() >= deadline) throw std::system_error(std::make_error_code(std::errc::timed_out));
}

// Every wait uses the original deadline, including retries and partial transfers.
inline void waitReady(NativeSocket socket, bool writing, Deadline deadline) {
#if !defined(_WIN32)
    if (socket >= FD_SETSIZE) throw std::runtime_error("Socket exceeds select capacity");
#endif
    for (;;) {
        checkDeadline(deadline);
        const auto left = std::chrono::duration_cast<std::chrono::microseconds>(deadline - Clock::now());
        if (left.count() <= 0) throw std::system_error(std::make_error_code(std::errc::timed_out));
        timeval timeout{};
        timeout.tv_sec = static_cast<long>(left.count() / 1000000);
        timeout.tv_usec = static_cast<long>(left.count() % 1000000);
        fd_set ready, errors;
        FD_ZERO(&ready);
        FD_ZERO(&errors);
        FD_SET(socket, &ready);
        FD_SET(socket, &errors);
#if defined(_WIN32)
        const int count = 0; // Ignored by Winsock.
#else
        const int count = socket + 1;
#endif
        const int result = select(count, writing ? nullptr : &ready,
                                  writing ? &ready : nullptr, &errors, deadline == Deadline::max() ? nullptr : &timeout);
        if (result > 0) return;
        if (result == 0) throw std::system_error(std::make_error_code(std::errc::timed_out));
        const int error = socketError();
        if (!interrupted(error)) socketFailure("select", error);
    }
}

inline sockaddr_in loopback(std::uint16_t port) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    return address;
}

inline Socket listenLoopback(std::uint16_t port) {
    Socket listener(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
#if defined(_WIN32)
    const int exclusive = 1;
    if (setsockopt(listener.get(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) != 0)
        socketFailure("SO_EXCLUSIVEADDRUSE");
#else
    const int reuse = 1;
    if (setsockopt(listener.get(), SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0)
        socketFailure("SO_REUSEADDR");
#endif
    const auto address = loopback(port);
    if (bind(listener.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0)
        socketFailure("bind 127.0.0.1");
    if (listen(listener.get(), 8) != 0) socketFailure("listen");
    return listener;
}

inline std::uint16_t localPort(const Socket& socket) {
    sockaddr_in address{};
    SocketLength length = sizeof(address);
    if (getsockname(socket.get(), reinterpret_cast<sockaddr*>(&address), &length) != 0)
        socketFailure("getsockname");
    return ntohs(address.sin_port);
}

inline Socket acceptConnection(const Socket& listener) {
    for (;;) {
        auto handle = accept(listener.get(), nullptr, nullptr);
        if (handle != invalidSocket) {
            Socket socket(handle);
            socket.nonblocking();
            return socket;
        }
        const int error = socketError();
        if (!interrupted(error)) socketFailure("accept", error);
    }
}

inline void finishConnect(const Socket& socket, Deadline deadline) {
    waitReady(socket.get(), true, deadline);
    int result = 0;
    SocketLength length = sizeof(result);
    if (getsockopt(socket.get(), SOL_SOCKET, SO_ERROR,
                   reinterpret_cast<char*>(&result), &length) != 0)
        socketFailure("getsockopt");
    if (result != 0) socketFailure("connect 127.0.0.1", result);
}

inline Socket connectLoopback(std::uint16_t port, Deadline deadline) {
    Socket socket(::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    socket.nonblocking();
    const auto address = loopback(port);
    if (connect(socket.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        const int error = socketError();
#if defined(_WIN32)
        const bool pending = wouldBlock(error) || error == WSAEINPROGRESS;
#else
        const bool pending = error == EINPROGRESS || interrupted(error);
#endif
        if (!pending) socketFailure("connect 127.0.0.1", error);
        finishConnect(socket, deadline);
    }
    return socket;
}

// A persistent receive buffer preserves bytes following a newline in the same read.
class Lines {
    NativeSocket socket_; // Borrowed. The caller retains ownership.
    Deadline deadline_;
    std::string buffered_;
    bool readAhead_;
public:
    Lines(const Socket& socket, Deadline deadline, bool readAhead = true)
        : Lines(socket.get(), deadline, readAhead) {}
    Lines(NativeSocket socket, Deadline deadline, bool readAhead = true)
        : socket_(socket), deadline_(deadline), readAhead_(readAhead) {}

    void setDeadline(Deadline deadline) { deadline_ = deadline; }

    std::string receive() {
        auto line = receiveOrEof();
        if (!line) throw std::runtime_error("Peer closed the connection");
        return std::move(*line);
    }

    std::optional<std::string> receiveOrEof() {
        std::size_t scanned = 0;
        for (;;) {
            checkDeadline(deadline_);
            const auto end = buffered_.find('\n', scanned);
            if (end != std::string::npos) {
                auto line = buffered_.substr(0, end);
                buffered_.erase(0, end + 1);
                return line;
            }
            if (buffered_.size() > maximumLine) throw std::runtime_error("Line too long");
            waitReady(socket_, false, deadline_);
            std::array<char, 4096> bytes{};
            const auto capacity = std::min(bytes.size(), maximumLine + 1 - buffered_.size());
            const auto received = recv(socket_, bytes.data(), readAhead_ ? static_cast<int>(capacity) : 1, 0);
            if (received == 0) {
                if (buffered_.empty()) return std::nullopt;
                throw std::runtime_error("Incomplete line");
            }
            if (received < 0) {
                const int error = socketError();
                if (interrupted(error) || wouldBlock(error)) continue;
                socketFailure("recv", error);
            }
            scanned = buffered_.size();
            buffered_.append(bytes.data(), static_cast<std::size_t>(received));
        }
    }

    void send(std::string line) {
        if (line.size() > maximumLine || line.find('\n') != std::string::npos)
            throw std::runtime_error("Invalid outgoing line");
        line += '\n';
        std::size_t sent = 0;
        while (sent < line.size()) {
            waitReady(socket_, true, deadline_);
#if defined(__linux__)
            constexpr int flags = MSG_NOSIGNAL;
#else
            constexpr int flags = 0;
#endif
            const auto count = ::send(socket_, line.data() + sent,
                                      static_cast<int>(line.size() - sent), flags);
            if (count == 0) throw std::runtime_error("Peer closed the connection");
            if (count < 0) {
                const int error = socketError();
                if (interrupted(error) || wouldBlock(error)) continue;
                socketFailure("send", error);
            }
            sent += static_cast<std::size_t>(count);
        }
    }
};
} // namespace Example
