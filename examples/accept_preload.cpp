// Linux only. Authenticate each accepted TCP stream before handing it to the application.
#include "options.h"
#include "LocalAuthProtocol.h"
#include <cstdlib>
#include <dlfcn.h>
#include <sstream>

namespace {
bool loopback(const sockaddr_storage& address) {
    if (address.ss_family == AF_INET) {
        sockaddr_in ipv4{};
        std::memcpy(&ipv4, &address, sizeof(ipv4));
        return (ntohl(ipv4.sin_addr.s_addr) >> 24) == 127;
    }
    if (address.ss_family == AF_INET6) {
        sockaddr_in6 ipv6{};
        std::memcpy(&ipv6, &address, sizeof(ipv6));
        const auto& ip = ipv6.sin6_addr;
        return IN6_IS_ADDR_LOOPBACK(&ip) || (IN6_IS_ADDR_V4MAPPED(&ip) && ip.s6_addr[12] == 127);
    }
    return false;
}

bool admit(int fd) {
    sockaddr_storage local{}, peer{};
    socklen_t size = sizeof(local);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&local), &size) != 0) return false;
    if (local.ss_family != AF_INET && local.ss_family != AF_INET6) return true;
    int protocol = 0;
    size = sizeof(protocol);
    if (getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &size) != 0) return false;
    if (protocol != IPPROTO_TCP) return true;

    // Check the actual endpoints even when the caller supplied no address buffer.
    size = sizeof(peer);
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &size) != 0 ||
        !loopback(local) || !loopback(peer)) return false;

    const char* users = std::getenv("LOCALAUTH_ACCEPT_USERS");
    const char* directory = std::getenv("LOCALAUTH_ACCEPT_DIRECTORY");
    const char* seconds = std::getenv("LOCALAUTH_ACCEPT_TIMEOUT");
    if (!users || !directory || !seconds) return false;
    const auto timeout = std::chrono::seconds(Example::number(seconds, 1, 300));
    const auto deadline = Example::Clock::now() + timeout;
    std::istringstream names(users);
    std::vector<std::string> allowed;
    for (std::string name; std::getline(names, name);) allowed.push_back(name);

    // Per-call state avoids sharing pending challenges across workers or forks.
    LocalAuth::AuthServer server;
    if (allowed.empty() || !server.setAllowedUsers(allowed)) return false;
    server.setChallengeDirectory(directory);
    server.setChallengeTimeout(timeout);

    const int flags = fcntl(fd, F_GETFL);
    if (flags == -1 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) return false;
    LocalAuth::ServerSession session(server);
    // Do not consume application bytes coalesced with the response.
    Example::Lines wire(fd, deadline, false);
    wire.send(session.greeting());
    while (!session.finished()) wire.send(session.receive(wire.receive()));
    return session.authenticated() && fcntl(fd, F_SETFL, flags) == 0;
}

int authenticateAccepted(int fd) {
    if (fd < 0) return fd;
    bool accepted = false;
    LocalAuth::Detail::ScopeExit cleanup([&] {
        if (!accepted) {
            close(fd);
            errno = ECONNABORTED;
        }
    });
    try {
        accepted = admit(fd);
    } catch (const std::exception&) {
        // Malformed input, timeout or configuration failure. Drop this peer.
    }
    return accepted ? fd : -1;
}
} // namespace

extern "C" __attribute__((visibility("default")))
int accept(int listener, sockaddr* address, socklen_t* length) {
    static const auto original = reinterpret_cast<decltype(&accept)>(dlsym(RTLD_NEXT, "accept"));
    if (!original) { errno = ENOSYS; return -1; }
    return authenticateAccepted(original(listener, address, length));
}

extern "C" __attribute__((visibility("default")))
int accept4(int listener, sockaddr* address, socklen_t* length, int flags) {
    static const auto original = reinterpret_cast<decltype(&accept4)>(dlsym(RTLD_NEXT, "accept4"));
    if (!original) { errno = ENOSYS; return -1; }
    return authenticateAccepted(original(listener, address, length, flags));
}
