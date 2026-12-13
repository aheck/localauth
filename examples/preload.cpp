// Linux only. Complete authentication before the application can use the stream.
#include "authenticate.h"
#include <cstdlib>
#include <dlfcn.h>

namespace {
const char* setting(const char* name) {
    const char* value = std::getenv(name);
    if (!value) throw std::runtime_error("Missing wrapper configuration");
    return value;
}

bool matches(int fd, const sockaddr* address, socklen_t length) {
    if (!address || length < sizeof(sockaddr_in) || address->sa_family != AF_INET) return false;
    sockaddr_in peer{};
    std::memcpy(&peer, address, sizeof(peer));
    if (peer.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
        ntohs(peer.sin_port) != Example::number(setting("LOCALAUTH_PORT"), 1, 65535)) return false;
    int protocol = 0;
    socklen_t size = sizeof(protocol);
    if (getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &protocol, &size) < 0)
        Example::socketFailure("getsockopt");
    return protocol == IPPROTO_TCP;
}
}

extern "C" __attribute__((visibility("default")))
int connect(int fd, const sockaddr* address, socklen_t length) {
    static const auto original = reinterpret_cast<decltype(&connect)>(dlsym(RTLD_NEXT, "connect"));
    if (!original) { errno = ENOSYS; return -1; }
    bool started = false;
    try {
        if (!matches(fd, address, length)) return original(fd, address, length);

        using namespace Example;
        Options options;
        options.user = setting("LOCALAUTH_USER");
        options.trustedServer = setting("LOCALAUTH_SERVER");
        options.directory = setting("LOCALAUTH_DIRECTORY");
        options.timeout = std::chrono::seconds(number(setting("LOCALAUTH_TIMEOUT"), 1, 300));
        const auto deadline = Clock::now() + options.timeout;

        // A duplicate shares status flags but leaves ownership of fd with the caller.
        Socket socket(fcntl(fd, F_DUPFD_CLOEXEC, 0));
        const int flags = fcntl(fd, F_GETFL);
        if (flags == -1) return -1;
        socket.nonblocking();
        LocalAuth::Detail::ScopeExit restore([&] {
            const int error = errno;
            if (!(flags & O_NONBLOCK)) fcntl(fd, F_SETFL, flags);
            errno = error;
        });
        const int result = original(fd, address, length);
        if (result != 0 && errno != EINPROGRESS && errno != EINTR) return -1;
        started = true;
        if (result != 0) finishConnect(socket, deadline);
        // AUTH OK and the first application bytes can arrive in the same packet.
        Lines wire(socket, deadline, false);
        authenticate(wire, options);
        return 0;
    } catch (const std::exception& error) {
        if (started) shutdown(fd, SHUT_RDWR);
        const auto* system = dynamic_cast<const std::system_error*>(&error);
        errno = system ? system->code().value() : EACCES;
        return -1;
    }
}
