#pragma once
#include "options.h" // Winsock must precede windows.h.
#include "LocalAuthProtocol.h"
#include <iostream>

namespace Example {
inline void configureServer(LocalAuth::AuthServer& server, const Options& options) {
    if (!server.setAllowedUsers(options.allowed)) {
        throw std::runtime_error("Cannot resolve an allowed account");
    }

    if (options.directory) {
        server.setChallengeDirectory(*options.directory);
    }

    if (!std::filesystem::is_directory(server.challengeDirectory())) {
        throw std::runtime_error("Challenge directory must already exist");
    }

    server.setChallengeTimeout(options.timeout);
    server.setMaximumChallenges(1);
}

inline bool authenticate(LocalAuth::AuthServer& server, Lines& wire) {
    LocalAuth::ServerSession session(server);
    wire.send(session.greeting());
    while (!session.finished()) {
        wire.send(session.receive(wire.receive()));
    }
    if (session.authenticated()) {
        std::cout << "Authenticated " << session.userName() << std::endl;
    } else {
        std::cerr << session.errorString() << '\n';
    }
    return session.authenticated();
}
} // namespace Example
