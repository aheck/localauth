#pragma once
#include "options.h" // Winsock must precede windows.h.
#include "LocalAuthProtocol.h"

namespace Example {
inline void authenticate(Lines& wire, const Options& options) {
    LocalAuth::AuthClient client;
    if (options.directory) {
        client.setChallengeDirectory(*options.directory);
    }

    if (!std::filesystem::is_directory(client.challengeDirectory())) {
        throw std::runtime_error("Challenge directory must already exist");
    }

    // Trust comes only from local configuration, never from the connection.
    if (!options.trustedServer.empty() && !client.setTrustedServer(options.trustedServer)) {
        throw std::runtime_error("Cannot resolve the trusted server account");
    }

    LocalAuth::ClientSession session(std::move(client), options.user);
    while (!session.finished()) {
        if (auto reply = session.receive(wire.receive())) wire.send(std::move(*reply));
    }
    if (!session.authenticated()) throw std::runtime_error("Authentication denied");
}
} // namespace Example
