#pragma once
#include "options.h" // Winsock must precede windows.h.
#include "LocalAuth.h"

namespace Example {
inline void authenticate(Lines& wire, const Options& options) {
    validateField(options.user);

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

    if (readCommand(wire) != greeting) {
        throw std::runtime_error("Unsupported LocalAuth greeting");
    }
    wire.send("AUTH " + options.user);
    auto challenge = readCommand(wire);
    if (challenge == "ERR") throw std::runtime_error("Authentication denied");
    const auto path = pathFromUtf8(argument(std::move(challenge), "CHALLENGE "));
    const auto response = client.createResponse(path);

    if (!response) {
        throw std::runtime_error(response.errorString());
    }

    wire.send("RESPONSE " + response.token());
    if (readCommand(wire) != "OK") throw std::runtime_error("Authentication denied");
}
} // namespace Example
