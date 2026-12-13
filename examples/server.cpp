#include "options.h" // Includes Winsock before LocalAuth's windows.h.
#include "LocalAuth.h"
#include <iostream>

namespace {
bool authenticate(LocalAuth::AuthServer& server, Example::Lines& wire) {
    using namespace Example;
    wire.send(greeting);
    const auto user = argument(readCommand(wire), "AUTH ");
    const auto challenge = server.createChallenge(user);
    if (!challenge) {
        std::cerr << "Challenge rejected: " << challenge.errorString()
                  << " (error " << static_cast<int>(challenge.error()) << ")\n";
        wire.send("ERR");

        return false;
    }

    // The connection owns this challenge. Cancel even if sending, receiving,
    // parsing, or verification throws. Verification already consumes it.
    struct PendingChallenge {
        LocalAuth::AuthServer& server;
        const std::string& id;
        ~PendingChallenge() { server.cancelChallenge(id); }
    } pending{server, challenge.id()};

    const auto path = pathToUtf8(challenge.filePath());
    validateField(path);
    wire.send("CHALLENGE " + path);
    const auto response = argument(readCommand(wire), "RESPONSE ");

    // Never accept a challenge ID from the peer: use this connection's saved ID.
    const auto result = server.verifyResponse(challenge.id(), response);
    wire.send(result ? "OK" : "ERR");
    if (result) {
        std::cout << "Authenticated " << result.userName() << std::endl;
    } else {
        std::cerr << "Authentication failed (error " << static_cast<int>(result.error()) << ")\n";
    }

    return bool(result);
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto options = Example::parseOptions(argc, argv, true);
        if (options.help) {
            std::cout << "Usage: localauth-server --allow USER [--allow USER ...]\n"
                         "  [--port PORT] [--directory PATH] [--timeout SECONDS] [--once]\n"
                         "Listens only on 127.0.0.1; defaults: port 4242, timeout 300 seconds.\n"
                         "Port 0 selects a free port. --once exits after one attempt.\n";
            return 0;
        }

        LocalAuth::AuthServer server;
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

        Example::Network network;
        auto listener = Example::listenLoopback(options.port);
        std::cout << "Listening on 127.0.0.1:" << Example::localPort(listener) << std::endl;
        std::cerr << "Handshake timeout: " << options.timeout.count() << " seconds from connection\n";

        do {
            auto socket = Example::acceptConnection(listener);
            Example::Lines wire(socket, Example::Clock::now() + options.timeout);
            bool authenticated = false;
            try {
                authenticated = authenticate(server, wire);
                if (authenticated) {
                    wire.setDeadline(Example::Deadline::max());
                    while (auto line = wire.receiveOrEof()) {
                        wire.setDeadline(Example::Clock::now() + options.timeout);
                        wire.send(std::move(*line));
                        wire.setDeadline(Example::Deadline::max());
                    }
                }
            } catch (const std::exception& error) {
                // Malformed messages and transport failures close the connection.
                std::cerr << "Connection failed: " << error.what() << '\n';
            }

            if (options.once) {
                return authenticated ? 0 : 1;
            }
        } while (true);
    } catch (const std::exception& error) {
        std::cerr << "Server: " << error.what() << '\n';
        return 1;
    }
}
