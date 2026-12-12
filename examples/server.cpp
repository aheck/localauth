#include "options.h" // Includes Winsock before LocalAuth's windows.h.
#include "LocalAuth.h"
#include <iostream>

namespace {
bool authenticate(LocalAuth::AuthServer& server, Example::Lines& wire) {
    using namespace Example;
    const auto request = receiveMessage(wire);
    expectFields(request, "request", {"type", "version", "user"});
    if (!request["version"].is_number_integer() || request["version"] != 1) {
        throw std::runtime_error("Unsupported protocol version");
    }

    const auto user = stringField(request, "user", 32767);
    const auto challenge = server.createChallenge(user);
    if (!challenge) {
        std::cerr << "Challenge rejected: " << challenge.errorString()
                  << " (error " << static_cast<int>(challenge.error()) << ")\n";
        sendResult(wire, false);

        return false;
    }

    // The connection owns this challenge. Cancel even if sending, receiving,
    // JSON validation, or verification throws. Verification already consumes it.
    struct PendingChallenge {
        LocalAuth::AuthServer& server;
        const std::string& id;
        ~PendingChallenge() { server.cancelChallenge(id); }
    } pending{server, challenge.id()};

    const auto path = pathToUtf8(challenge.filePath());
    if (path.size() > 32767) {
        throw std::runtime_error("Challenge path too long");
    }

    wire.send(Json{{"type", "challenge"}, {"id", challenge.id()},
                   {"nonce", challenge.nonce()}, {"path", path}}.dump());
    const auto response = receiveMessage(wire);
    expectFields(response, "response", {"type", "digest"});

    // Never accept a challenge ID from the peer: use this connection's saved ID.
    const auto result = server.verifyResponse(challenge.id(), hexField(response, "digest", 64));
    sendResult(wire, bool(result));
    if (result) {
        std::cout << "Authenticated " << Json(result.userName()).dump() << std::endl;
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
                         "Listens only on 127.0.0.1; defaults: port 4242, timeout 10 seconds.\n"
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
