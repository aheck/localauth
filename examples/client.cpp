#include "options.h" // Includes Winsock before LocalAuth's windows.h.
#include "LocalAuth.h"
#include <iostream>

int main(int argc, char** argv) {
    try {
        using namespace Example;
        const auto options = parseOptions(argc, argv, false);

        if (options.help) {
            std::cout << "Usage: localauth-client --user USER [--trusted-server USER]\n"
                         "  [--port PORT] [--directory PATH] [--timeout SECONDS]\n"
                         "Connects only to 127.0.0.1; defaults: port 4242, timeout 10 seconds.\n"
                         "The trusted server defaults to the client's own OS identity.\n";
            return 0;
        }

        if (options.user.size() > 32767) {
            throw std::runtime_error("Account name too long");
        }

        LocalAuth::AuthClient client;
        if (options.directory) {
            client.setChallengeDirectory(*options.directory);
        }

        if (!std::filesystem::is_directory(client.challengeDirectory())) {
            throw std::runtime_error("Challenge directory must already exist");
        }

        // Trust comes only from local configuration, never from received JSON.
        if (!options.trustedServer.empty() && !client.setTrustedServer(options.trustedServer)) {
            throw std::runtime_error("Cannot resolve the trusted server account");
        }

        Network network;
        const auto deadline = Clock::now() + options.timeout;
        auto socket = connectLoopback(options.port, deadline);

        Lines wire(socket, deadline);
        wire.send(Json{{"type", "request"}, {"version", 1}, {"user", options.user}}.dump());

        const auto challenge = receiveMessage(wire);

        if (challenge.contains("type") && challenge["type"] == "result") {
            if (readResult(challenge)) {
                throw std::runtime_error("Unexpected success before challenge");
            }

            std::cerr << "Authentication denied\n";

            return 1;
        }

        expectFields(challenge, "challenge", {"type", "id", "nonce", "path"});
        const auto id = hexField(challenge, "id", 32);
        const auto nonce = hexField(challenge, "nonce", 64);
        const auto path = pathFromUtf8(stringField(challenge, "path", 32767));
        const auto response = client.createResponse(id, path, nonce);

        if (!response) {
            throw std::runtime_error(response.errorString());
        }

        wire.send(Json{{"type", "response"}, {"digest", response.digest()}}.dump());
        if (!readResult(receiveMessage(wire))) {
            std::cerr << "Authentication denied\n";
            return 1;
        }

        std::cout << "Authentication succeeded" << std::endl;
        std::cerr << "Enter text to echo. End input to disconnect.\n";
        for (std::string line; std::getline(std::cin, line);) {
            wire.setDeadline(Clock::now() + options.timeout);
            wire.send(line);
            const auto reply = wire.receive();
            if (reply != line) throw std::runtime_error("Unexpected echo");
            std::cout << reply << std::endl;
        }

        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Client: " << error.what() << '\n';

        return 1;
    }
}
