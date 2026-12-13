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

        Network network;
        const auto deadline = Clock::now() + options.timeout;
        auto socket = connectLoopback(options.port, deadline);

        Lines wire(socket, deadline);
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
        if (readCommand(wire) != "OK") {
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
