#include "authenticate.h"
#include <iostream>

int main(int argc, char** argv) {
    try {
        using namespace Example;
        const auto options = parseOptions(argc, argv, Program::Client);

        if (options.help) {
            std::cout << "Usage: localauth-client --user USER [--trusted-server USER]\n"
                         "  [--port PORT] [--directory PATH] [--timeout SECONDS]\n"
                         "Connects only to 127.0.0.1; defaults: port 4242, timeout 10 seconds.\n"
                         "The trusted server defaults to the client's own OS identity.\n";
            return 0;
        }

        Network network;
        const auto deadline = Clock::now() + options.timeout;
        auto socket = connectLoopback(options.port, deadline);

        Lines wire(socket, deadline);
        authenticate(wire, options);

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
