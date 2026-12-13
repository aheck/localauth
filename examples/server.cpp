#include "server_auth.h"

int main(int argc, char** argv) {
    try {
        const auto options = Example::parseOptions(argc, argv, Example::Program::EchoServer);
        if (options.help) {
            std::cout << "Usage: localauth-server --allow USER [--allow USER ...]\n"
                         "  [--port PORT] [--directory PATH] [--timeout SECONDS] [--once]\n"
                         "Listens only on 127.0.0.1; defaults: port 4242, timeout 300 seconds.\n"
                         "Port 0 selects a free port. --once exits after one attempt.\n";
            return 0;
        }

        LocalAuth::AuthServer server;
        Example::configureServer(server, options);

        Example::Network network;
        auto listener = Example::listenLoopback(options.port);
        std::cout << "Listening on 127.0.0.1:" << Example::localPort(listener) << std::endl;
        std::cerr << "Handshake timeout: " << options.timeout.count() << " seconds from connection\n";

        do {
            auto socket = Example::acceptConnection(listener);
            Example::Lines wire(socket, Example::Clock::now() + options.timeout);
            bool authenticated = false;
            try {
                authenticated = Example::authenticate(server, wire);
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
