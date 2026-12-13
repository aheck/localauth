#include "server_auth.h"
#include <httplib.h>

int main(int argc, char** argv) {
    try {
        const auto options = Example::parseOptions(argc, argv, Example::Program::HttpServer);
        if (options.help) {
            std::cout << "Usage: localauth-http-server --allow USER [--allow USER ...]\n"
                         "  [--port PORT] [--directory PATH] [--timeout SECONDS]\n"
                         "Serves GET / on 127.0.0.1 after LocalAuth (port 8080, timeout 300 seconds).\n";
            return 0;
        }

        LocalAuth::AuthServer auth;
        Example::configureServer(auth, options);
        httplib::Server http;
        // Allow time to type the request after AUTH OK and between HTTP lines.
        http.set_keep_alive_timeout(options.timeout);
        http.set_read_timeout(options.timeout);
        http.set_accept_handler([&](socket_t socket) {
            // cpp-httplib owns this socket. Leave all HTTP bytes in its receive queue.
            try {
                Example::Lines wire(socket, Example::Clock::now() + options.timeout, false);
                return Example::authenticate(auth, wire);
            } catch (const std::exception& error) {
                std::cerr << "Handshake failed: " << error.what() << '\n';
                return false;
            }
        });
        http.Get("/", [](const httplib::Request&, httplib::Response& response) {
            response.set_content(R"({"message":"Hello from LocalAuth","authenticated":true})",
                                 "application/json");
        });

        constexpr auto host = "127.0.0.1";
        int port = options.port;
        if (port == 0) {
            port = http.bind_to_any_port(host);
            if (port <= 0) throw std::runtime_error("Cannot bind to loopback");
        } else if (!http.bind_to_port(host, port)) {
            throw std::runtime_error("Cannot bind to loopback port");
        }
        std::cout << "Listening on 127.0.0.1:" << port << std::endl;
        std::cerr << "Handshake timeout from connection and HTTP idle timeout: "
                  << options.timeout.count() << " seconds\n";
        if (!http.listen_after_bind()) throw std::runtime_error("HTTP listener failed");
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "HTTP server: " << error.what() << '\n';
        return 1;
    }
}
