#include "launcher.h"
#include "LocalAuthProtocol.h"
#include <iostream>
#include <pwd.h>

int main(int argc, char** argv) {
    try {
        int command = Example::commandIndex(argc, argv);
        if (command < argc && std::string_view(argv[command]) == "--help") {
            std::cout << "Usage: localauth-connect [--port PORT] [--user USER] [--directory PATH]\n"
                         "  [--trusted-server USER] [--timeout SECONDS] [--] PROGRAM [ARG ...]\n"
                         "Authenticates TCP connections to 127.0.0.1 (default port 4242).\n";
            return 0;
        }
        const auto options = Example::parseOptions(command, argv, Example::Program::Wrapper);
        if (command < argc && std::string_view(argv[command]) == "--") ++command;
        if (command == argc) throw std::runtime_error("Specify a program to run");

        auto user = options.user;
        if (user.empty()) {
            auto* account = getpwuid(geteuid());
            if (!account) throw std::runtime_error("Cannot resolve current user");
            user = account->pw_name;
        }
        LocalAuth::Protocol::validateField(user);
        Example::publish("LOCALAUTH_PORT", std::to_string(options.port));
        Example::publish("LOCALAUTH_USER", user);
        Example::publish("LOCALAUTH_SERVER", options.trustedServer);
        Example::publish("LOCALAUTH_TIMEOUT", std::to_string(options.timeout.count()));
        Example::publish("LOCALAUTH_DIRECTORY", std::filesystem::canonical(options.directory.value_or("/tmp")).string());
        Example::launch("liblocalauth-connect.so", argv + command);
    } catch (const std::exception& error) {
        std::cerr << "localauth-connect: " << error.what() << '\n';
        return 1;
    }
}
