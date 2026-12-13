#include "launcher.h"
#include "LocalAuthProtocol.h"
#include <iostream>

int main(int argc, char** argv) {
    try {
        int command = Example::commandIndex(argc, argv);
        if (command < argc && std::string_view(argv[command]) == "--help") {
            std::cout << "Usage: localauth-accept --allow USER [--allow USER ...]\n"
                         "  [--directory PATH] [--timeout SECONDS] [--] PROGRAM [ARG ...]\n"
                         "Authenticates incoming loopback TCP connections on every port.\n"
                         "Rejects other TCP peers. Requires libc accept or accept4.\n";
            return 0;
        }
        const auto options = Example::parseOptions(command, argv, Example::Program::AcceptWrapper);
        if (command < argc && std::string_view(argv[command]) == "--") ++command;
        if (command == argc) throw std::runtime_error("Specify a server to run");

        LocalAuth::AuthServer check;
        if (!check.setAllowedUsers(options.allowed))
            throw std::runtime_error("Cannot resolve an allowed account");
        std::string allowed;
        for (const auto& user : options.allowed) {
            LocalAuth::Protocol::validateField(user);
            allowed += user + '\n';
        }
        auto directory = std::filesystem::canonical(options.directory.value_or("/tmp"));
        if (!std::filesystem::is_directory(directory))
            throw std::runtime_error("Invalid challenge directory");
        Example::publish("LOCALAUTH_ACCEPT_USERS", allowed);
        Example::publish("LOCALAUTH_ACCEPT_DIRECTORY", directory.string());
        Example::publish("LOCALAUTH_ACCEPT_TIMEOUT", std::to_string(options.timeout.count()));
        Example::launch("liblocalauth-accept.so", argv + command);
    } catch (const std::exception& error) {
        std::cerr << "localauth-accept: " << error.what() << '\n';
        return 1;
    }
}
