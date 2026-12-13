#include "options.h"
#include "LocalAuthProtocol.h"
#include <cstdlib>
#include <iostream>
#include <pwd.h>

namespace {
void publish(const char* name, const std::string& value) {
    if (setenv(name, value.c_str(), 1) != 0) Example::socketFailure("setenv");
}
}

int main(int argc, char** argv) {
    try {
        int command = 1;
        while (command < argc && argv[command][0] == '-') {
            const std::string_view flag(argv[command]);
            if (flag == "--" || flag == "--help") break;
            if (++command == argc) throw std::runtime_error("Missing option value");
            ++command;
        }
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
        auto library = std::filesystem::read_symlink("/proc/self/exe").parent_path() /
                       "liblocalauth-connect.so";
        // The dynamic linker has no escaping for separators in LD_PRELOAD.
        if (library.string().find_first_of(" :\t\n") != std::string::npos ||
            access(library.c_str(), R_OK) != 0)
            throw std::runtime_error("Cannot preload " + library.string());

        publish("LOCALAUTH_PORT", std::to_string(options.port));
        publish("LOCALAUTH_USER", user);
        publish("LOCALAUTH_SERVER", options.trustedServer);
        publish("LOCALAUTH_TIMEOUT", std::to_string(options.timeout.count()));
        publish("LOCALAUTH_DIRECTORY", std::filesystem::canonical(options.directory.value_or("/tmp")).string());
        std::string preload = library.string();
        if (const char* prior = std::getenv("LD_PRELOAD")) preload += std::string(":") + prior;
        publish("LD_PRELOAD", preload);
        execvp(argv[command], argv + command);
        Example::socketFailure("execvp");
    } catch (const std::exception& error) {
        std::cerr << "localauth-connect: " << error.what() << '\n';
        return 1;
    }
}
