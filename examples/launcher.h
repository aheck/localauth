#pragma once
#include "options.h"
#include <cstdlib>

namespace Example {
inline void publish(const char* name, const std::string& value) {
    if (setenv(name, value.c_str(), 1) != 0) socketFailure("setenv");
}

inline int commandIndex(int argc, char** argv) {
    int command = 1;
    while (command < argc && argv[command][0] == '-') {
        const std::string_view flag(argv[command]);
        if (flag == "--" || flag == "--help") break;
        if (++command == argc) throw std::runtime_error("Missing option value");
        ++command;
    }
    return command;
}

[[noreturn]] inline void launch(const char* libraryName, char** command) {
    auto library = std::filesystem::read_symlink("/proc/self/exe").parent_path() / libraryName;
    // The dynamic linker has no escaping for separators in LD_PRELOAD.
    if (library.string().find_first_of(" :\t\n") != std::string::npos ||
        access(library.c_str(), R_OK) != 0)
        throw std::runtime_error("Cannot preload " + library.string());

    std::string preload = library.string();
    if (const char* prior = std::getenv("LD_PRELOAD")) preload += std::string(":") + prior;
    publish("LD_PRELOAD", preload);
    execvp(command[0], command);
    Example::socketFailure("execvp");
}
} // namespace Example
