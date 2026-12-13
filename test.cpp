#include "LocalAuthProtocol.h"
#include <iostream>
#include <stdexcept>
#include <atomic>
#include <thread>
#if !defined(_WIN32)
#include <grp.h>
#include <sys/wait.h>
#endif

namespace {
void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

std::string currentUser() {
#if defined(_WIN32)
    auto sid = LocalAuth::Detail::selfSid();
    check(bool(sid), "Cannot obtain process SID");
    DWORD nameSize = 0, domainSize = 0;
    SID_NAME_USE use{};
    LookupAccountSidW(nullptr, sid->data(), nullptr, &nameSize, nullptr, &domainSize, &use);
    std::wstring name(nameSize, L'\0'), domain(domainSize, L'\0');
    check(LookupAccountSidW(nullptr, sid->data(), name.data(), &nameSize,
                           domain.data(), &domainSize, &use) != 0, "Cannot resolve process SID");
    name.resize(nameSize);
    domain.resize(domainSize);
    auto qualified = domain.empty() ? name : domain + L"\\" + name;
    int n = WideCharToMultiByte(CP_UTF8, 0, qualified.data(), int(qualified.size()),
                                nullptr, 0, nullptr, nullptr);
    check(n > 0, "Cannot encode account name");
    std::string result(n, '\0');
    check(WideCharToMultiByte(CP_UTF8, 0, qualified.data(), int(qualified.size()),
                             result.data(), n, nullptr, nullptr) == n, "Cannot encode account name");
    return result;
#else
    auto* pw = getpwuid(getuid());
    check(pw != nullptr, "Cannot resolve current UID");
    return pw->pw_name;
#endif
}

struct TemporaryDirectory {
    std::filesystem::path path;
    explicit TemporaryDirectory(const std::filesystem::path& base=std::filesystem::temp_directory_path()) {
        LocalAuth::Detail::Bytes32 random{};
        check(LocalAuth::Detail::randomBytes(random), "Random generator failed");
        path = base / ("localauth-test-" + LocalAuth::Detail::hex(random));
        check(std::filesystem::create_directory(path), "Cannot create test directory");
    }
    ~TemporaryDirectory() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

void protocolTests() {
    using namespace LocalAuth;
    TemporaryDirectory directory;
    const auto user = currentUser();
    const auto request = "AUTH " + user;
    AuthServer server;
    AuthClient client;
    server.setChallengeDirectory(directory.path);
    client.setChallengeDirectory(directory.path);
    check(server.setAllowedUsers({user}), "Cannot configure protocol test user");

    auto expectRejected = [](auto& session, std::string_view line) {
        try {
            (void)session.receive(line);
        } catch (const std::logic_error&) {
            check(session.finished(), "Rejected message left session active");
            return;
        }
        check(false, "Unexpected protocol message accepted");
    };
    {
        ServerSession peer(server);
        ClientSession local(client, user);
        check(!peer.finished() && !local.finished() && peer.userName().empty(), "Bad initial state");
        check(std::string_view(peer.greeting()) == "LocalAuth 1.0", "Wrong greeting");
        auto auth = local.receive(peer.greeting());
        check(auth == request, "Wrong request");
        auto challenge = peer.receive(*auth + "\r");
        check(challenge.starts_with("CHALLENGE ") && !peer.finished(), "Missing challenge");
        auto response = local.receive(challenge + "\r");
        check(response && response->starts_with("RESPONSE ") && !local.finished(), "Missing response");
        auto reply = peer.receive(*response);
        check(reply == "AUTH OK" && peer.finished() && peer.authenticated() && peer.userName() == user,
              "Server did not authenticate the verified user");
        check(!local.receive(reply) && local.finished() && local.authenticated(), "Client missed success");
        expectRejected(peer, *response);
        expectRejected(local, "AUTH FAILED");
        check(peer.authenticated() && local.authenticated(), "Completed session changed state");
    }
    {
        ServerSession abandoned(server);
        check(abandoned.receive(request).starts_with("CHALLENGE "), "Missing pending challenge");
        check(!std::filesystem::is_empty(directory.path), "Challenge removed too soon");
    }
    check(std::filesystem::is_empty(directory.path), "Abandoned session leaked challenge");

    for (const auto& bad : {std::string("RESPONSE "), request, std::string("RESPONSE a\0b", 12),
                            std::string(Protocol::maximumLine + 1, 'x')}) {
        ServerSession peer(server);
        (void)peer.receive(request);
        expectRejected(peer, bad);
        check(!peer.authenticated() && std::filesystem::is_empty(directory.path), "Bad response leaked file");
        expectRejected(peer, request);
    }
    {
        ServerSession first(server), second(server);
        ClientSession a(client, user), b(client, user);
        auto makeResponse = [](ClientSession& local, ServerSession& peer) {
            auto auth = local.receive(peer.greeting()).value();
            auto challenge = peer.receive(auth);
            return local.receive(challenge).value();
        };
        auto one = makeResponse(a, first);
        auto two = makeResponse(b, second);
        check(first.receive(two) == "AUTH FAILED" && second.receive(one) == "AUTH FAILED", "Swapped responses accepted");
        check(!first.authenticated() && first.userName().empty(), "Failed server exposed identity");
        check(!a.receive("AUTH FAILED") && a.finished() && !a.authenticated(), "Denied result accepted");
        expectRejected(b, "AUTH OK extra");
        check(!b.authenticated(), "Malformed result accepted");
    }
    check(std::filesystem::is_empty(directory.path), "Failed sessions leaked challenges");
    {
        ClientSession local(client, user);
        expectRejected(local, "LocalAuth 2.0");
        expectRejected(local, "LocalAuth 1.0");
        ClientSession early(client, user);
        (void)early.receive("LocalAuth 1.0");
        expectRejected(early, "AUTH OK");
        check(!early.authenticated(), "Early AUTH OK accepted");
    }
    {
        check(server.setAllowedUsers({}), "Cannot configure denial");
        ServerSession peer(server);
        ClientSession local(client, user);
        auto reply = peer.receive(local.receive(peer.greeting()).value());
        check(reply == "AUTH FAILED" && peer.finished() && !peer.errorString().empty(), "Missing denial");
        check(!local.receive(reply) && local.finished() && !local.authenticated(), "Early denial ignored");
    }
}

void cryptoTests() {
    using namespace LocalAuth;
    {
        std::array<unsigned char, 34> bytes;
        bytes.fill(0xa5);
        Detail::secureErase(bytes.data() + 1, 32);
        check(bytes.front() == 0xa5 && bytes.back() == 0xa5,
              "Secure erase wrote outside the requested range");
        check(std::all_of(bytes.begin() + 1, bytes.end() - 1,
                          [](unsigned char byte) { return byte == 0; }),
              "Secure erase did not clear the requested range");
        Detail::secureErase(bytes.data(), 0);
        check(bytes.front() == 0xa5, "Zero-length secure erase changed data");
    }
    Detail::Bytes32 secret{}, decoded{};
    check(Detail::randomBytes(secret), "Random token generation failed");
    auto file = Detail::encodeToken(secret);
    check(file.back() == '\n' && Detail::decodeHex(
        {reinterpret_cast<const char*>(file.data()), 64}, decoded) &&
        Detail::equal(secret, decoded), "Token encoding failed");
}

void hardeningTests() {
    using namespace LocalAuth;
    TemporaryDirectory directory;
    const auto user=currentUser();
    AuthServer server;AuthClient client;
    server.setChallengeDirectory(directory.path);client.setChallengeDirectory(directory.path);
    auto challenge=server.createChallenge(user);
    check(bool(challenge), "Hardening fixture creation failed");
    auto respond=[&] { return client.createResponse(challenge.filePath()); };
    check(bool(respond()), "Valid ACL rejected");
    check(!client.setTrustedServer(user+std::string("\0invalid",8)), "NUL trusted account accepted");
    check(!respond(), "Invalid trusted account did not fail closed");
    check(client.setTrustedServer(user), "Trusted account rejected");
    check(!server.setAllowedUsers({user,user+std::string("\0invalid",8)}), "NUL allowlist entry accepted");
    check(server.createChallenge(user).error()==AuthError::UserNotAllowed, "Invalid allowlist did not fail closed");
    check(server.createChallenge(user+std::string("\0invalid",8)).error()==AuthError::InvalidUser, "NUL account accepted");
    server.allowAllUsers();
#if defined(_WIN32)
    auto alias=user;
    for(char& c:alias) {
        if(c>='a'&&c<='z')c=char(c-'a'+'A');
        else if(c>='A'&&c<='Z')c=char(c-'A'+'a');
    }
    check(server.setAllowedUsers({alias}), "Cannot resolve Windows account alias");
    auto aliasChallenge=server.createChallenge(user);
    check(bool(aliasChallenge), "Allowlist did not match canonical SID");
    server.cancelChallenge(aliasChallenge.id());
#else
    check(client.setTrustedServer("nobody"), "Cannot resolve alternate owner");
    check(!respond(), "Wrong trusted owner accepted");
    check(client.setTrustedServer(user), "Cannot restore trusted owner");
#endif
    check(!client.createResponse(directory.path/"bad.challenge"), "Malformed filename accepted");
    TemporaryDirectory other;
    client.setChallengeDirectory(other.path);
    check(!respond(), "File outside configured directory accepted");
    client.setChallengeDirectory(directory.path);

    // Creation collisions must preserve the existing file and be distinguishable.
    auto secret=Detail::encodeToken(Detail::Bytes32{});
    auto identity=Detail::identityFor(user);
    check(bool(identity), "Cannot resolve test identity");
    auto collision=Detail::createProtected(challenge.filePath(),secret,*identity);
    check(collision==std::errc::file_exists, "Creation collision not reported");
    check(bool(respond()), "Collision damaged existing challenge");

    auto link=directory.path/"extra-link";
    std::filesystem::create_hard_link(challenge.filePath(),link);
    check(!respond(), "Hard-linked challenge accepted");
    std::filesystem::remove(link);
    for(auto length:{0,32,64,66}) {
        std::filesystem::resize_file(challenge.filePath(),length);
        check(!respond(), "Malformed file length accepted");
    }
    std::filesystem::resize_file(challenge.filePath(),65);
    check(!respond(), "Malformed token accepted");
    std::filesystem::remove(challenge.filePath());
    check(!Detail::createProtected(challenge.filePath(),secret,*identity) && respond(),
          "Cannot restore valid challenge");
#if defined(_WIN32)
    std::array<std::uint8_t,SECURITY_MAX_SID_SIZE> everyone{};
    DWORD sidSize=DWORD(everyone.size());
    check(CreateWellKnownSid(WinWorldSid,nullptr,everyone.data(),&sidSize)!=0, "Cannot create Everyone SID");
    EXPLICIT_ACCESSW entry{};
    entry.grfAccessPermissions=FILE_ALL_ACCESS;entry.grfAccessMode=SET_ACCESS;
    entry.Trustee.TrusteeForm=TRUSTEE_IS_SID;
    entry.Trustee.ptstrName=reinterpret_cast<LPWSTR>(everyone.data());
    PACL broadAcl=nullptr;
    check(SetEntriesInAclW(1,&entry,nullptr,&broadAcl)==ERROR_SUCCESS, "Cannot create broad DACL");
    Detail::ScopeExit freeAcl([&] { LocalFree(broadAcl); });
    check(SetNamedSecurityInfoW(const_cast<wchar_t*>(challenge.filePath().c_str()),SE_FILE_OBJECT,
          DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION,nullptr,nullptr,broadAcl,nullptr)==ERROR_SUCCESS,
          "Cannot set broad DACL");
    check(!respond(), "Everyone DACL accepted");
    // A NULL DACL grants everyone access and must be rejected.
    check(SetNamedSecurityInfoW(const_cast<wchar_t*>(challenge.filePath().c_str()),SE_FILE_OBJECT,
          DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr)==ERROR_SUCCESS,
          "Cannot mutate test DACL");
    check(!respond(), "NULL DACL accepted");
#else
#if defined(__APPLE__)
    acl_t acl=acl_get_file(challenge.filePath().c_str(),ACL_TYPE_EXTENDED);
    check(acl!=nullptr, "Cannot read test ACL");
    Detail::ScopeExit freeAcl([&] { acl_free(acl); });
    acl_entry_t entry{};acl_permset_t perms{};
    check(acl_get_entry(acl,ACL_FIRST_ENTRY,&entry)==0&&acl_get_permset(entry,&perms)==0&&
          acl_add_perm(perms,ACL_WRITE_DATA)==0&&acl_set_permset(entry,perms)==0&&
          acl_set_file(challenge.filePath().c_str(),ACL_TYPE_EXTENDED,acl)==0, "Cannot broaden test ACL");
#else
    auto broadAcl=Detail::linuxAcl(*identity);
    broadAcl[22]=4; // grant owning group read access without changing the ACL mask/mode
    check(setxattr(challenge.filePath().c_str(),"system.posix_acl_access",broadAcl.data(),broadAcl.size(),0)==0,
          "Cannot broaden test ACL");
#endif
    check(!respond(), "Broader ACL with unchanged mode accepted");
    check(chmod(challenge.filePath().c_str(),0644)==0, "Cannot mutate test mode");
    check(!respond(), "World-readable challenge accepted");
    std::filesystem::remove(challenge.filePath());
    auto target=other.path/"target";
    check(!Detail::createProtected(target,secret,*identity), "Cannot create symlink target");
    std::filesystem::create_symlink(target,challenge.filePath());
    check(!respond(), "Symlink challenge accepted");
    std::filesystem::remove(challenge.filePath());
    check(mkfifo(challenge.filePath().c_str(),0600)==0, "Cannot create FIFO fixture");
    check(!respond(), "FIFO challenge accepted");
#endif
    std::filesystem::remove(challenge.filePath());
    std::filesystem::create_directory(challenge.filePath());
    check(!respond(), "Directory challenge accepted");
    std::filesystem::remove(challenge.filePath());
    server.cancelChallenge(challenge.id());
    server.setChallengeDirectory(directory.path/"missing");
    auto failure=server.createChallenge(user);
    check(failure.error()==AuthError::IoError&&bool(failure.systemError()), "Missing-directory diagnostic lost");
#if defined(__linux__)
    auto bytes=Detail::linuxAcl(0x12345678);
    check(bytes[0]==2&&bytes[16]==0x78&&bytes[17]==0x56&&bytes[18]==0x34&&bytes[19]==0x12,
          "Linux ACL is not encoded little-endian");
#endif
}

void lifecycleTests() {
    using namespace LocalAuth;
    TemporaryDirectory directory;
    const auto user=currentUser();
    AuthServer server;AuthClient client;
    server.setChallengeDirectory(directory.path);client.setChallengeDirectory(directory.path);
    server.setChallengeTimeout(std::chrono::seconds(1));
    auto expired=server.createChallenge(user),swept=server.createChallenge(user);
    check(bool(expired)&&bool(swept), "Expiry fixtures failed");
    auto response=client.createResponse(expired.filePath());
    check(bool(response), "Expiry response failed");
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    check(server.verifyResponse(expired.id(),response.token()).error()==AuthError::ChallengeExpired, "Expired response accepted");
    server.clearExpiredChallenges();
    check(!std::filesystem::exists(expired.filePath())&&!std::filesystem::exists(swept.filePath()), "Expired files remain");
    server.setChallengeTimeout(std::chrono::seconds(30));
    std::atomic<int> failures{0};
    {
        std::vector<std::thread> threads;
        Detail::ScopeExit join([&] { for(auto& thread:threads)thread.join(); });
        for(int i=0;i<8;++i)threads.emplace_back([&] {
            try {
                for(int j=0;j<8;++j) {
                    auto c=server.createChallenge(user);
                    if(!c){++failures;continue;}
                    auto r=client.createResponse(c.filePath());
                    if(!r||!server.verifyResponse(c.id(),r.token()))++failures;
                }
            } catch(...) { ++failures; }
        });
    }
    check(failures==0, "Concurrent authentication failed");
    auto c=server.createChallenge(user);
    check(bool(c), "Replay race fixture failed");
    auto r=client.createResponse(c.filePath());
    check(bool(r), "Replay race response failed");
    std::atomic<int> successes{0};
    {
        std::vector<std::thread> threads;
        Detail::ScopeExit join([&] { for(auto& thread:threads)thread.join(); });
        for(int i=0;i<8;++i)threads.emplace_back([&] { if(server.verifyResponse(c.id(),r.token()))++successes; });
    }
    check(successes==1, "Concurrent replay was not consumed exactly once");
    check(std::filesystem::is_empty(directory.path), "Concurrent tests left challenge files");
}

int crossAccountTests() {
#if defined(_WIN32)
    std::cout << "SKIP: cross-account test requires POSIX credential switching\n";
    return 77;
#else
    if(geteuid()!=0) {
        std::cout << "SKIP: run cross-account suite as root to drop child credentials\n";
        return 77;
    }
    using namespace LocalAuth;
    const auto owner=currentUser();
    auto* pw=getpwnam("nobody");
    check(pw&&pw->pw_uid!=0, "Missing unprivileged nobody account");
    const uid_t targetUid=pw->pw_uid;const gid_t targetGid=pw->pw_gid;
    TemporaryDirectory directory(Detail::defaultDirectory());
    check(chmod(directory.path.c_str(),0711)==0, "Cannot enable test directory traversal");
    AuthServer server;server.setChallengeDirectory(directory.path);
    auto allowed=server.createChallenge("nobody"),denied=server.createChallenge(owner),replaced=server.createChallenge("nobody");
    check(bool(allowed)&&bool(denied)&&bool(replaced), "Cross-account fixture creation failed");
    check(chown(replaced.filePath().c_str(),targetUid,targetGid)==0, "Cannot change replacement ownership");
    int pipeFd[2];check(pipe(pipeFd)==0, "Cannot create response pipe");
    Detail::ScopeExit closePipe([&] { close(pipeFd[0]);close(pipeFd[1]); });
    pid_t pid=fork();check(pid>=0, "Cannot fork test client");
    if(pid==0) {
        // Child uses _exit so it cannot delete the parent's challenge files.
        if(setgroups(0,nullptr)||setgid(targetGid)||setuid(targetUid))_exit(10);
        try {
            AuthClient client;client.setChallengeDirectory(directory.path);
            if(client.createResponse(allowed.filePath()))_exit(11);
            if(!client.setTrustedServer(owner))_exit(12);
            auto response=client.createResponse(allowed.filePath());
            if(!response)_exit(13);
            if(client.createResponse(replaced.filePath()))_exit(19);
            if(client.createResponse(denied.filePath()))_exit(14);
            // Verify actual OS denial as well as our client's policy checks.
            int fd=open(denied.filePath().c_str(),O_RDONLY);
            if(fd>=0){close(fd);_exit(15);}
            if(errno!=EACCES)_exit(16);
            if(write(pipeFd[1],response.token().data(),response.token().size())!=64)_exit(17);
            _exit(0);
        } catch(...) { _exit(18); }
    }
    int status=0;pid_t waited;
    do { waited=waitpid(pid,&status,0); } while(waited<0&&errno==EINTR);
    if(waited!=pid||!WIFEXITED(status)||WEXITSTATUS(status)!=0)
        throw std::runtime_error("Cross-account child failed with status "+std::to_string(status));
    std::array<char,64> token{};
    check(read(pipeFd[0],token.data(),token.size())==64, "Missing child response");
    check(bool(server.verifyResponse(allowed.id(),std::string_view(token.data(),token.size()))), "Cross-account authentication failed");
    std::cout << "cross-account: OK\n";
    return 0;
#endif
}

void authenticationTests() {
    using namespace LocalAuth;
    TemporaryDirectory directory;
    const auto user = currentUser();
    AuthServer server;
    AuthClient client;
    server.setChallengeDirectory(directory.path);
    client.setChallengeDirectory(directory.path);
    auto challenge = server.createChallenge(user);
    check(bool(challenge), "Challenge creation failed (check filesystem ACL support)");
    auto response = client.createResponse(challenge.filePath());
    check(bool(response), "Challenge read failed");
    auto result = server.verifyResponse(challenge.id(), response.token());
    check(bool(result) && result.userName() == user, "Authentication failed");
    check(!std::filesystem::exists(challenge.filePath()), "Verified challenge file remains");
    check(server.verifyResponse(challenge.id(), response.token()).error() == AuthError::ChallengeNotFound, "Replay accepted");
    server.setAllowedUsers({});
    check(server.createChallenge(user).error() == AuthError::UserNotAllowed, "Empty allowlist accepted user");
    server.setAllowedUsers({user});
    challenge = server.createChallenge(user);
    check(bool(challenge), "Allowlisted user rejected");
    check(server.verifyResponse(challenge.id(), "invalid").error() == AuthError::InvalidResponse, "Malformed token accepted");
    check(server.verifyResponse(challenge.id(), response.token()).error() == AuthError::ChallengeNotFound, "Invalid attempt did not consume challenge");
    challenge=server.createChallenge(user);
    check(bool(challenge), "Invalid-token fixture failed");
    check(server.verifyResponse(challenge.id(),std::string(64,'0')).error()==AuthError::InvalidResponse, "Wrong token accepted");
    server.setMaximumChallenges(1);
    challenge = server.createChallenge(user);
    check(bool(challenge), "Challenge creation failed");
    check(server.createChallenge(user).error() == AuthError::TooManyChallenges, "Challenge limit ignored");
    server.cancelChallenge(challenge.id());
    check(!std::filesystem::exists(challenge.filePath()), "Canceled challenge file remains");
    check(server.verifyResponse(challenge.id(), response.token()).error() == AuthError::ChallengeNotFound, "Canceled challenge accepted");
    std::filesystem::path pendingPath;
    {
        AuthServer temporary;
        temporary.setChallengeDirectory(directory.path);
        auto pending = temporary.createChallenge(user);
        check(bool(pending), "Challenge creation failed");
        pendingPath = pending.filePath();
    }
    check(!std::filesystem::exists(pendingPath), "Destructor left challenge file behind");
}
}

int main(int argc, char** argv) {
    try {
        const std::string suite = argc > 1 ? argv[1] : "all";
        check(suite == "all" || suite == "crypto" || suite == "authentication" ||
              suite == "protocol" || suite == "hardening" || suite == "lifecycle" || suite == "cross-account", "Unknown test suite");
        if (suite == "cross-account") return crossAccountTests();
        if (suite == "all" || suite == "protocol") protocolTests();
        if (suite == "all" || suite == "crypto") cryptoTests();
        if (suite == "all" || suite == "authentication") authenticationTests();
        if (suite == "all" || suite == "hardening") hardeningTests();
        if (suite == "all" || suite == "lifecycle") lifecycleTests();
        std::cout << suite << ": OK\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << '\n';
        return 1;
    }
}
