#include "companion.h"
#include "companion_protocol.h"
#include "companion_invitation_state.h"

#include <Windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>

#include "../logging/log.h"
#include "../../steam/runtime/runtime.h"
#include "../../steam/runtime/social.h"

namespace dawn::core::multiplayer {
namespace {

SRWLOCK g_lock = SRWLOCK_INIT;
HANDLE g_pipe{INVALID_HANDLE_VALUE};
std::uint64_t g_peer{};
bool g_peerGameRunning{};
std::uint64_t g_lastReceived{};
std::uint32_t g_version{protocol::kVersion};
steam::social::PeerProfile g_profile{};
InvitationIntentState g_invitations{};
InvitationPreflightState g_preflight{};
InvitationPreflightState g_tracePreflight{};
bool g_tracePreflightEnabled{};
bool g_worldProbeEnabled{};
bool g_gameHandoffEnabled{}, g_gamePipeFailed{};
// This event is usable once, after the exact request has been answered positively.
WorldProbeEvent g_handoffCandidate{};
struct WorldChannel {
    WorldProbeToken token{};
    std::uint64_t deadline{}, sent{}, received{};
    bool active{};
    std::size_t head{}, count{};
    std::array<WorldFrame, 16> queue{};
};
WorldChannel g_channel{};
constexpr std::uint64_t kGuestTicketLifetime = 60'000;
std::array<char, 33> g_guestWorldTicket{};
std::uint64_t g_guestWorldDeadline{}, g_hostProbeDeadline{};
WorldProbeToken g_hostProbe{};
WorldProbeEvent g_guestProbe{};
bool g_guestProbeAvailable{};
std::array<char, 33> g_localEpoch{};
std::uint64_t g_pairGeneration{}, g_companionGeneration{};
// These counters survive teardown; stale copied observations cannot revive after slot reuse.
std::uint64_t g_companionGenerationClock{}, g_requestGenerationClock{};

void clear_guest_probe() noexcept {
    g_guestWorldTicket = {};
    g_guestWorldDeadline = 0;
    g_guestProbe = {};
    g_guestProbeAvailable = false;
}

void reset_world_probe() noexcept {
    clear_guest_probe();
    g_hostProbeDeadline = 0;
    g_hostProbe = {};
    g_handoffCandidate = {};
    g_channel = {};
}

void clear_ticketed_invitation() noexcept {
    steam::social::PendingInvitation pending{};
    if (steam::social::pending_invitation(pending) && pending.ticket[0] != '\0') {
        (void)steam::social::revoke_invitation(pending.ticket.data());
    }
}

/** Every operation is cancellable; a stopped launcher cannot block the game indefinitely. */
[[nodiscard]] bool transfer(HANDLE pipe, bool write, void* buffer, DWORD size, DWORD timeout) noexcept {
    const HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (event == nullptr) return false;
    const std::uint64_t deadline = GetTickCount64() + timeout;
    DWORD offset = 0;
    while (offset < size) {
        OVERLAPPED operation{};
        operation.hEvent = event;
        ResetEvent(event);
        DWORD completed = 0;
        auto* bytes = static_cast<unsigned char*>(buffer) + offset;
        BOOL result = write ? WriteFile(pipe, bytes, size - offset, &completed, &operation)
                            : ReadFile(pipe, bytes, size - offset, &completed, &operation);
        if (!result && GetLastError() == ERROR_IO_PENDING) {
            const std::uint64_t now = GetTickCount64();
            if (now < deadline && WaitForSingleObject(event, static_cast<DWORD>(deadline - now)) == WAIT_OBJECT_0) {
                result = GetOverlappedResult(pipe, &operation, &completed, FALSE);
            } else {
                (void)CancelIoEx(pipe, &operation);
                // Cancellation must finish before OVERLAPPED storage goes out of scope.
                (void)GetOverlappedResult(pipe, &operation, &completed, TRUE);
                result = FALSE;
            }
        }
        if (!result || completed == 0 || completed > size - offset) break;
        offset += completed;
    }
    CloseHandle(event);
    return offset == size;
}

[[nodiscard]] bool send_locked(const protocol::Message& message, DWORD timeout = 250) noexcept {
    if (g_pipe == INVALID_HANDLE_VALUE || message.size == 0 || message.size > protocol::kMaximumGameMessage
        || (message.size > protocol::kMaximumMessage && (!g_gameHandoffEnabled || !protocol::game_data(message.view())))) return false;
    std::array<char, protocol::kMaximumGameMessage + 4> frame{};
    for (unsigned index = 0; index < 4; ++index) frame[index] = static_cast<char>((message.size >> (index * 8U)) & 0xFFU);
    std::memcpy(frame.data() + 4, message.bytes.data(), message.size);
    return transfer(g_pipe, true, frame.data(), static_cast<DWORD>(message.size + 4), timeout);
}

[[nodiscard]] bool receive_locked(protocol::Message& message, DWORD timeout) noexcept {
    std::array<unsigned char, 4> header{};
    if (!transfer(g_pipe, false, header.data(), static_cast<DWORD>(header.size()), timeout)) return false;
    std::uint32_t size = 0;
    for (unsigned index = 0; index < 4; ++index) size |= static_cast<std::uint32_t>(header[index]) << (index * 8U);
    if (size == 0 || size > (g_gameHandoffEnabled ? protocol::kMaximumGameMessage : protocol::kMaximumMessage)) return false;
    message = {};
    message.size = size;
    return transfer(g_pipe, false, message.bytes.data(), size, timeout);
}

void close_locked() noexcept {
    if (g_pipe != INVALID_HANDLE_VALUE) CloseHandle(g_pipe);
    g_pipe = INVALID_HANDLE_VALUE;
    g_peer = 0;
    g_peerGameRunning = false;
    g_lastReceived = 0;
    g_version = protocol::kVersion;
    g_profile = {};
    g_invitations = {};
    g_preflight = {};
    g_tracePreflight = {};
    g_tracePreflightEnabled = false;
    g_worldProbeEnabled = false;
    g_gameHandoffEnabled = g_gamePipeFailed = false;
    reset_world_probe();
    g_localEpoch = {};
    g_pairGeneration = g_companionGeneration = 0;
}

[[nodiscard]] bool accepted_sender(void*, std::uint64_t from, std::string_view ticket) noexcept {
    if (!protocol::ticket(ticket)) return false;
    protocol::Message message;
    std::array<char, 48> prefix{};
    const int count = std::snprintf(prefix.data(), prefix.size(), "ACCEPT %llu ",
                                    static_cast<unsigned long long>(from));
    if (count <= 0 || static_cast<std::size_t>(count) >= prefix.size()
        || !protocol::append(message, {prefix.data(), static_cast<std::size_t>(count)})
        || !protocol::append(message, ticket)) return false;
    AcquireSRWLockExclusive(&g_lock);
    const bool sent = g_version >= protocol::kIntentVersion && from == g_peer
        && g_peerGameRunning && g_invitations.ready() && send_locked(message);
    if (sent && g_worldProbeEnabled && ticket != g_guestWorldTicket.data()) {
        g_guestWorldTicket = {};
        std::memcpy(g_guestWorldTicket.data(), ticket.data(), ticket.size());
        g_guestWorldDeadline = GetTickCount64() + kGuestTicketLifetime;
        g_guestProbe = {};
        g_guestProbeAvailable = false;
    }
    ReleaseSRWLockExclusive(&g_lock);
    return sent;
}

[[nodiscard]] bool invite_sender(void*, std::uint64_t target, std::string_view connect) noexcept {
    protocol::Message message;
    std::array<char, 48> prefix{};
    const int count = std::snprintf(prefix.data(), prefix.size(), "INVITE %llu ", static_cast<unsigned long long>(target));
    if (count <= 0 || static_cast<std::size_t>(count) >= prefix.size()
        || !protocol::append(message, {prefix.data(), static_cast<std::size_t>(count)})
        || !protocol::append_hex(message, connect)) return false;
    AcquireSRWLockExclusive(&g_lock);
    const bool sent = target == g_peer && g_peerGameRunning
        && (g_version < protocol::kIntentVersion || g_invitations.ready()) && send_locked(message);
    ReleaseSRWLockExclusive(&g_lock);
    return sent;
}

[[nodiscard]] bool apply_peer(const protocol::Fields& fields, bool welcome) noexcept {
    // WELCOME 1 localId peerId nameHex running; PEER peerId nameHex running.
    const std::size_t offset = welcome ? 3 : 1;
    if (fields.count != (welcome ? (g_version == protocol::kPreflightVersion ? 8U : 6U) : 4U)) return false;
    std::uint64_t peerId = 0;
    if (!protocol::decimal(fields.values[offset], peerId) || !protocol::steam_identity(peerId)) return false;
    steam::social::PeerProfile profile{};
    if (!protocol::decode_text(fields.values[offset + 1], profile.name)
        || profile.name[0] == '\0'
        || (fields.values[offset + 2] != "0" && fields.values[offset + 2] != "1")) return false;
    profile.steamId = peerId;
    profile.gameRunning = fields.values[offset + 2] == "1";
    if (!steam::social::set_peer(profile)) return false;
    g_peer = peerId;
    g_peerGameRunning = profile.gameRunning;
    g_profile = profile;
    if (!profile.gameRunning) {
        g_invitations = {};
        g_preflight = {};
        g_tracePreflight = {};
        reset_world_probe();
        clear_ticketed_invitation();
    }
    return true;
}

/** Only bounded IPC fields are logged. Session nonces and invitation content are never logged. */
void report(const char* result) noexcept {
    std::array<char, 112> line{};
    const int count = std::snprintf(line.data(), line.size(), "ev=multiplayer_companion result=%s", result);
    if (count > 0 && static_cast<std::size_t>(count) < line.size())
        log::write(log::Channel::core, log::Level::info, {line.data(), static_cast<std::size_t>(count)});
}

[[nodiscard]] bool make_nonce(std::array<char, 33>& nonce) noexcept {
    std::array<unsigned char, 16> random{};
    if (BCryptGenRandom(nullptr, random.data(), static_cast<ULONG>(random.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return false;
    constexpr char digits[] = "0123456789ABCDEF";
    for (std::size_t index = 0; index < random.size(); ++index) {
        nonce[index * 2] = digits[random[index] >> 4U];
        nonce[index * 2 + 1] = digits[random[index] & 15U];
    }
    return true;
}

/** Builds the request before either mailbox is changed. */
[[nodiscard]] bool make_preflight_request(std::uint64_t peer, std::string_view ticket,
                                           std::array<char, 33>& nonce,
                                           protocol::Message& request) noexcept {
    if (!protocol::steam_identity(peer) || !protocol::ticket(ticket) || !make_nonce(nonce)) return false;
    std::array<char, 32> peerText{};
    const int count = std::snprintf(peerText.data(), peerText.size(), "%llu", static_cast<unsigned long long>(peer));
    return count > 0 && static_cast<std::size_t>(count) < peerText.size()
        && protocol::append(request, "PREFLIGHT ") && protocol::append(request, nonce.data())
        && protocol::append(request, " ") && protocol::append(request, {peerText.data(), static_cast<std::size_t>(count)})
        && protocol::append(request, " ") && protocol::append(request, ticket);
}

/** Caller holds g_lock. Trace and controller requests retain separate results. */
[[nodiscard]] bool begin_preflight_locked(InvitationPreflightState& state, std::uint64_t peer,
                                          std::string_view ticket, std::string_view nonce,
                                          const protocol::Message& request, DWORD timeout) noexcept {
    if (g_pipe == INVALID_HANDLE_VALUE || g_version != protocol::kPreflightVersion
        || !g_peerGameRunning || peer != g_peer || !g_invitations.ready()
        || g_requestGenerationClock == UINT64_MAX
        || !state.begin(nonce, peer, ticket, g_localEpoch.data(), g_invitations.epoch(),
                        g_pairGeneration, g_companionGeneration, g_requestGenerationClock + 1, GetTickCount64())) return false;
    ++g_requestGenerationClock;
    if (send_locked(request, timeout)) return true;
    state = {};
    return false;
}

/** Caller holds g_lock. The controller and diagnostic mailboxes stay independent. */
[[nodiscard]] bool validate_preflight_locked(InvitationPreflightState& state,
    const InvitationPreflightObservation& observed, std::uint64_t now) noexcept {
    return g_pipe != INVALID_HANDLE_VALUE && g_version == protocol::kPreflightVersion
        && g_peerGameRunning && g_invitations.ready()
        && observed.companionGeneration == g_companionGeneration && observed.pairGeneration == g_pairGeneration
        && observed.localEpoch == g_localEpoch
        && std::string_view(observed.peerEpoch.data(), 32) == g_invitations.epoch()
        && state.validate(now, observed);
}

[[nodiscard]] bool world_number(std::string_view text, std::uint64_t maximum,
                                std::int32_t& output) noexcept {
    std::uint64_t value{};
    if ((text.size() > 1 && text.front() == '0') || !protocol::decimal(text, value)
        || value > maximum) return false;
    output = static_cast<std::int32_t>(value);
    return true;
}

[[nodiscard]] bool world_context_locked() noexcept {
    return g_worldProbeEnabled && g_pipe != INVALID_HANDLE_VALUE && g_peerGameRunning && g_invitations.ready();
}

[[nodiscard]] bool channel_current_locked(const WorldProbeToken& token, std::uint64_t now) noexcept {
    return g_gameHandoffEnabled && !g_gamePipeFailed && world_context_locked()
        && g_channel.token.ticket.front() != '\0' && token == g_channel.token
        && (g_channel.active || now < g_channel.deadline);
}

[[nodiscard]] bool begin_game_message(protocol::Message& message, std::string_view prefix,
                                      const WorldProbeToken& token) noexcept {
    return protocol::append(message, prefix) && protocol::append(message, {token.ticket.data(), 32})
        && protocol::append(message, " ") && protocol::append(message, {token.nonce.data(), 32});
}

// Stop on a partial pipe write: retrying it as a new frame could misalign the stream.
[[nodiscard]] bool send_game_locked(const protocol::Message& message) noexcept {
    if (!g_gamePipeFailed && send_locked(message, 25)) return true;
    g_gamePipeFailed = true;
    return false;
}

void close_channel_locked() noexcept {
    if (g_channel.token.ticket.front() != '\0') {
        protocol::Message message{};
        if (begin_game_message(message, "GAME1_CLOSE ", g_channel.token)) (void)send_game_locked(message);
    }
    g_channel = {};
}

void replace_game_ticket_locked(std::string_view ticket) noexcept {
    if (ticket != g_handoffCandidate.token.ticket.data()) g_handoffCandidate = {};
    if (g_channel.token.ticket.front() && ticket != g_channel.token.ticket.data()) close_channel_locked();
}

[[nodiscard]] bool receive_game_locked(const protocol::Fields& fields, std::uint64_t now) noexcept {
    const auto command = fields.values[0];
    const bool publication = command == "GAME1_P";
    const bool data = publication || command == "GAME1_D";
    if ((!data && command != "GAME1_OPEN" && command != "GAME1_CLOSE")
        || fields.count != (data ? 5U : 3U)
        || !protocol::ticket(fields.values[1]) || !protocol::ticket(fields.values[2])) return false;
    WorldProbeToken token{};
    std::memcpy(token.ticket.data(), fields.values[1].data(), 32);
    std::memcpy(token.nonce.data(), fields.values[2].data(), 32);
    if (command == "GAME1_CLOSE") {
        if (token == g_channel.token) g_channel = {};
        if (token == g_handoffCandidate.token) g_handoffCandidate = {};
        return true;
    }
    if (!channel_current_locked(token, now)) return true; // A late queued frame from an earlier scope.
    if (command == "GAME1_OPEN") { g_channel.active = true; return true; }
    std::uint64_t sequence{};
    if (!g_channel.active || fields.values[3].front() == '0'
        || !protocol::decimal(fields.values[3], sequence) || sequence == 0
        || g_channel.received == UINT64_MAX || sequence != g_channel.received + 1
        || g_channel.count == g_channel.queue.size()) {
        close_channel_locked();
        return true;
    }
    auto& frame = g_channel.queue[(g_channel.head + g_channel.count) % g_channel.queue.size()];
    frame.kind = publication ? WorldFrameKind::publication : WorldFrameKind::datagram;
    if (!protocol::decode_game_payload(fields.values[4], frame.bytes, frame.size)) {
        close_channel_locked();
        return true;
    }
    ++g_channel.count;
    g_channel.received = sequence;
    return true;
}

[[nodiscard]] bool receive_world_locked(const protocol::Fields& fields, std::uint64_t now,
                                        WorldProbeEvent& event) noexcept {
    const bool request = fields.values[0] == "WORLD1_PROBE";
    if (fields.count != (request ? 6U : 3U) || !protocol::ticket(fields.values[1])
        || !protocol::ticket(fields.values[2])) return false;
    WorldProbeEvent candidate{};
    std::memcpy(candidate.token.ticket.data(), fields.values[1].data(), fields.values[1].size());
    std::memcpy(candidate.token.nonce.data(), fields.values[2].data(), fields.values[2].size());
    candidate.generation = g_companionGeneration;
    if (request) {
        if (!protocol::decode_text(fields.values[3], candidate.destination.package)
            || candidate.destination.package[0] == '\0'
            || !world_number(fields.values[4], 32767, candidate.destination.activity)
            || !world_number(fields.values[5], 2147483647, candidate.destination.region)) return false;
        if (!world_context_locked() || now >= g_guestWorldDeadline
            || candidate.token.ticket != g_guestWorldTicket
            || g_guestProbe.kind != WorldProbeKind::none) return true;
        candidate.kind = WorldProbeKind::request;
        candidate.deadline = (std::min)(g_guestWorldDeadline, now + kWorldProbeTimeoutMs);
        g_guestProbe = candidate;
        g_guestProbeAvailable = true;
    } else {
        if (!world_context_locked() || now >= g_hostProbeDeadline || candidate.token != g_hostProbe
            || !g_invitations.current(g_peer, candidate.token.ticket.data(), now)) return true;
        candidate.kind = fields.values[0] == "WORLD1_READY" ? WorldProbeKind::ready : WorldProbeKind::unavailable;
        candidate.deadline = g_hostProbeDeadline;
        g_hostProbeDeadline = 0;
        if (candidate.kind == WorldProbeKind::ready && g_gameHandoffEnabled) g_handoffCandidate = candidate;
    }
    event = candidate;
    return true;
}

void revoke_world_probe_locked(std::string_view ticket) noexcept {
    if (ticket == g_guestWorldTicket.data()) {
        clear_guest_probe();
    }
    if (ticket == g_hostProbe.ticket.data()) g_hostProbeDeadline = 0;
    if (ticket == g_handoffCandidate.token.ticket.data()) g_handoffCandidate = {};
    if (ticket == g_channel.token.ticket.data()) g_channel = {};
}

/** Optional child-process pins use bounded positive decimal fields; empty is not absent. */
[[nodiscard]] bool read_pair_pin(const wchar_t* name, bool& present, std::uint64_t& output) noexcept {
    std::array<wchar_t, 22> text{};
    SetLastError(ERROR_SUCCESS);
    const DWORD size = GetEnvironmentVariableW(name, text.data(), static_cast<DWORD>(text.size()));
    present = size != 0 || GetLastError() != ERROR_ENVVAR_NOT_FOUND;
    output = 0;
    if (!present) return true;
    if (size == 0 || size > 20 || size >= text.size()) return false;
    std::array<char, 20> decimal{};
    for (DWORD index = 0; index < size; ++index) {
        if (text[index] < L'0' || text[index] > L'9') return false;
        decimal[index] = static_cast<char>(text[index]);
    }
    return protocol::decimal({decimal.data(), size}, output) && output != 0;
}

} // namespace

bool initialize() noexcept {
    std::array<wchar_t, 16> mode{};
    const DWORD modeSize = GetEnvironmentVariableW(L"DAWN_SESSION_MODE", mode.data(), static_cast<DWORD>(mode.size()));
    if (modeSize >= mode.size() || (modeSize != 0 && std::wstring_view(mode.data(), modeSize) != L"solo")) {
        report("unsupported_gameplay_mode");
        return false;
    }
    std::array<wchar_t, 4> version{};
    const DWORD versionSize = GetEnvironmentVariableW(L"DAWN_COMPANION_PROTOCOL", version.data(),
                                                       static_cast<DWORD>(version.size()));
    if (versionSize >= version.size()
        || (versionSize != 0 && std::wstring_view(version.data(), versionSize) != L"1"
            && std::wstring_view(version.data(), versionSize) != L"2"
            && std::wstring_view(version.data(), versionSize) != L"3")) return false;
    const std::uint32_t selectedVersion = versionSize == 1
        ? static_cast<std::uint32_t>(version[0] - L'0') : protocol::kVersion;
    bool hasPairGeneration{}, hasPeerId{};
    std::uint64_t expectedPairGeneration{}, expectedPeerId{};
    if (!read_pair_pin(L"DAWN_COMPANION_PAIR_GENERATION", hasPairGeneration, expectedPairGeneration)
        || !read_pair_pin(L"DAWN_COMPANION_PEER_ID", hasPeerId, expectedPeerId)
        || hasPairGeneration != hasPeerId
        || (hasPairGeneration && (selectedVersion != protocol::kPreflightVersion
            || !protocol::steam_identity(expectedPeerId)))) return false;
    std::array<wchar_t, 40> id{}, nonce{};
    std::array<wchar_t, 16> process{};
    const DWORD idSize = GetEnvironmentVariableW(L"DAWN_COMPANION_ID", id.data(), static_cast<DWORD>(id.size()));
    const DWORD nonceSize = GetEnvironmentVariableW(L"DAWN_COMPANION_NONCE", nonce.data(), static_cast<DWORD>(nonce.size()));
    const DWORD processSize = GetEnvironmentVariableW(L"DAWN_COMPANION_PID", process.data(), static_cast<DWORD>(process.size()));
    if (idSize == 0 && nonceSize == 0 && processSize == 0) return !hasPairGeneration;
    if (idSize >= id.size() || nonceSize >= nonce.size() || processSize == 0 || processSize >= process.size()
        || !protocol::identifier({id.data(), idSize}) || !protocol::identifier({nonce.data(), nonceSize})) return false;
    std::array<char, 16> processText{};
    for (DWORD index = 0; index < processSize; ++index) {
        if (process[index] < L'0' || process[index] > L'9') return false;
        processText[index] = static_cast<char>(process[index]);
    }
    std::uint64_t expectedProcess = 0;
    if (!protocol::decimal({processText.data(), processSize}, expectedProcess) || expectedProcess == 0 || expectedProcess > MAXDWORD) return false;
    std::array<wchar_t, 80> path{};
    const int pathSize = _snwprintf_s(path.data(), path.size(), _TRUNCATE, L"\\\\.\\pipe\\MultiDawn-%ls", id.data());
    if (pathSize <= 0 || !WaitNamedPipeW(path.data(), 3000)) return false;
    AcquireSRWLockExclusive(&g_lock);
    if (g_pipe != INVALID_HANDLE_VALUE) { ReleaseSRWLockExclusive(&g_lock); return false; }
    g_pipe = CreateFileW(path.data(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
    ULONG actualProcess = 0;
    bool accepted = g_pipe != INVALID_HANDLE_VALUE && GetNamedPipeServerProcessId(g_pipe, &actualProcess)
                    && actualProcess == expectedProcess;
    g_version = selectedVersion;
    protocol::Message hello;
    const std::string_view versionText = selectedVersion == protocol::kPreflightVersion ? "3"
        : selectedVersion == protocol::kIntentVersion ? "2" : "1";
    accepted = accepted && protocol::append(hello, "HELLO ") && protocol::append(hello, versionText)
        && protocol::append(hello, " ");
    for (DWORD index = 0; accepted && index < nonceSize; ++index) {
        const char value = static_cast<char>(nonce[index]);
        accepted = protocol::append(hello, {&value, 1});
    }
    protocol::Message response;
    protocol::Fields fields;
    accepted = accepted && send_locked(hello, 3000) && receive_locked(response, 3000)
               && protocol::split(response.view(), fields)
               && fields.count == (selectedVersion == protocol::kPreflightVersion ? 8U : 6U)
               && fields.values[0] == "WELCOME"
               && fields.values[1] == versionText;
    std::uint64_t launcherLocal = 0, remote = 0;
    if (accepted) {
        accepted = protocol::decimal(fields.values[2], launcherLocal) && protocol::steam_identity(launcherLocal)
            && protocol::decimal(fields.values[3], remote) && protocol::steam_identity(remote)
            && remote != launcherLocal;
    }
    if (accepted && selectedVersion == protocol::kPreflightVersion) {
        accepted = remote != steam::kLocalSteamId && remote != steam::kEmbeddedHostSteamId
            && protocol::ticket(fields.values[6])
            && protocol::decimal(fields.values[7], g_pairGeneration) && g_pairGeneration != 0;
        if (accepted) std::memcpy(g_localEpoch.data(), fields.values[6].data(), fields.values[6].size());
    }
    // A child started for an earlier pair must not publish identities after reconnect.
    if (accepted && hasPairGeneration)
        accepted = g_pairGeneration == expectedPairGeneration && remote == expectedPeerId;
    if (accepted) {
        accepted = g_companionGenerationClock != UINT64_MAX;
        if (accepted) g_companionGeneration = ++g_companionGenerationClock;
    }
    if (accepted) {
        // The game's loopback lobby and initial player row still use its solo identity.
        // The launcher retains its own routing identity for invites and presence.
        const auto engineLocal = selectedVersion == protocol::kPreflightVersion ? steam::kLocalSteamId : launcherLocal;
        accepted = steam::social::set_local_identity(engineLocal, steam::social::local_persona_name()) && apply_peer(fields, true);
    }
    if (accepted) {
        g_lastReceived = GetTickCount64();
        std::array<wchar_t, 4> trace{};
        g_tracePreflightEnabled = selectedVersion == protocol::kPreflightVersion
            && GetEnvironmentVariableW(L"DAWN_ACTIVITY_BINDING_TRACE", trace.data(), static_cast<DWORD>(trace.size())) == 1
            && trace[0] == L'1';
        const bool worldRequested = selectedVersion == protocol::kPreflightVersion
            && GetEnvironmentVariableW(L"DAWN_COMPANION_WORLD_PROBE", trace.data(), static_cast<DWORD>(trace.size())) == 1
            && trace[0] == L'1';
        if (worldRequested) {
            protocol::Message capability{};
            g_worldProbeEnabled = protocol::append(capability, "WORLD1_CAP") && send_locked(capability);
            const bool gameRequested = g_worldProbeEnabled
                && GetEnvironmentVariableW(L"DAWN_COMPANION_GAME_HANDOFF", trace.data(), static_cast<DWORD>(trace.size())) == 1
                && trace[0] == L'1';
            if (gameRequested) {
                protocol::Message gameCapability{};
                g_gameHandoffEnabled = protocol::append(gameCapability, "GAME1_CAP") && send_locked(gameCapability);
            }
        }
    }
    else close_locked();
    ReleaseSRWLockExclusive(&g_lock);
    if (accepted) {
        steam::social::set_invite_sender(&invite_sender, nullptr);
        steam::social::set_invite_accepted_sender(selectedVersion >= protocol::kIntentVersion ? &accepted_sender : nullptr, nullptr);
    }
    else { steam::social::reset(); report("handshake_failed"); }
    if (accepted) report("authenticated");
    return accepted;
}

void service(std::uint64_t now, InvitationPreflightObservation* traced, WorldProbeEvent* world) noexcept {
    if (traced != nullptr) *traced = {};
    if (world != nullptr) *world = {};
    if (!TryAcquireSRWLockExclusive(&g_lock)) return;
    bool failed = g_gamePipeFailed;
    std::array<char, 33> traceTicket{};
    WorldProbeEvent worldEvent{};
    // Under a burst, leave the next frame in the pipe until the game callback
    // drains the bounded queue. The launcher then applies TCP backpressure.
    const unsigned frameBudget = g_gameHandoffEnabled ? 32U : 8U;
    for (unsigned budget = 0; !failed && g_pipe != INVALID_HANDLE_VALUE && budget < frameBudget; ++budget) {
        if (g_channel.count == g_channel.queue.size()) break;
        std::array<unsigned char, 4> peek{};
        DWORD copied = 0, available = 0;
        if (!PeekNamedPipe(g_pipe, peek.data(), static_cast<DWORD>(peek.size()), &copied, &available, nullptr)) { failed = true; break; }
        if (copied < 4) break;
        std::uint32_t size = 0;
        for (unsigned index = 0; index < 4; ++index) size |= static_cast<std::uint32_t>(peek[index]) << (index * 8U);
        if (size == 0 || size > (g_gameHandoffEnabled ? protocol::kMaximumGameMessage : protocol::kMaximumMessage)) { failed = true; break; }
        if (available < size + 4) break;
        protocol::Message message;
        protocol::Fields fields;
        if (!receive_locked(message, 50) || !protocol::split(message.view(), fields)) { failed = true; break; }
        g_lastReceived = now;
        if (fields.values[0] == "PING" && fields.count == 1) continue;
        if (fields.values[0] == "PEER") {
            std::uint64_t identity = 0;
            if (fields.count != 4 || !protocol::decimal(fields.values[1], identity) || identity != g_peer || !apply_peer(fields, false)) { failed = true; break; }
            continue;
        }
        if (g_version >= protocol::kIntentVersion && fields.values[0] == "RUNTIME") {
            std::uint64_t peer{}, version{};
            bool changed = false;
            if (fields.count != 4 || !protocol::decimal(fields.values[1], peer) || peer != g_peer
                || !protocol::decimal(fields.values[3], version)
                || version > (g_version == protocol::kPreflightVersion ? 3U : 2U)
                || !g_invitations.runtime(fields.values[2], version > 2 ? 2 : version, changed)) { failed = true; break; }
            if (changed) { clear_ticketed_invitation(); g_preflight = {}; g_tracePreflight = {}; reset_world_probe(); worldEvent = {}; }
            g_peerGameRunning = version != 0;
            g_profile.gameRunning = g_peerGameRunning;
            if (!steam::social::set_peer(g_profile)) { failed = true; break; }
            continue;
        }
        if (g_version >= protocol::kIntentVersion && fields.values[0] == "INVITEFROM2") {
            std::uint64_t sender{};
            std::array<char, steam::social::kConnectCapacity> connect{};
            if (fields.count != 4 || !g_peerGameRunning || !g_invitations.ready()
                || !protocol::decimal(fields.values[1], sender) || sender != g_peer
                || !protocol::ticket(fields.values[2]) || !protocol::decode_text(fields.values[3], connect)
                || !steam::social::receive_invitation(sender, connect.data(), fields.values[2])) { failed = true; break; }
            g_preflight.replace(fields.values[2]);
            g_tracePreflight.replace(fields.values[2]);
            if (fields.values[2] != g_guestWorldTicket.data()) clear_guest_probe();
            replace_game_ticket_locked(fields.values[2]);
            continue;
        }
        if (g_version >= protocol::kIntentVersion && fields.values[0] == "ACCEPTED") {
            std::uint64_t peer{}, ttl{};
            bool fresh = false;
            if (fields.count != 4 || !g_peerGameRunning || !protocol::decimal(fields.values[1], peer)
                || peer != g_peer || !protocol::decimal(fields.values[3], ttl)
                || !g_invitations.accepted(peer, fields.values[2], ttl, now, &fresh)) { failed = true; break; }
            g_preflight.replace(fields.values[2]);
            g_tracePreflight.replace(fields.values[2]);
            replace_game_ticket_locked(fields.values[2]);
            if (g_tracePreflightEnabled && fresh) {
                std::memcpy(traceTicket.data(), fields.values[2].data(), fields.values[2].size());
            }
            continue;
        }
        if (g_version >= protocol::kIntentVersion && fields.values[0] == "REVOKED") {
            if (fields.count != 2 || !protocol::ticket(fields.values[1])) { failed = true; break; }
            g_invitations.revoke(fields.values[1]);
            g_preflight.revoke(fields.values[1]);
            g_tracePreflight.revoke(fields.values[1]);
            revoke_world_probe_locked(fields.values[1]);
            if (fields.values[1] == worldEvent.token.ticket.data()) worldEvent = {};
            (void)steam::social::revoke_invitation(fields.values[1]);
            continue;
        }
        if (g_version == protocol::kPreflightVersion
            && (fields.values[0] == "PREFLIGHT_OK" || fields.values[0] == "PREFLIGHT_NO")) {
            if (!g_preflight.response(fields, now)
                || (g_tracePreflightEnabled && !g_tracePreflight.response(fields, now))) { failed = true; break; }
            continue;
        }
        if (g_worldProbeEnabled && (fields.values[0] == "WORLD1_PROBE"
            || fields.values[0] == "WORLD1_READY" || fields.values[0] == "WORLD1_NO")) {
            if (!receive_world_locked(fields, now, worldEvent)) { failed = true; break; }
            continue;
        }
        if (g_gameHandoffEnabled && fields.values[0].starts_with("GAME1_")) {
            if (!receive_game_locked(fields, now)) { failed = true; break; }
            continue;
        }
        if (g_version == protocol::kVersion && fields.values[0] == "INVITEFROM" && fields.count == 3) {
            std::uint64_t sender = 0;
            std::array<char, steam::social::kConnectCapacity> connect{};
            if (!g_peerGameRunning || !protocol::decimal(fields.values[1], sender) || sender != g_peer
                || !protocol::decode_text(fields.values[2], connect)
                || !steam::social::receive_invitation(sender, connect.data())) { failed = true; break; }
            continue;
        }
        failed = true;
        break;
    }
    g_invitations.expire(now);
    g_preflight.expire(now);
    g_tracePreflight.expire(now);
    if (g_handoffCandidate.deadline && now >= g_handoffCandidate.deadline) g_handoffCandidate = {};
    if (g_channel.deadline && !g_channel.active && now >= g_channel.deadline) close_channel_locked();
    if (g_gamePipeFailed) failed = true;
    if (g_pipe != INVALID_HANDLE_VALUE && now > g_lastReceived && now - g_lastReceived > 15000) failed = true;
    InvitationPreflightObservation traceObservation{};
    const bool traceVerified = !failed && g_tracePreflightEnabled
        && g_tracePreflight.take(now, traceObservation)
        && g_invitations.current(g_peer, traceObservation.ticket.data(), now);
    bool traceSent = false;
    if (!failed && g_tracePreflightEnabled && traceTicket[0] != '\0'
        && g_invitations.current(g_peer, traceTicket.data(), GetTickCount64())) {
        std::array<char, 33> nonce{};
        protocol::Message request;
        traceSent = make_preflight_request(g_peer, traceTicket.data(), nonce, request)
            && begin_preflight_locked(g_tracePreflight, g_peer, traceTicket.data(), nonce.data(), request, 50);
    }
    if (failed) close_locked();
    if (!failed && world != nullptr && world_context_locked() && now < worldEvent.deadline) *world = worldEvent;
    ReleaseSRWLockExclusive(&g_lock);
    if (traceSent) log::write(log::Channel::core, log::Level::info,
                             "ev=multiplayer_companion stage=invitation_preflight result=request_sent");
    if (traceVerified) {
        if (traced != nullptr) *traced = traceObservation;
        log::write(log::Channel::core, log::Level::info,
                   "ev=multiplayer_companion stage=invitation_preflight result=accepted_ticket_verified");
    }
    if (failed) {
        steam::social::set_invite_sender(nullptr, nullptr);
        steam::social::set_invite_accepted_sender(nullptr, nullptr);
        steam::social::clear_peer(); report("disconnected");
    }
}

void shutdown() noexcept {
    steam::social::set_invite_sender(nullptr, nullptr);
    steam::social::set_invite_accepted_sender(nullptr, nullptr);
    AcquireSRWLockExclusive(&g_lock);
    close_locked();
    ReleaseSRWLockExclusive(&g_lock);
    steam::social::reset();
}

bool connected() noexcept {
    AcquireSRWLockShared(&g_lock);
    const bool result = g_pipe != INVALID_HANDLE_VALUE;
    ReleaseSRWLockShared(&g_lock);
    return result;
}

bool take_accepted_invitation(AcceptedInvitationIntent& output) noexcept {
    AcquireSRWLockExclusive(&g_lock);
    const bool found = g_pipe != INVALID_HANDLE_VALUE && g_invitations.take(GetTickCount64(), output);
    if (!found) output = {};
    ReleaseSRWLockExclusive(&g_lock);
    return found;
}

bool invitation_intents_ready() noexcept {
    AcquireSRWLockShared(&g_lock);
    const bool ready = g_pipe != INVALID_HANDLE_VALUE && g_version >= protocol::kIntentVersion
        && g_peerGameRunning && g_invitations.ready();
    ReleaseSRWLockShared(&g_lock);
    return ready;
}

bool request_invitation_preflight(std::uint64_t peer, std::string_view ticket) noexcept {
    std::array<char, 33> nonce{};
    protocol::Message request;
    if (!make_preflight_request(peer, ticket, nonce, request)) return false;
    AcquireSRWLockExclusive(&g_lock);
    const bool started = begin_preflight_locked(g_preflight, peer, ticket, nonce.data(), request, 250);
    ReleaseSRWLockExclusive(&g_lock);
    return started;
}

bool take_invitation_preflight(InvitationPreflightObservation& output) noexcept {
    AcquireSRWLockExclusive(&g_lock);
    const bool found = g_pipe != INVALID_HANDLE_VALUE && g_version == protocol::kPreflightVersion
        && g_peerGameRunning && g_invitations.ready() && g_preflight.take(GetTickCount64(), output);
    if (!found) output = {};
    ReleaseSRWLockExclusive(&g_lock);
    return found;
}

bool validate_invitation_preflight(const InvitationPreflightObservation& observed) noexcept {
    AcquireSRWLockExclusive(&g_lock);
    const bool valid = validate_preflight_locked(g_preflight, observed, GetTickCount64());
    ReleaseSRWLockExclusive(&g_lock);
    return valid;
}

bool validate_traced_invitation_preflight(const InvitationPreflightObservation& observed) noexcept {
    AcquireSRWLockExclusive(&g_lock);
    const auto now = GetTickCount64();
    const bool valid = g_tracePreflightEnabled
        && g_invitations.current(g_peer, std::string_view(observed.ticket.data(), 32), now)
        && validate_preflight_locked(g_tracePreflight, observed, now);
    ReleaseSRWLockExclusive(&g_lock);
    return valid;
}

bool request_world_probe(const InvitationPreflightObservation& invitation,
                         const WorldDestination& destination, WorldProbeToken& output) noexcept {
    output = {};
    const auto end = std::find(destination.package.begin(), destination.package.end(), '\0');
    if (end == destination.package.begin() || end == destination.package.end()
        || destination.activity < 0 || destination.activity > 32767 || destination.region < 0
        || !protocol::ticket({invitation.ticket.data(), 32}) || invitation.ticket.back() != '\0') return false;
    WorldProbeToken request{};
    request.ticket = invitation.ticket;
    if (!make_nonce(request.nonce)) return false;
    protocol::Message message{};
    std::array<char, 32> indexes{};
    const int count = std::snprintf(indexes.data(), indexes.size(), " %d %d",
                                    destination.activity, destination.region);
    const auto length = static_cast<std::size_t>(end - destination.package.begin());
    if (count <= 0 || static_cast<std::size_t>(count) >= indexes.size()
        || !protocol::append(message, "WORLD1_PROBE ") || !protocol::append(message, request.ticket.data())
        || !protocol::append(message, " ") || !protocol::append(message, request.nonce.data())
        || !protocol::append(message, " ") || !protocol::append_hex(message, {destination.package.data(), length})
        || !protocol::append(message, {indexes.data(), static_cast<std::size_t>(count)})) return false;
    AcquireSRWLockExclusive(&g_lock);
    const auto now = GetTickCount64();
    const bool current = world_context_locked()
        && g_invitations.current(g_peer, request.ticket.data(), now)
        && (validate_preflight_locked(g_tracePreflight, invitation, now)
            || validate_preflight_locked(g_preflight, invitation, now));
    // One challenge is issued for this accepted ticket. A new acceptance may replace it.
    const bool sent = current && request.ticket != g_hostProbe.ticket && send_locked(message, 50);
    if (sent) {
        g_hostProbe = request;
        g_hostProbeDeadline = (std::min)(invitation.deadline, now + kWorldProbeTimeoutMs);
        output = request;
    }
    ReleaseSRWLockExclusive(&g_lock);
    return sent;
}

bool respond_world_probe(const WorldProbeEvent& request, bool ready) noexcept {
    protocol::Message message{};
    if (request.kind != WorldProbeKind::request || request.token.ticket.back() != '\0'
        || request.token.nonce.back() != '\0'
        || !protocol::ticket({request.token.ticket.data(), 32}) || !protocol::ticket({request.token.nonce.data(), 32})
        || !protocol::append(message, ready ? "WORLD1_READY " : "WORLD1_NO ")
        || !protocol::append(message, request.token.ticket.data()) || !protocol::append(message, " ")
        || !protocol::append(message, request.token.nonce.data())) return false;
    AcquireSRWLockExclusive(&g_lock);
    const auto now = GetTickCount64();
    const bool current = world_context_locked() && g_guestProbeAvailable && request == g_guestProbe
        && request.generation == g_companionGeneration && now < request.deadline && now < g_guestWorldDeadline
        && request.token.ticket == g_guestWorldTicket;
    if (current) g_guestProbeAvailable = false;
    const bool sent = current && send_locked(message, 50);
    if (sent && ready && g_gameHandoffEnabled) g_handoffCandidate = request;
    ReleaseSRWLockExclusive(&g_lock);
    return sent;
}

bool open_world_handoff(const WorldProbeEvent& event) noexcept {
    AcquireSRWLockExclusive(&g_lock);
    const auto now = GetTickCount64();
    const bool valid = g_gameHandoffEnabled && !g_gamePipeFailed && world_context_locked()
        && event == g_handoffCandidate && event.generation == g_companionGeneration && now < event.deadline
        && ((event.kind == WorldProbeKind::ready && g_invitations.current(g_peer, event.token.ticket.data(), now))
            || (event.kind == WorldProbeKind::request && event.token.ticket == g_guestWorldTicket && now < g_guestWorldDeadline));
    bool opened = false;
    if (valid) {
        g_handoffCandidate = {};
        close_channel_locked();
        protocol::Message message{};
        if (begin_game_message(message, "GAME1_OPEN ", event.token) && send_game_locked(message)) {
            g_channel.token = event.token;
            g_channel.deadline = now + 10'000;
            opened = true;
        }
    }
    ReleaseSRWLockExclusive(&g_lock);
    return opened;
}

bool world_handoff_current(const WorldProbeToken& token) noexcept {
    AcquireSRWLockShared(&g_lock);
    const bool current = channel_current_locked(token, GetTickCount64());
    ReleaseSRWLockShared(&g_lock);
    return current;
}

bool send_world_frame(const WorldProbeToken& token, WorldFrameKind kind,
                      std::span<const std::uint8_t> bytes) noexcept {
    if (bytes.empty() || bytes.size() > kWorldFrameMaxBytes
        || (kind != WorldFrameKind::publication && kind != WorldFrameKind::datagram)) return false;
    AcquireSRWLockExclusive(&g_lock);
    bool sent = false;
    if (channel_current_locked(token, GetTickCount64()) && g_channel.active && g_channel.sent != UINT64_MAX) {
        protocol::Message message{};
        std::array<char, 24> sequence{};
        const auto next = g_channel.sent + 1;
        const int size = std::snprintf(sequence.data(), sequence.size(), " %llu ", static_cast<unsigned long long>(next));
        if (size > 0 && static_cast<std::size_t>(size) < sequence.size()
            && begin_game_message(message, kind == WorldFrameKind::publication ? "GAME1_P " : "GAME1_D ", token)
            && protocol::append(message, {sequence.data(), static_cast<std::size_t>(size)})
            && protocol::append_game_payload(message, bytes) && send_game_locked(message)) {
            g_channel.sent = next;
            sent = true;
        }
    }
    ReleaseSRWLockExclusive(&g_lock);
    return sent;
}

bool take_world_frame(const WorldProbeToken& token, WorldFrame& frame) noexcept {
    AcquireSRWLockExclusive(&g_lock);
    const bool found = channel_current_locked(token, GetTickCount64()) && g_channel.active && g_channel.count;
    if (found) {
        frame = g_channel.queue[g_channel.head];
        g_channel.head = (g_channel.head + 1) % g_channel.queue.size();
        --g_channel.count;
    } else frame = {};
    ReleaseSRWLockExclusive(&g_lock);
    return found;
}

void close_world_handoff(const WorldProbeToken& token) noexcept {
    AcquireSRWLockExclusive(&g_lock);
    if (token == g_handoffCandidate.token) g_handoffCandidate = {};
    if (token == g_channel.token) close_channel_locked();
    ReleaseSRWLockExclusive(&g_lock);
}

} // namespace dawn::core::multiplayer
