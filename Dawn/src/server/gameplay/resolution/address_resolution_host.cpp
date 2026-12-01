#include "address_resolution_host.h"

#include <Windows.h>

#include <algorithm>
#include <array>
#include <limits>

#include "../../../core/settings/settings.h"
#include "../../../middleware/bap/address_resolution.h"
#include "../../../middleware/crypto/legacy_des_cbc.h"
#include "../../../middleware/crypto/random_bytes.h"
#include "../../../middleware/encoding/byte_order.h"
#include "../../../middleware/gameplay/descriptor/join_descriptor.h"
#include "../../../middleware/gameplay/routed_datagram.h"
#include "../gameplay_log.h"
#include "replay_window.h"

namespace dawn::server::gameplay::resolution {
namespace {
namespace codec = middleware::bap::address_resolution;
namespace packet = middleware::gameplay::routed_datagram;
namespace random = middleware::crypto::random;
namespace encoding = middleware::encoding;

constexpr std::size_t kCapacity = 16;
// Use the context store's fixed capacity; registration itself creates no crypto context.
constexpr std::size_t kPeerAddressCapacity = kCapacity;
constexpr std::uint64_t kUnboundReplacementAgeMs = 30'000;

struct PeerAddress {
    PeerAddressHandle handle{};
    codec::NetAddr address{};
};

struct Context {
    state::activity::AuthenticationKey owner{};
    packet::DirectionKeys inbound{}, outbound{};
    codec::NetAddr requested{};
    state::gameplay::Endpoint peer{};
    ReplayWindow replay{};
    std::uint64_t nextSend{}, heard{}, createdAt{}, generation{};
    std::uint32_t tag{};
    bool occupied{}, bound{}, sendExhausted{};
    RoutePurpose purpose{RoutePurpose::control};
    PeerAddressHandle peerAddress{};
};

SRWLOCK g_lock = SRWLOCK_INIT;
std::array<Context, kCapacity> g_contexts{};
std::array<PeerAddress, kPeerAddressCapacity> g_peerAddresses{};
Statistics g_statistics{};
std::uint64_t g_heardClock{};
// Neither reset nor owner release can make an old handle identify a new context.
std::uint64_t g_routeGeneration{};
std::uint64_t g_peerAddressGeneration{};

class Lock final {
public:
    Lock() noexcept { AcquireSRWLockExclusive(&g_lock); }
    ~Lock() noexcept { ReleaseSRWLockExclusive(&g_lock); }
    Lock(const Lock&) = delete;
    Lock& operator=(const Lock&) = delete;
};

class Wipe final {
public:
    Wipe(void* bytes, std::size_t size) noexcept : bytes_(bytes), size_(size) {}
    ~Wipe() noexcept { SecureZeroMemory(bytes_, size_); }
    Wipe(const Wipe&) = delete;
    Wipe& operator=(const Wipe&) = delete;
private:
    void* bytes_;
    std::size_t size_;
};

[[nodiscard]] bool same_endpoint(const state::gameplay::Endpoint& a,
                                 const state::gameplay::Endpoint& b) noexcept {
    return a.address == b.address && a.port == b.port;
}

[[nodiscard]] std::uint32_t ipv4(const std::array<unsigned char, 4>& bytes) noexcept {
    std::uint32_t result = 0;
    for (const auto byte : bytes) { result = (result << 8U) | byte; }
    return result;
}

[[nodiscard]] bool embedded_settings(codec::NetAddr& control) noexcept {
    const auto& settings = core::settings::get().server.gameplay;
    if (settings.topology != core::settings::server::gameplay::Topology::embedded
        || settings.port == 0 || ipv4(settings.advertisedAddress) == 0
        || ipv4(settings.transportAddress) == 0) { return false; }
    middleware::gameplay::descriptor::write_net_addr(ipv4(settings.advertisedAddress), settings.port, control);
    return true;
}

[[nodiscard]] bool same_address_body(const codec::NetAddr& a, const codec::NetAddr& b) noexcept {
    return std::equal(a.begin(), a.begin() + 41, b.begin());
}

/** Validate only the recovered direct-method body, preserving the opaque tail verbatim. */
[[nodiscard]] bool canonical_peer_address(std::span<const std::byte> input, codec::NetAddr& output) noexcept {
    if (input.size() != output.size() || input.back() != std::byte{0}) { return false; }
    const auto address = encoding::read_u32_be(std::span<const std::byte, 4>(input.data(), 4));
    const auto firstOctet = address >> 24U;
    const auto port = static_cast<std::uint16_t>(std::to_integer<unsigned>(input[4])
        | (std::to_integer<unsigned>(input[5]) << 8U));
    if (firstOctet == 0 || firstOctet >= 224 || port == 0 || (port & 1U) != 0) { return false; }
    codec::NetAddr canonical{};
    middleware::gameplay::descriptor::write_net_addr(address, port, canonical);
    if (!std::equal(canonical.begin(), canonical.begin() + 41, input.begin())) { return false; }
    std::copy(input.begin(), input.end(), output.begin());
    return true;
}

[[nodiscard]] const PeerAddress* registered_address(PeerAddressHandle handle) noexcept {
    if (!static_cast<bool>(handle)) { return nullptr; }
    for (const auto& entry : g_peerAddresses) {
        if (entry.handle == handle) { return &entry; }
    }
    return nullptr;
}

[[nodiscard]] const PeerAddress* registered_address(const codec::NetAddr& address) noexcept {
    for (const auto& entry : g_peerAddresses) {
        if (static_cast<bool>(entry.handle) && entry.address == address) {
            return &entry;
        }
    }
    return nullptr;
}

[[nodiscard]] std::uint64_t counter(const packet::Iv& bytes) noexcept {
    std::uint64_t result = 0;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        result |= std::to_integer<std::uint64_t>(bytes[i]) << (i * 8U);
    }
    return result;
}

[[nodiscard]] packet::Iv counter_bytes(std::uint64_t value) noexcept {
    packet::Iv result{};
    for (std::size_t i = 0; i < result.size(); ++i) {
        result[i] = static_cast<std::byte>((value >> (i * 8U)) & 0xFFU);
    }
    return result;
}

[[nodiscard]] bool generate_cipher(std::array<std::byte, 8>& key) noexcept {
    std::array<std::byte, 8> zero{}, encrypted{};
    const Wipe clear(encrypted.data(), encrypted.size());
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        if (!random::fill(key)) { return false; }
        if (middleware::crypto::legacy_des::encrypt(key, zero, zero, encrypted)) { return true; }
    }
    return false;
}

[[nodiscard]] Context* by_tag(std::uint32_t tag) noexcept {
    for (auto& context : g_contexts) {
        if (context.occupied && context.tag == tag) { return &context; }
    }
    return nullptr;
}

[[nodiscard]] bool bound_source(const state::gameplay::Endpoint& source) noexcept {
    for (const auto& context : g_contexts) {
        if (context.occupied && context.bound && same_endpoint(context.peer, source)) { return true; }
    }
    return false;
}

[[nodiscard]] Context* selected_for_endpoint(const state::gameplay::Endpoint& endpoint) noexcept {
    Context* selected = nullptr;
    for (auto& context : g_contexts) {
        if (context.occupied && context.bound && context.purpose == RoutePurpose::control
            && same_endpoint(context.peer, endpoint)
            && (selected == nullptr || context.heard > selected->heard)) { selected = &context; }
    }
    return selected;
}

[[nodiscard]] Context* selected_for_owner(state::activity::AuthenticationKey owner) noexcept {
    Context* selected = nullptr;
    for (auto& context : g_contexts) {
        if (context.occupied && context.bound && context.purpose == RoutePurpose::control && context.owner == owner
            && (selected == nullptr || context.heard > selected->heard)) { selected = &context; }
    }
    return selected != nullptr && selected_for_endpoint(selected->peer) == selected ? selected : nullptr;
}

/** Exact live context lookup. Selection recency belongs only to the legacy endpoint API. */
[[nodiscard]] Context* by_authenticated_route(const AuthenticatedRoute& route) noexcept {
    if (!static_cast<bool>(route.handle) || route.source.address == 0 || route.source.port == 0) {
        return nullptr;
    }
    for (auto& context : g_contexts) {
        if (context.occupied && context.bound && context.owner == route.handle.owner
            && context.generation == route.handle.generation && same_endpoint(context.peer, route.source)
            && context.purpose == route.purpose && context.peerAddress == route.peerAddress
            && (context.purpose == RoutePurpose::control || registered_address(context.peerAddress) != nullptr)) {
            return &context;
        }
    }
    return nullptr;
}

/** Caller holds g_lock. Every valid seal attempt consumes this context's IV exactly once. */
[[nodiscard]] PacketResult seal_locked(Context& context,
                                        std::span<const std::byte> plaintext,
                                        std::span<std::byte> datagram,
                                        std::size_t& written) noexcept {
    if (context.sendExhausted) { return PacketResult::rejected; }
    const auto iv = counter_bytes(context.nextSend);
    if (context.nextSend == (std::numeric_limits<std::uint64_t>::max)()) { context.sendExhausted = true; }
    else { ++context.nextSend; }
    // Consume the IV even if encryption or the later OS send fails.
    if (!packet::seal(context.outbound, context.tag, iv, plaintext, datagram, written)) {
        return PacketResult::rejected;
    }
    ++g_statistics.wrapped;
    return PacketResult::complete;
}
} // namespace

bool enabled() noexcept {
    static const bool value = []() noexcept {
        std::array<wchar_t, 2> text{};
        return GetEnvironmentVariableW(L"DAWN_NATIVE_ADDRESS_RESOLUTION", text.data(),
                                       static_cast<DWORD>(text.size())) == 1 && text[0] == L'1';
    }();
    return value;
}

bool register_peer_address(state::activity::AuthenticationKey owner,
                             std::span<const std::byte> exactAddress, PeerAddressHandle& output) noexcept {
    codec::NetAddr address{}, control{};
    // Preserve an input address that overlaps the caller's output-handle storage.
    const bool canonical = canonical_peer_address(exactAddress, address);
    output = {};
    if (!enabled() || !static_cast<bool>(owner) || !embedded_settings(control)
        || !canonical || same_address_body(address, control)) { return false; }
    const Lock lock;
    PeerAddress* available = nullptr;
    for (auto& entry : g_peerAddresses) {
        if (!static_cast<bool>(entry.handle)) {
            if (available == nullptr) { available = &entry; }
        } else if (same_address_body(entry.address, address)) {
            // Even another opaque tail/owner cannot reuse this native address body.
            return false;
        }
    }
    if (available == nullptr || g_peerAddressGeneration == (std::numeric_limits<std::uint64_t>::max)()) { return false; }
    available->address = address;
    available->handle = {owner, ++g_peerAddressGeneration};
    output = available->handle;
    return true;
}

bool revoke_peer_address(PeerAddressHandle registered) noexcept {
    if (!enabled() || !static_cast<bool>(registered)) { return false; }
    const Lock lock;
    for (auto& entry : g_peerAddresses) {
        if (entry.handle != registered) { continue; }
        for (auto& context : g_contexts) {
            if (context.occupied && context.peerAddress == registered) { SecureZeroMemory(&context, sizeof context); }
        }
        SecureZeroMemory(&entry, sizeof entry);
        return true;
    }
    return false;
}

bool validate_peer_address(PeerAddressHandle registered,
                           std::span<const std::byte> exactAddress) noexcept {
    if (!enabled() || !registered || exactAddress.size() != codec::NetAddr{}.size()) return false;
    const Lock lock;
    const auto* current = registered_address(registered);
    return current != nullptr && std::equal(exactAddress.begin(), exactAddress.end(), current->address.begin());
}

bool resolve_address(state::activity::AuthenticationKey owner,
                       std::span<const std::byte> request,
                       std::span<std::byte> response, std::size_t& written) noexcept {
    written = 0;
    if (!enabled() || !static_cast<bool>(owner) || response.size() < codec::kIpv4ResponseSize) { return false; }
    codec::Request parsed{};
    if (!codec::parse_request(request, parsed) || parsed.capability != 16 || parsed.kind != 1
        || parsed.address.back() != std::byte{0}) { return false; }
    codec::NetAddr expected{};
    if (!embedded_settings(expected)) { return false; }
    const auto& settings = core::settings::get().server.gameplay;
    // The control address matches its documented 41-byte body; a registered human
    // address requires all 86 bytes below. Both replies preserve the exact request.
    const bool control = same_address_body(expected, parsed.address);
    PeerAddressHandle peerAddress{};
    {
        const Lock lock;
        if (control) {
            for (const auto& entry : g_peerAddresses) {
                if (static_cast<bool>(entry.handle) && same_address_body(entry.address, expected)) { return false; }
            }
        } else {
            const auto* registered = registered_address(parsed.address);
            if (registered == nullptr) { return false; }
            if (registered->handle.owner != owner) {
                report(core::log::Level::info,
                       "ev=gameplay stage=address_resolution result=rejected purpose=human reason=owner_mismatch");
                return false;
            }
            peerAddress = registered->handle;
        }
    }

    Context candidate{};
    const Wipe wipeCandidate(&candidate, sizeof candidate);
    codec::Response body{};
    const Wipe wipeBody(&body, sizeof body);
    std::array<std::byte, codec::kIpv4ResponseSize> encoded{};
    const Wipe wipeEncoded(encoded.data(), encoded.size());
    if (!generate_cipher(candidate.inbound.cipher) || !generate_cipher(candidate.outbound.cipher)
        || !random::fill(candidate.inbound.mac) || !random::fill(body.material.b)
        || !random::fill(body.material.e)) { return false; }
    candidate.outbound.mac = candidate.inbound.mac;
    body.material.b.back() &= std::byte{0x7F};
    body.material.e.back() &= std::byte{0x7F};
    std::copy(candidate.inbound.cipher.begin(), candidate.inbound.cipher.end(), body.material.a.begin());
    std::copy(candidate.outbound.cipher.begin(), candidate.outbound.cipher.end(), body.material.d.begin());
    body.material.f = candidate.inbound.mac;
    body.address = parsed.address;
    body.valueC = parsed.capability;
    body.family = codec::IpFamily::ipv4;
    body.port = settings.port;
    for (std::size_t i = 0; i < 4; ++i) { body.ip[i] = static_cast<std::byte>(settings.transportAddress[i]); }
    candidate.owner = owner;
    candidate.requested = parsed.address;
    candidate.purpose = control ? RoutePurpose::control : RoutePurpose::human;
    candidate.peerAddress = peerAddress;
    candidate.replay.floor = counter(body.material.b) + 1;
    candidate.nextSend = counter(body.material.e);
    candidate.createdAt = GetTickCount64();

    const Lock lock;
    if (!control) {
        const auto* registered = registered_address(peerAddress);
        if (registered == nullptr || registered->address != parsed.address) { return false; }
    }
    Context* slot = nullptr;
    for (auto& context : g_contexts) {
        if (!context.occupied) { slot = &context; break; }
        if (!context.bound && candidate.createdAt - context.createdAt >= kUnboundReplacementAgeMs
            && (slot == nullptr || context.createdAt < slot->createdAt)) { slot = &context; }
    }
    if (slot == nullptr) { return false; }
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        std::array<std::byte, 4> randomTag{};
        if (!random::fill(randomTag)) { return false; }
        candidate.tag = encoding::read_u32_be(randomTag);
        if (candidate.tag != 0 && by_tag(candidate.tag) == nullptr) { break; }
        candidate.tag = 0;
    }
    if (candidate.tag == 0) { return false; }
    body.routeTag = candidate.tag;
    std::size_t size = 0;
    if (!codec::encode_response(body, encoded, size)) { return false; }
    if (g_routeGeneration == (std::numeric_limits<std::uint64_t>::max)()) { return false; }
    candidate.generation = ++g_routeGeneration;
    candidate.occupied = true;
    SecureZeroMemory(slot, sizeof *slot);
    *slot = candidate;
    ++g_statistics.created;
    std::copy_n(encoded.begin(), size, response.begin());
    written = size;
    if (control) {
        report(core::log::Level::info,
               "ev=gameplay stage=address_resolution result=created connection=%u route=%u capability=%u purpose=control",
               owner.connection.connectionId, candidate.tag, parsed.capability);
    } else {
        report(core::log::Level::info, "ev=gameplay stage=address_resolution result=created purpose=human");
    }
    return true;
}

PacketResult unwrap(const state::gameplay::Endpoint& source,
                     std::span<const std::byte> datagram,
                     std::span<std::byte> plaintext, std::size_t& written) noexcept {
    AuthenticatedRoute ignored{};
    return unwrap(source, datagram, plaintext, written, ignored);
}

PacketResult unwrap(const state::gameplay::Endpoint& source,
                     std::span<const std::byte> datagram,
                     std::span<std::byte> plaintext, std::size_t& written,
                     AuthenticatedRoute& matched) noexcept {
    // A caller may reuse its prior route.source as the input endpoint and matched as output.
    const auto from = source;
    matched = {};
    written = 0;
    if (!enabled()) { return PacketResult::notRouted; }
    const Lock lock;
    Context* context = datagram.size() >= 4 ? by_tag(encoding::read_u32_be(datagram.first<4>())) : nullptr;
    if (context == nullptr) {
        return bound_source(from) ? PacketResult::rejected : PacketResult::notRouted;
    }
    if ((context->bound && !same_endpoint(context->peer, from)) || from.address == 0 || from.port == 0) {
        ++g_statistics.rejected;
        return PacketResult::rejected;
    }
    std::array<std::byte, packet::kMaximumPayload> staged{};
    const Wipe wipe(staged.data(), staged.size());
    packet::Iv iv{};
    std::size_t size = 0;
    if (!packet::open(context->inbound, context->tag, datagram, staged, iv, size)
        || size > plaintext.size()) {
        ++g_statistics.rejected;
        return PacketResult::rejected;
    }
    auto replay = context->replay;
    if (!replay.accept(counter(iv))) {
        ++g_statistics.rejected;
        ++g_statistics.replayed;
        return PacketResult::rejected;
    }
    if (g_heardClock == (std::numeric_limits<std::uint64_t>::max)()) {
        ++g_statistics.rejected;
        return PacketResult::rejected;
    }
    const bool first = !context->bound;
    context->replay = replay;
    context->peer = from;
    context->bound = true;
    context->heard = ++g_heardClock;
    std::copy_n(staged.begin(), size, plaintext.begin());
    written = size;
    matched = {{context->owner, context->generation}, context->peer, context->purpose, context->peerAddress};
    ++g_statistics.opened;
    if (first && context->purpose == RoutePurpose::human) {
        report(core::log::Level::info, "ev=gameplay stage=resolved_route result=authenticated purpose=human");
    } else if (first) {
        report(core::log::Level::info,
               "ev=gameplay stage=resolved_route result=authenticated route=%u peer=0x%08X:%u purpose=control",
               context->tag, from.address, static_cast<unsigned>(from.port));
    }
    return PacketResult::complete;
}

PacketResult wrap(const state::gameplay::Endpoint& destination,
                   std::span<const std::byte> plaintext,
                   std::span<std::byte> datagram, std::size_t& written) noexcept {
    written = 0;
    if (!enabled()) { return PacketResult::notRouted; }
    const Lock lock;
    Context* selected = selected_for_endpoint(destination);
    if (selected == nullptr) { return bound_source(destination) ? PacketResult::rejected : PacketResult::notRouted; }
    return seal_locked(*selected, plaintext, datagram, written);
}

PacketResult wrap_authenticated_route(const AuthenticatedRoute& route,
                                       std::span<const std::byte> plaintext,
                                       std::span<std::byte> datagram, std::size_t& written) noexcept {
    written = 0;
    if (!enabled()) { return PacketResult::notRouted; }
    const Lock lock;
    Context* context = by_authenticated_route(route);
    return context == nullptr ? PacketResult::rejected : seal_locked(*context, plaintext, datagram, written);
}

bool lookup_authenticated_route(state::activity::AuthenticationKey owner,
                                 AuthenticatedRoute& output) noexcept {
    output = {};
    if (!enabled() || !static_cast<bool>(owner)) { return false; }
    const Lock lock;
    const Context* selected = selected_for_owner(owner);
    if (selected == nullptr) { return false; }
    output.handle = {selected->owner, selected->generation};
    output.source = selected->peer;
    return true;
}

bool lookup_unique_authenticated_route(std::span<const state::activity::AuthenticationKey> owners,
                                       AuthenticatedRoute& output) noexcept {
    output = {};
    if (!enabled() || owners.empty()) return false;
    const Lock lock;
    const Context* selected = nullptr;
    for (const auto& context : g_contexts) {
        if (!context.occupied || !context.bound || context.purpose != RoutePurpose::control
            || std::find(owners.begin(), owners.end(), context.owner) == owners.end()
            || selected_for_endpoint(context.peer) != &context) continue;
        if (selected != nullptr) return false;
        selected = &context;
    }
    if (selected == nullptr || selected_for_owner(selected->owner) != selected) return false;
    output = {{selected->owner, selected->generation}, selected->peer};
    return true;
}

bool validate_authenticated_route(const AuthenticatedRoute& observed) noexcept {
    if (!enabled() || !static_cast<bool>(observed.handle)
        || observed.source.address == 0 || observed.source.port == 0
        || observed.purpose != RoutePurpose::control || static_cast<bool>(observed.peerAddress)
        || observed.peerAddress != PeerAddressHandle{}) { return false; }
    const Lock lock;
    const Context* selected = selected_for_owner(observed.handle.owner);
    return selected != nullptr && selected->generation == observed.handle.generation
        && same_endpoint(selected->peer, observed.source);
}

bool release_route(RouteHandle route) noexcept {
    if (!static_cast<bool>(route)) { return false; }
    const Lock lock;
    for (auto& context : g_contexts) {
        if (context.occupied && context.owner == route.owner && context.generation == route.generation) {
            SecureZeroMemory(&context, sizeof context);
            return true;
        }
    }
    return false;
}

void release_owner(state::activity::AuthenticationKey owner) noexcept {
    if (!static_cast<bool>(owner)) { return; }
    const Lock lock;
    for (auto& context : g_contexts) {
        if (context.occupied && context.owner == owner) { SecureZeroMemory(&context, sizeof context); }
    }
    for (auto& entry : g_peerAddresses) {
        if (entry.handle.owner == owner) { SecureZeroMemory(&entry, sizeof entry); }
    }
}

void reset() noexcept {
    const Lock lock;
    SecureZeroMemory(g_contexts.data(), sizeof g_contexts);
    SecureZeroMemory(g_peerAddresses.data(), sizeof g_peerAddresses);
    g_statistics = {};
    g_heardClock = 0;
}

Statistics snapshot() noexcept {
    const Lock lock;
    auto result = g_statistics;
    for (const auto& context : g_contexts) { result.live += context.occupied ? 1U : 0U; }
    return result;
}
} // namespace dawn::server::gameplay::resolution
