#include "paired_tower.h"

#include <array>
#include <mutex>

#include "../logging/log.h"
#include "../../server/bap/local_identity_snapshot.h"
#include "../../server/bap/paired_world_membership.h"
#include "../../server/gameplay/endpoint/gameplay_endpoint.h"
#include "../../server/transport/process_socket.h"

namespace dawn::core::multiplayer::paired_tower {
namespace {
namespace bap = server::bap;
namespace endpoint = server::gameplay::endpoint;
namespace resolver = server::gameplay::resolution;
namespace descriptor = middleware::gameplay::descriptor;
using World = activity_binding::WorldObservation;

constexpr std::uint64_t kLeaseMs = 5'000;
constexpr std::uint64_t kRecheckMs = 400;
constexpr std::uint64_t kObservationGraceMs = 750;
constexpr std::uint64_t kProgressNoticeMs = 10'000;
constexpr std::uint32_t kAliasBase = 0x7F400000U;
constexpr std::uint32_t kAliasCount = 0x3FFFFEU;
struct Session {
    WorldProbeToken token{};
    World local{};
    tower_player::Publication player{}, partner{};
    tower_player::Bytes publication{};
    std::uint64_t generation{}, lastCheck{}, leaseDeadline{}, pausedAt{}, progressAt{};
    resolver::PeerAddressHandle address{};
    resolver::AuthenticatedRoute route{};
    world_roster::SlotHandle slot{};
    bool sentPublication{}, sentTraffic{}, receivedTraffic{}, progressReported{};
    // A peer may initiate its native connection before this game's first UDP packet.
    std::array<WorldFrame, 8> early{};
    std::size_t earlyCount{};
};
std::mutex g_lock;
Session g_session;
std::uint64_t g_generation{};

void report(std::string_view message) noexcept {
    log::write(log::Channel::core, log::Level::info, message);
}

void close_session() noexcept {
    if (!g_session.generation) return;
    close_world_handoff(g_session.token);
    if (g_session.slot) (void)bap::retire_paired_world_member(g_session.local.creator.binding, g_session.slot);
    if (g_session.address) (void)resolver::revoke_peer_address(g_session.address);
    g_session = {};
}

enum class WorldCheck { current, retry, changed };

WorldCheck check_world(const Session& session, std::uint64_t now) noexcept {
    World current{};
    const auto& was = session.local;
    using activity_binding::Result;
    const auto result = activity_binding::inspect_world(now, current);
    if (result != Result::observed) {
        if (result == Result::changed || result == Result::noWorldHuman || result == Result::ambiguousWorldHuman) {
            bap::CreatorActivitySnapshot creator{};
            if (bap::snapshot_creator_activity(was.creator.binding, creator) && creator == was.creator
                && resolver::validate_authenticated_route(was.route)) return WorldCheck::retry;
        }
        return WorldCheck::changed;
    }
    if (current.creator != was.creator || current.host != was.host || current.world != was.world
        || current.lineageGeneration != was.lineageGeneration || current.route.handle != was.route.handle
        || current.route.source.address != was.route.source.address || current.route.source.port != was.route.source.port
        || current.human.creatorMachineId != was.human.creatorMachineId
        || current.human.playerId != was.human.playerId) return WorldCheck::changed;
    // Existing witnesses may gain other members after the row is applied. Require
    // two continuing managers and their local player slots, not a frozen roster.
    unsigned witnesses{};
    for (std::size_t i = 0; i < current.human.witnesses.size(); ++i) {
        const auto& a = was.human.witnesses[i];
        const auto& b = current.human.witnesses[i];
        if (a.manager && a.manager == b.manager && a.incarnation == b.incarnation
            && a.memberIndex == b.memberIndex && a.member.playerSlot == b.member.playerSlot) ++witnesses;
    }
    bap::LocalClientIdentitySnapshot receipt{};
    const bool owned = witnesses >= 2 && bap::snapshot_creator_client_identity(current.creator.binding, receipt)
        && receipt.binding == current.creator.binding && receipt.lineage == current.creator.lineage
        && receipt.publication.hostRegion == current.creator.hostRegion && receipt.publication.receipt.revision
        && receipt.publication.receipt.raw == session.player.identity;
    return owned ? WorldCheck::current : WorldCheck::changed;
}

bool install_member(const tower_player::Publication& player, std::uint64_t now) noexcept {
    auto& session = g_session;
    if (session.slot) return session.partner == player;
    const auto& local = session.player.identity;
    if (player.identity.memberKey == local.memberKey || player.identity.joinIdentity == local.joinIdentity
        || player.identity.memberKey == session.local.world.controlMachineId) {
        report("ev=paired_tower stage=remote_member result=identity_conflict");
        return false;
    }

    world_roster::Peer peer{};
    peer.human = tower_player::member(player);
    peer.grantGeneration = session.generation;
    peer.deadline = now + kLeaseMs;
    // This is a recipient-local logical address. BAP resolves it to the actual
    // bound gameplay socket, with distinct routing material for this peer.
    // Never send the alias to the other PC or dial it as an IP endpoint.
    const auto port = endpoint::advertised().port;
    if (!port || (port & 1U)) return false;
    descriptor::write_net_addr(kAliasBase + static_cast<std::uint32_t>(session.generation),
                               port, peer.human.address);
    if (!resolver::register_peer_address(session.local.route.handle.owner, peer.human.address,
                                         peer.registeredAddress)) {
        report("ev=paired_tower stage=remote_member result=address_registration_refused");
        return false;
    }
    if (!bap::stage_paired_world_member(session.local.creator, session.local.route, peer, session.slot)) {
        (void)resolver::revoke_peer_address(peer.registeredAddress);
        return false;
    }
    session.partner = player;
    session.address = peer.registeredAddress;
    session.leaseDeadline = peer.deadline;
    session.progressAt = now;
    session.progressReported = false;
    report("ev=paired_tower stage=remote_member result=staged");
    return true;
}

endpoint::RoutedIngressResult ingress(const resolver::AuthenticatedRoute& route,
                                      std::span<const std::byte> data, std::uint64_t now) noexcept {
    using Decision = endpoint::RoutedIngressResult;
    if (route.purpose != resolver::RoutePurpose::human) return Decision::unhandled;
    const std::lock_guard lock(g_lock);
    auto& s = g_session;
    if (!s.slot || s.pausedAt || !route.handle || s.address != route.peerAddress || route.handle.owner != s.address.owner
        || now >= s.leaseDeadline || !world_handoff_current(s.token)
        || data.empty() || data.size() > kWorldFrameMaxBytes) return Decision::rejected;
    if (s.route.handle != route.handle) {
        if (s.route.handle && route.handle.generation <= s.route.handle.generation) return Decision::rejected;
        if (!server::transport::process_socket::udp_source_in_current_process(route.source)) return Decision::rejected;
        // The game can request fresh address material during a native retry.
        // Only the same registration can advance to a newer authenticated context.
        const auto previous = s.route.handle;
        s.route = route;
        if (previous) (void)resolver::release_route(previous);
        s.sentTraffic = s.receivedTraffic = false;
        s.progressAt = now;
        s.progressReported = false;
        report(previous ? "ev=paired_tower stage=local_human_route result=renewed"
                        : "ev=paired_tower stage=local_human_route result=authenticated");
    }
    if (s.route.handle != route.handle || s.route.source.address != route.source.address
        || s.route.source.port != route.source.port) return Decision::rejected;
    const std::span bytes(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
    if (!send_world_frame(s.token, WorldFrameKind::datagram, bytes)) return Decision::rejected;
    if (!s.sentTraffic) report("ev=paired_tower stage=game_datagram result=sent");
    s.sentTraffic = true;
    return Decision::handled;
}

bool deliver(Session& session, const WorldFrame& frame) noexcept {
    if (frame.size == 0 || frame.size > frame.bytes.size()) return false;
    if (!session.route.handle) {
        if (session.earlyCount < session.early.size()) session.early[session.earlyCount++] = frame;
        return true; // UDP retransmissions can recover a dropped datagram when this queue is full.
    }
    if (endpoint::send_resolved_on_route(session.route, std::as_bytes(std::span(frame.bytes).first(frame.size)))
        != endpoint::RoutedSendResult::sent) return false;
    if (!session.receivedTraffic) report("ev=paired_tower stage=game_datagram result=delivered");
    session.receivedTraffic = true;
    return true;
}

void report_stalled_progress(Session& session, std::uint64_t now) noexcept {
    if (session.progressReported || now < session.progressAt || now - session.progressAt < kProgressNoticeMs
        || (session.sentTraffic && session.receivedTraffic)) return;
    session.progressReported = true;
    if (!session.sentPublication) report("ev=paired_tower stage=wait result=channel_open");
    else if (!session.slot) report("ev=paired_tower stage=wait result=partner_publication");
    else if (!session.route.handle) report("ev=paired_tower stage=wait result=native_human_route");
    else report("ev=paired_tower stage=wait result=two_way_datagrams");
}
} // namespace

void begin(const WorldProbeEvent& event, const World& world, const tower_player::Publication& player) noexcept {
    tower_player::Bytes publication{};
    if (!tower_player::encode(player, publication)) {
        report("ev=paired_tower stage=open result=invalid_local_publication");
        return;
    }
    const std::lock_guard lock(g_lock);
    if (g_session.generation && g_session.token == event.token) return;
    close_session();
    // Keep physical UDP bind ownership in the existing endpoint. The range of
    // non-reused loopback aliases is reserved only for this process's resolver.
    if (g_generation >= kAliasCount || !endpoint::register_routed_consumer(&ingress)
        || !open_world_handoff(event)) {
        report("ev=paired_tower stage=open result=unavailable");
        return;
    }
    g_session.token = event.token;
    g_session.local = world;
    g_session.player = player;
    g_session.publication = publication;
    g_session.generation = ++g_generation;
    report("ev=paired_tower stage=open result=waiting_for_partner");
}

void service(std::uint64_t now) noexcept {
    const std::lock_guard lock(g_lock);
    auto& s = g_session;
    if (!s.generation) return;
    if (s.progressAt == 0) s.progressAt = now;
    if (!world_handoff_current(s.token)) {
        report("ev=paired_tower stage=close result=channel_closed");
        close_session();
        return;
    }
    if (s.pausedAt && (now < s.pausedAt || now - s.pausedAt >= kObservationGraceMs
        || (s.slot && now >= s.leaseDeadline))) {
        report("ev=paired_tower stage=close result=world_observation_lost");
        close_session();
        return;
    }
    if (s.pausedAt || s.lastCheck == 0 || now < s.lastCheck || now - s.lastCheck >= kRecheckMs) {
        const auto check = check_world(s, now);
        if (check == WorldCheck::retry) {
            if (!s.pausedAt) {
                s.pausedAt = now;
                report("ev=paired_tower stage=world_check result=retrying");
            }
            return;
        }
        if (check == WorldCheck::changed) {
            report("ev=paired_tower stage=close result=world_changed");
            close_session();
            return;
        }
        if (s.slot && !bap::renew_paired_world_member(s.local.creator.binding, s.slot, now + kLeaseMs)) {
            report("ev=paired_tower stage=close result=membership_lease_lost");
            close_session();
            return;
        }
        if (s.pausedAt) report("ev=paired_tower stage=world_check result=resumed");
        s.pausedAt = 0;
        if (s.slot) s.leaseDeadline = now + kLeaseMs;
        s.lastCheck = now;
    }
    if (!s.sentPublication) {
        s.sentPublication = send_world_frame(s.token, WorldFrameKind::publication, s.publication);
        if (s.sentPublication) {
            s.progressAt = now;
            s.progressReported = false;
            report("ev=paired_tower stage=local_member result=sent");
        }
    }
    if (s.route.handle && s.earlyCount) {
        for (std::size_t i = 0; i < s.earlyCount; ++i) {
            if (!deliver(s, s.early[i])) {
                report("ev=paired_tower stage=close result=local_delivery_failed");
                close_session();
                return;
            }
        }
        s.earlyCount = 0;
    }
    WorldFrame frame{};
    for (unsigned i = 0; i < 32 && take_world_frame(s.token, frame); ++i) {
        if (frame.kind == WorldFrameKind::publication) {
            tower_player::Publication peer{};
            if (frame.size <= frame.bytes.size()
                && tower_player::decode(std::span(frame.bytes).first(frame.size), peer)
                && install_member(peer, now)) continue;
            report("ev=paired_tower stage=close result=peer_publication_refused");
        } else if (frame.kind == WorldFrameKind::datagram && s.slot && deliver(s, frame)) {
            continue;
        } else {
            report("ev=paired_tower stage=close result=local_delivery_failed");
        }
        close_session();
        return;
    }
    report_stalled_progress(s, now);
}

const char* status(std::string_view ticket) noexcept {
    const std::lock_guard lock(g_lock);
    const auto& s = g_session;
    if (!s.generation || (!ticket.empty() && ticket != s.token.ticket.data())) return nullptr;
    if (s.pausedAt) return "Checking your Guardian's Tower connection";
    if (s.receivedTraffic && s.sentTraffic) return "Exchanging Tower gameplay packets";
    if (s.route.handle) return "Connecting the Guardians' gameplay channels";
    if (s.slot) return "Waiting for the game to connect to your partner";
    return "Exchanging Tower player information";
}

void reset() noexcept {
    const std::lock_guard lock(g_lock);
    close_session();
    endpoint::unregister_routed_consumer(&ingress);
}

} // namespace dawn::core::multiplayer::paired_tower
