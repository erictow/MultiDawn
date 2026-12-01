#include "../src/core/multiplayer/activity_binding.h"
#include "../src/core/multiplayer/companion.h"
#include "../src/core/multiplayer/paired_tower.h"
#include "../src/client/hooks/bootflow/native_identity_observation.h"
#include "../src/core/logging/log.h"
#include "../src/server/bap/local_identity_snapshot.h"
#include "../src/server/bap/paired_world_membership.h"
#include "../src/server/gameplay/endpoint/gameplay_endpoint.h"
#include "../src/server/gameplay/gameplay_advertisement.h"
#include "../src/server/gameplay/peer/peer_transport.h"

#include <Windows.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <vector>

namespace mp = dawn::core::multiplayer;
namespace binding = mp::activity_binding;
namespace bap = dawn::server::bap;
namespace gameplay = dawn::server::gameplay;
namespace endpoint = gameplay::endpoint;
namespace resolver = gameplay::resolution;
namespace observation = mp::identity_observation;
namespace tower = mp::paired_tower;
namespace world_view = dawn::client::hooks::bootflow::native_replication_observer;

namespace {
unsigned checks{};
void check(bool value, int line) {
    ++checks;
    if (!value) { std::fprintf(stderr, "FAIL activity binding line %d\n", line); std::exit(1); }
}
#define CHECK(value) check((value), __LINE__)

struct Handoff {
    endpoint::RoutedConsumer ingress{};
    mp::WorldProbeToken token{};
    resolver::PeerAddressHandle address{};
    mp::world_roster::Peer peer{};
    mp::world_roster::SlotHandle slot{};
    resolver::AuthenticatedRoute deliveredRoute{};
    resolver::RouteHandle releasedContext{};
    std::array<std::byte, dawn::middleware::gameplay::descriptor::kNetAddrSize> alias{};
    std::deque<mp::WorldFrame> incoming{};
    std::vector<mp::WorldFrame> outgoing{}, delivered{};
    bool channelCurrent{}, canSend{}, allowStage{true};
    unsigned opens{}, closes{}, stages{}, renewals{}, retirements{}, revocations{};
};

struct Fixture {
    bap::CreatorActivitySnapshot creator{};
    gameplay::AdvertisedActivityObservation advertisement{};
    gameplay::group::HostActivityLineageLease lineage{};
    gameplay::resolution::AuthenticatedRoute route{};
    world_view::WorldConnection world{};
    std::array<observation::Observation, 2> observations{};
    std::size_t count{1};
    bool enabled{true}, creatorAvailable{true}, advertisementAvailable{true}, routeAvailable{true};
    bool creatorChanges{}, nativeChanges{}, routeChanges{}, lineageChanges{}, collectFails{};
    bool localSource{true}, replaceRouteDuringCapture{};
    bool worldChanges{}, invalidateInviteDuringCapture{};
    bool sawWorldInvite{};
    bool worldProbeEnabled{}, sawBothWorlds{}, guestReplied{}, guestReady{};
    bool sourceConnect{true}, wrongSourceReceipt{}, missingAccount{};
    bool playerSourceObserved{}, missingIdentityObserved{}, incompleteIdentityObserved{}, missingConnectObserved{};
    bool replaceSourceReceipt{}, changedSourceObserved{};
    Handoff handoff{};
    mp::WorldProbeToken probe{};
    unsigned creatorCalls{}, collectCalls{}, lineageChecks{}, worldReads{}, worldRouteReads{}, inviteChecks{};
    unsigned pins{}, releases{}, logs{}, sourceReceiptReads{};

    Fixture() {
        using namespace dawn::state::activity;
        creator.binding = {{{17, {3}}, {4}}, {5}};
        const ActivityInstanceKey source{0xA1, {6}}, host{0xB1, {7}};
        creator.lineage = {source, source, bap::RegionLineageKind::ownedActivity};
        creator.hostRegion = {source, {8}};
        creator.reportedRegion = 4;
        creator.memberKey = 0x1001;
        creator.hasIdentity = creator.identityMatchesMemberKey = true;
        creator.joinIdentity = creator.memberKey; // A BAP seed is deliberately not the player ID.
        advertisement.groupMachineId = 0x2001;
        advertisement.host = host; advertisement.source = source;
        advertisement.regionIndex = 4; advertisement.readiness = gameplay::AdvertisementReadiness::ready;
        lineage = {0x2001, host, source, 4, 9, 2, true};
        route = {{creator.binding.authentication, 10}, {0x7F000001, 45000}};
        world.creatorMachineId = creator.memberKey;
        world.controlMachineId = advertisement.groupMachineId;
        world.controlEpoch = 31;
        world.generation = 17;
        auto& row = observations[0];
        row.manager = 0x10000; row.incarnation = 1; row.generation = 2; row.sampledAt = 100;
        row.sample.role = 4; row.sample.mode = 4; row.sample.hostMemberIndex = 0;
        row.sample.memberMask = 3; row.sample.playerMask = 1;
        row.sample.members[0].machineId = advertisement.groupMachineId;
        row.sample.members[0].state = 10;
        auto& human = row.sample.members[1];
        human.machineId = creator.memberKey; human.playerId = 0x3001;
        human.ownsPlayer = true; human.state = 10;
    }
} fixture;

void reset() { tower::reset(); fixture = Fixture{}; }

mp::WorldFrame make_frame(mp::WorldFrameKind kind, std::span<const std::uint8_t> bytes) {
    mp::WorldFrame frame{};
    CHECK(bytes.size() <= frame.bytes.size());
    frame.kind = kind;
    frame.size = bytes.size();
    std::copy(bytes.begin(), bytes.end(), frame.bytes.begin());
    return frame;
}
void rejected(binding::Result expected) {
    binding::Observation output{};
    output.groupMachineId = 123;
    CHECK(binding::inspect(100, output) == expected);
    CHECK(output.groupMachineId == 0 && output.native.manager == 0 && !static_cast<bool>(output.creator.binding));
    CHECK(fixture.pins == fixture.releases);
}

void boundary_tests() {
    reset(); fixture.enabled = false; rejected(binding::Result::disabled);
    CHECK(fixture.creatorCalls == 0);
    reset(); fixture.creatorAvailable = false; rejected(binding::Result::noCreator);
    reset(); fixture.creator.memberKey = 0; rejected(binding::Result::noCreator);
    reset(); fixture.creator.lineage.kind = bap::RegionLineageKind::groupDerivedBorrow;
    rejected(binding::Result::noCreator);
    reset(); fixture.advertisementAvailable = false; rejected(binding::Result::noAdvertisement);
    reset(); fixture.advertisement.readiness = gameplay::AdvertisementReadiness::pending;
    rejected(binding::Result::noAdvertisement);
    reset(); ++fixture.advertisement.source.incarnation.value; rejected(binding::Result::noAdvertisement);
    reset(); ++fixture.lineage.regionIndex; rejected(binding::Result::noAdvertisement);
    reset(); fixture.lineage.rowGeneration = 0; rejected(binding::Result::noAdvertisement);
    reset(); ++fixture.advertisement.groupMachineId; rejected(binding::Result::noAdvertisement);
    reset(); fixture.collectFails = true; rejected(binding::Result::changed);
    reset(); fixture.count = 0; rejected(binding::Result::noManagedGroup);
    reset(); fixture.observations[0].sample.members[0].machineId = 0x9999;
    rejected(binding::Result::noManagedGroup);
    reset(); fixture.count = 2; fixture.observations[1] = fixture.observations[0];
    fixture.observations[1].manager += 0x10000; rejected(binding::Result::ambiguousManagedGroup);
    reset(); fixture.observations[0].sample.members[1].playerId = 0;
    rejected(binding::Result::malformedManagedGroup);
    reset(); fixture.routeAvailable = false; rejected(binding::Result::noAuthenticatedRoute);
    reset(); ++fixture.route.handle.owner.generation.value; rejected(binding::Result::noAuthenticatedRoute);
    reset(); fixture.route.source.port = 0; rejected(binding::Result::noAuthenticatedRoute);
    reset(); fixture.creatorChanges = true; rejected(binding::Result::changed);
    reset(); fixture.nativeChanges = true; rejected(binding::Result::changed);
    reset(); fixture.routeChanges = true; rejected(binding::Result::changed);
    reset(); fixture.lineageChanges = true; rejected(binding::Result::changed);
}

void lifetime_tests() {
    reset();
    binding::Observation output{};
    CHECK(binding::inspect(100, output) == binding::Result::observed);
    CHECK(output.creator == fixture.creator && output.host == fixture.advertisement.host);
    CHECK(output.native.playerId == 0x3001 && output.native.playerId != fixture.creator.joinIdentity);
    CHECK(output.native.hostMemberIndex == 0 && output.native.humanMemberIndex == 1);
    CHECK(output.route.handle == fixture.route.handle && output.lineageGeneration == 9);
    CHECK(fixture.pins == 1 && fixture.releases == 1);
    CHECK(binding::validate(output, 100));
    fixture.observations[0].sampledAt = 150;
    CHECK(binding::validate(output, 150)); // Refreshing time alone cannot change correspondence.
    CHECK(!binding::validate(output, 99));
    CHECK(!binding::validate(output, 1101));
    ++fixture.route.handle.generation;
    CHECK(!binding::validate(output, 150));
    --fixture.route.handle.generation;
    ++fixture.lineage.rowGeneration;
    CHECK(!binding::validate(output, 150));
    --fixture.lineage.rowGeneration;
    ++fixture.observations[0].incarnation;
    CHECK(!binding::validate(output, 150));
    --fixture.observations[0].incarnation;
    ++fixture.creator.hostRegion.generation.value;
    CHECK(!binding::validate(output, 150));
    CHECK(fixture.pins == fixture.releases);
    CHECK(!binding::validate({}, 150));
}

void world_fixture(std::uint64_t now) {
    reset();
    fixture.count = 2;
    // The resolver belongs to the primary BAP channel, separate from the Tower creator.
    fixture.route.handle.owner.connection = {1, {1}};
    auto& local = fixture.observations[0];
    local.sampledAt = now;
    local.sample.role = 0;
    local.sample.mode = 6;
    local.sample.memberMask = 1;
    local.sample.members[0] = local.sample.members[1];
    local.sample.members[1] = {};
    fixture.observations[1] = local;
    auto& second = fixture.observations[1];
    second.sample.role = 1;
    second.manager += 0x10000;
    second.incarnation += 3;
    second.generation += 3;
}

void world_rejected(binding::Result expected, std::uint64_t now) {
    binding::WorldObservation output{};
    output.world.generation = 500;
    CHECK(binding::inspect_world(now, output) == expected);
    CHECK(!static_cast<bool>(output.creator.binding) && output.world.generation == 0 && output.human.playerId == 0);
    CHECK(fixture.pins == fixture.releases);
}

void world_binding_tests() {
    constexpr std::uint64_t now = 100;
    world_fixture(now);
    binding::Observation managed{};
    CHECK(binding::inspect(now, managed) == binding::Result::noManagedGroup);
    binding::WorldObservation output{};
    CHECK(binding::inspect_world(now, output) == binding::Result::observed);
    CHECK(output.creator == fixture.creator && output.host == fixture.advertisement.host);
    CHECK(output.world == fixture.world && output.human.playerId == 0x3001);
    CHECK(output.lineageGeneration == fixture.lineage.rowGeneration && output.route.handle == fixture.route.handle);
    CHECK(output.route.handle.owner != output.creator.binding.authentication);
    CHECK(fixture.pins == fixture.releases && binding::validate_world(output, now));
    for (auto& row : fixture.observations) row.sampledAt = now + 25;
    CHECK(binding::validate_world(output, now + 25));
    ++fixture.world.generation;
    CHECK(!binding::validate_world(output, now + 25));
    CHECK(!binding::validate_world(output, now + observation::kMaximumAgeMs + 1));

    world_fixture(now); fixture.world.controlMachineId++;
    world_rejected(binding::Result::noWorldConnection, now);
    world_fixture(now); fixture.count = 1;
    world_rejected(binding::Result::noWorldHuman, now);
    world_fixture(now); fixture.observations[1].sample.members[0].playerId++;
    world_rejected(binding::Result::ambiguousWorldHuman, now);
    world_fixture(now); fixture.observations[0].sample.members[0].playerId = 0;
    world_rejected(binding::Result::malformedWorldHuman, now);
    world_fixture(now); fixture.routeAvailable = false;
    world_rejected(binding::Result::noAuthenticatedRoute, now);
    world_fixture(now); fixture.route.purpose = gameplay::resolution::RoutePurpose::human;
    world_rejected(binding::Result::noAuthenticatedRoute, now);
    world_fixture(now); fixture.localSource = false;
    world_rejected(binding::Result::noLocalRouteSource, now);
    world_fixture(now); fixture.replaceRouteDuringCapture = true;
    world_rejected(binding::Result::changed, now);
    world_fixture(now); fixture.worldChanges = true;
    world_rejected(binding::Result::changed, now);
    world_fixture(now); fixture.nativeChanges = true;
    world_rejected(binding::Result::changed, now);
    world_fixture(now); fixture.creatorChanges = true;
    world_rejected(binding::Result::changed, now);
    world_fixture(now); fixture.routeChanges = true;
    world_rejected(binding::Result::changed, now);
    world_fixture(now); fixture.lineageChanges = true;
    world_rejected(binding::Result::changed, now);

    CHECK(!binding::validate_world({}, now));
    world_fixture(GetTickCount64());
    mp::InvitationPreflightObservation invitation{};
    invitation.requestGeneration = 10;
    binding::trace_invitation_world(invitation);
    CHECK(fixture.logs == 1 && fixture.inviteChecks == 2 && fixture.sawWorldInvite);
    world_fixture(GetTickCount64());
    fixture.invalidateInviteDuringCapture = true;
    binding::trace_invitation_world(invitation);
    CHECK(fixture.logs == 0 && fixture.inviteChecks == 2);
}

void world_probe_tests() {
    const auto now = GetTickCount64();
    world_fixture(now);
    fixture.worldProbeEnabled = true;
    fixture.creator.destination.packageName[0] = 't';
    fixture.creator.destination.packageNameLength = 1;
    fixture.creator.destination.activityIndex = 7;
    mp::InvitationPreflightObservation invitation{};
    invitation.requestGeneration = 10;
    invitation.companionGeneration = 11;
    invitation.deadline = now + mp::kWorldProbeTimeoutMs;
    binding::trace_invitation_world(invitation);
    CHECK(fixture.probe.nonce[0] != '\0');

    mp::WorldProbeEvent reply{};
    reply.kind = mp::WorldProbeKind::ready;
    reply.token = fixture.probe;
    reply.generation = invitation.companionGeneration;
    reply.deadline = invitation.deadline;
    ++reply.token.nonce[0];
    binding::service_world_probe(reply);
    CHECK(!fixture.sawBothWorlds);
    reply.token = fixture.probe;
    binding::service_world_probe(reply);
    CHECK(fixture.sawBothWorlds);
    CHECK(fixture.playerSourceObserved);
    CHECK(fixture.handoff.opens == 0); // The test destination is outside the Tower.

    fixture.sawBothWorlds = false;
    binding::trace_invitation_world(invitation);
    ++fixture.world.generation;
    binding::service_world_probe(reply);
    CHECK(!fixture.sawBothWorlds);

    mp::WorldProbeEvent incoming = reply;
    incoming.kind = mp::WorldProbeKind::request;
    incoming.destination = {{'t'}, 7, fixture.creator.reportedRegion};
    binding::service_world_probe(incoming);
    CHECK(fixture.guestReplied && fixture.guestReady);
    ++incoming.destination.region;
    binding::service_world_probe(incoming);
    CHECK(fixture.guestReplied && !fixture.guestReady);

    --incoming.destination.region;
    fixture.wrongSourceReceipt = true;
    binding::service_world_probe(incoming);
    CHECK(fixture.missingIdentityObserved);
    fixture.wrongSourceReceipt = false;
    fixture.missingAccount = true;
    binding::service_world_probe(incoming);
    CHECK(fixture.incompleteIdentityObserved);
    fixture.missingAccount = false;
    fixture.sourceConnect = false;
    binding::service_world_probe(incoming);
    CHECK(fixture.missingConnectObserved);
    fixture.sourceConnect = true;
    fixture.replaceSourceReceipt = true;
    fixture.sourceReceiptReads = 0;
    binding::service_world_probe(incoming);
    CHECK(fixture.changedSourceObserved);

    world_fixture(GetTickCount64());
    constexpr std::string_view tower = "city_tower_social_d2";
    std::copy(tower.begin(), tower.end(), fixture.creator.destination.packageName.begin());
    fixture.creator.destination.packageNameLength = static_cast<std::uint8_t>(tower.size());
    fixture.creator.destination.activityIndex = 20;
    incoming.destination = {};
    std::copy(tower.begin(), tower.end(), incoming.destination.package.begin());
    incoming.destination.activity = 20;
    incoming.destination.region = fixture.creator.reportedRegion;
    binding::service_world_probe(incoming);
    CHECK(fixture.handoff.opens == 1 && fixture.guestReady);
    fixture.sourceConnect = false;
    binding::service_world_probe(incoming);
    CHECK(fixture.handoff.opens == 1 && fixture.missingConnectObserved);
}

std::uint64_t accept_tower_invite() {
    const auto now = GetTickCount64();
    world_fixture(now);
    constexpr std::string_view name = "city_tower_social_d2";
    std::copy(name.begin(), name.end(), fixture.creator.destination.packageName.begin());
    fixture.creator.destination.packageNameLength = static_cast<std::uint8_t>(name.size());
    fixture.creator.destination.activityIndex = 20;
    mp::WorldProbeEvent request{};
    request.kind = mp::WorldProbeKind::request;
    request.token.ticket[0] = 'A';
    request.token.nonce[0] = 'B';
    request.deadline = now + mp::kWorldProbeTimeoutMs;
    std::copy(name.begin(), name.end(), request.destination.package.begin());
    request.destination.activity = fixture.creator.destination.activityIndex;
    request.destination.region = fixture.creator.reportedRegion;
    binding::service_world_probe(request);
    CHECK(fixture.guestReplied && fixture.guestReady);
    CHECK(fixture.handoff.opens == 1 && fixture.handoff.ingress != nullptr);
    CHECK(tower::status("A") != nullptr && tower::status("C") == nullptr);
    return now;
}

void queue_remote_player(std::uint64_t machine = 0x1002) {
    const mp::tower_player::Publication partner{{machine, -1, -1, 12, 3, 14, 15}, {}};
    mp::tower_player::Bytes bytes{};
    CHECK(mp::tower_player::encode(partner, bytes));
    fixture.handoff.incoming.push_back(make_frame(mp::WorldFrameKind::publication, bytes));
}

void paired_tower_tests() {
    auto now = accept_tower_invite();
    auto& transport = fixture.handoff;
    tower::service(now);
    CHECK(transport.outgoing.empty());
    transport.canSend = true;
    queue_remote_player();
    const std::array<std::uint8_t, 3> peerEarly{3, 9, 255};
    const std::array<std::uint8_t, 3> peerEarlySecond{8, 7, 6};
    transport.incoming.push_back(make_frame(mp::WorldFrameKind::datagram, peerEarly));
    transport.incoming.push_back(make_frame(mp::WorldFrameKind::datagram, peerEarlySecond));
    tower::service(now + 1);
    CHECK(transport.stages == 1 && transport.slot && transport.address);
    CHECK(transport.peer.human.identity.memberKey == 0x1002 && transport.peer.human.identity.field3 == 12
        && transport.peer.human.identity.accountSoid == 3);
    CHECK(transport.alias[0] == std::byte{127} && transport.alias[1] == std::byte{64}
        && transport.peer.human.address == transport.alias);
    CHECK(transport.outgoing.size() == 1 && transport.outgoing[0].kind == mp::WorldFrameKind::publication);
    const auto& sent = transport.outgoing[0];
    mp::tower_player::Publication own{};
    CHECK(mp::tower_player::decode(std::span(sent.bytes).first(sent.size), own));
    CHECK(own.identity.memberKey == fixture.world.creatorMachineId && own.identity.joinIdentity == 2);
    CHECK(transport.delivered.empty()); // The first two remote datagrams wait for the local game.

    using Outcome = endpoint::RoutedIngressResult;
    std::array<std::uint8_t, mp::kWorldFrameMaxBytes> localData{};
    for (std::size_t i = 0; i < localData.size(); ++i) localData[i] = static_cast<std::uint8_t>(i);
    const auto packet = std::as_bytes(std::span(localData));
    const resolver::AuthenticatedRoute human{{fixture.route.handle.owner, 14}, fixture.route.source,
        resolver::RoutePurpose::human, transport.address};
    CHECK(transport.ingress(fixture.route, packet, now + 2) == Outcome::unhandled);
    auto wrong = human;
    ++wrong.peerAddress.generation;
    CHECK(transport.ingress(wrong, packet, now + 2) == Outcome::rejected);
    wrong = human;
    wrong.source.address = 0xC0A80103; // A paired remote host still isn't the local game socket.
    CHECK(transport.ingress(wrong, packet, now + 2) == Outcome::rejected);
    CHECK(transport.ingress(human, packet, now + 2) == Outcome::handled);
    wrong = human;
    --wrong.handle.generation;
    CHECK(transport.ingress(wrong, packet, now + 2) == Outcome::rejected);
    CHECK(transport.outgoing.size() == 2 && transport.outgoing[1].kind == mp::WorldFrameKind::datagram);
    CHECK(transport.outgoing[1].size == localData.size() && transport.outgoing[1].bytes == localData);

    const std::array<std::uint8_t, 2> peerLive{30, 177};
    transport.incoming.push_back(make_frame(mp::WorldFrameKind::datagram, peerLive));
    tower::service(now + 3);
    CHECK(transport.deliveredRoute.handle == human.handle && transport.deliveredRoute.peerAddress == human.peerAddress);
    CHECK(transport.delivered.size() == 3 && transport.delivered[0].size == peerEarly.size());
    CHECK(std::ranges::equal(peerEarly, std::span(transport.delivered[0].bytes).first(peerEarly.size())));
    CHECK(std::ranges::equal(peerEarlySecond, std::span(transport.delivered[1].bytes).first(peerEarlySecond.size())));
    CHECK(std::ranges::equal(peerLive, std::span(transport.delivered[2].bytes).first(peerLive.size())));

    auto successor = human;
    ++successor.handle.generation;
    successor.source.port += 2;
    wrong = successor;
    wrong.source.address = 0xC0A80103;
    CHECK(transport.ingress(wrong, packet, now + 4) == Outcome::rejected);
    CHECK(!transport.releasedContext);
    CHECK(transport.ingress(successor, packet, now + 4) == Outcome::handled);
    CHECK(transport.releasedContext == human.handle);
    CHECK(transport.ingress(human, packet, now + 4) == Outcome::rejected);
    transport.incoming.push_back(make_frame(mp::WorldFrameKind::datagram, peerLive));
    tower::service(now + 5);
    CHECK(transport.deliveredRoute.handle == successor.handle && transport.deliveredRoute.source.port == successor.source.port);

    const auto firstDeadline = transport.peer.deadline;
    tower::service(now + 500);
    CHECK(transport.renewals == 1 && transport.peer.deadline > firstDeadline);
    CHECK(transport.ingress(successor, packet, transport.peer.deadline) == Outcome::rejected);
    transport.channelCurrent = false;
    CHECK(transport.ingress(successor, packet, now + 501) == Outcome::rejected);
    tower::service(now + 501);
    CHECK(transport.closes == 1 && transport.retirements == 1 && transport.revocations == 1);
    CHECK(tower::status() == nullptr && !transport.address && !transport.slot);

    now = accept_tower_invite();
    transport.canSend = true;
    queue_remote_player(fixture.creator.memberKey);
    tower::service(now);
    CHECK(transport.stages == 0 && transport.revocations == 0 && transport.closes == 1);

    now = accept_tower_invite();
    transport.canSend = true;
    transport.allowStage = false;
    queue_remote_player();
    tower::service(now);
    CHECK(transport.stages == 1 && transport.revocations == 1 && transport.closes == 1);
    CHECK(transport.retirements == 0 && !transport.address && !transport.slot);

    now = accept_tower_invite();
    transport.canSend = true;
    queue_remote_player();
    tower::service(now);
    CHECK(transport.slot && transport.address);
    ++fixture.world.generation;
    tower::service(now + 500);
    CHECK(transport.closes == 1 && transport.retirements == 1 && transport.revocations == 1);
    CHECK(transport.renewals == 0);

    now = accept_tower_invite();
    transport.canSend = true;
    queue_remote_player();
    tower::service(now);
    auto stable = human;
    stable.peerAddress = transport.address;
    CHECK(transport.ingress(stable, packet, now + 1) == Outcome::handled);
    fixture.collectFails = true;
    transport.incoming.push_back(make_frame(mp::WorldFrameKind::datagram, peerLive));
    tower::service(now + 500);
    CHECK(transport.closes == 0 && transport.renewals == 0);
    CHECK(transport.ingress(stable, packet, now + 501) == Outcome::rejected);
    CHECK(transport.delivered.empty());
    fixture.collectFails = false;
    tower::service(now + 502);
    CHECK(transport.closes == 0 && transport.renewals == 1 && transport.delivered.size() == 1);
    CHECK(transport.ingress(stable, packet, now + 503) == Outcome::handled);

    fixture.count = 1; // The same creator still owns its route, but its Guardian has one witness.
    tower::service(now + 950);
    CHECK(transport.closes == 0 && transport.renewals == 1);
    tower::service(now + 1'800);
    CHECK(transport.closes == 1 && transport.retirements == 1 && transport.revocations == 1);
}

void player_wire_tests() {
    namespace player = mp::tower_player;
    const player::Publication actual{{100, -1, -600, 200, 300, 400, 500},
        {32, 0, true, true, {0, 0x12345678, 56, -1, 2, true}, {}}};
    player::Bytes bytes{};
    CHECK(player::encode(actual, bytes));
    CHECK(bytes[0] == 1 && bytes[1] == 7 && bytes[2] == 32 && bytes[3] == 0);
    player::Publication parsed{};
    CHECK(player::decode(bytes, parsed) && parsed == actual);
    const auto member = player::member(parsed);
    CHECK(member.present && member.identity.memberKey == 100 && member.identity.field3 == 200
        && member.identity.accountSoid == 300 && member.identity.field5 == 400);
    CHECK(member.hasSynchronizationToken && member.synchronizationToken == 0
        && member.currentLeg.regionIndex == 56 && !member.pendingLeg.present);
    CHECK(!player::decode(std::span(bytes).first(bytes.size() - 1), parsed) && parsed == actual);
    bytes[1] |= 0x80;
    CHECK(!player::decode(bytes, parsed) && parsed == actual);
    auto missingIdentity = actual;
    missingIdentity.identity.joinIdentity = 0;
    CHECK(!player::encode(missingIdentity, bytes));
    auto nonCanonical = actual;
    nonCanonical.region.pendingLeg.sliceSetHash = 1;
    CHECK(!player::encode(nonCanonical, bytes));
}
} // namespace

namespace dawn::server::bap {
bool snapshot_current_creator_activity(CreatorActivitySnapshot& output) noexcept {
    ++fixture.creatorCalls; output = {};
    if (!fixture.creatorAvailable) return false;
    output = fixture.creator; return true;
}
bool snapshot_creator_activity(state::activity::BindingKey requested, CreatorActivitySnapshot& output) noexcept {
    output = {};
    if (!fixture.creatorAvailable || requested != fixture.creator.binding) return false;
    output = fixture.creator;
    if (fixture.creatorChanges) ++output.destination.activityIndex;
    return true;
}
bool snapshot_creator_control_route(state::activity::BindingKey creator,
    gameplay::resolution::AuthenticatedRoute& output) noexcept {
    output = {};
    if (!fixture.routeAvailable || creator != fixture.creator.binding) return false;
    output = fixture.route;
    ++fixture.worldRouteReads;
    if (fixture.replaceRouteDuringCapture && fixture.worldRouteReads >= 2) ++output.handle.generation;
    return true;
}
bool snapshot_creator_client_identity(state::activity::BindingKey creator,
                                      LocalClientIdentitySnapshot& output) noexcept {
    output = {};
    if (creator != fixture.creator.binding) return false;
    output.binding = creator;
    output.lineage = fixture.creator.lineage;
    auto& publication = output.publication;
    publication.activity = fixture.creator.lineage.bound;
    publication.hostRegion = fixture.creator.hostRegion;
    publication.receipt.revision = 1;
    publication.receipt.raw = {fixture.creator.memberKey, -1, -1, 2, 3, 4, 5};
    if (++fixture.sourceReceiptReads > 1 && fixture.replaceSourceReceipt) ++publication.receipt.revision;
    if (fixture.wrongSourceReceipt) ++publication.hostRegion.generation.value;
    if (fixture.missingAccount) publication.receipt.raw.accountSoid = 0;
    return true;
}
bool stage_paired_world_member(const CreatorActivitySnapshot& creator, const gameplay::resolution::AuthenticatedRoute& control,
                             const mp::world_roster::Peer& peer, mp::world_roster::SlotHandle& out) noexcept {
    auto& transport = fixture.handoff;
    ++transport.stages;
    CHECK(creator == fixture.creator && control.handle == fixture.route.handle);
    CHECK(peer.registeredAddress == transport.address && !transport.slot);
    if (!transport.allowStage) return false;
    transport.peer = peer;
    out = transport.slot = {8, 2};
    return true;
}
bool renew_paired_world_member(state::activity::BindingKey binding,
                              mp::world_roster::SlotHandle slot, std::uint64_t deadline) noexcept {
    auto& transport = fixture.handoff;
    CHECK(binding == fixture.creator.binding && slot == transport.slot);
    CHECK(deadline > transport.peer.deadline);
    transport.peer.deadline = deadline;
    ++transport.renewals;
    return true;
}
bool retire_paired_world_member(state::activity::BindingKey binding, mp::world_roster::SlotHandle slot) noexcept {
    auto& transport = fixture.handoff;
    CHECK(binding == fixture.creator.binding && slot == transport.slot && transport.address);
    transport.slot = {};
    ++transport.retirements;
    return true;
}
}
namespace dawn::server::transport::process_socket {
bool udp_source_in_current_process(const state::gameplay::Endpoint& source) noexcept {
    return fixture.localSource && source.address == 0x7F000001 && source.port != 0;
}
}
namespace dawn::server::gameplay {
bool acquire_advertisement_observation(state::activity::ActivityInstanceKey, std::int32_t,
    AdvertisedActivityObservation& output, group::HostActivityLineageLease& lease) noexcept {
    output = fixture.advertisement; lease = fixture.lineage;
    if (lease.pinned) ++fixture.pins;
    return fixture.advertisementAvailable;
}
}
namespace dawn::server::gameplay::group {
bool validate_host_activity_lineage(const HostActivityLineageLease& lease) noexcept {
    ++fixture.lineageChecks;
    return lease.pinned && !(fixture.lineageChanges && fixture.lineageChecks >= 2);
}
void release_host_activity_lineage(HostActivityLineageLease& lease) noexcept {
    if (lease.pinned) ++fixture.releases;
    lease = {};
}
}
namespace dawn::server::gameplay::resolution {
bool lookup_authenticated_route(state::activity::AuthenticationKey, AuthenticatedRoute& output) noexcept {
    output = {};
    if (!fixture.routeAvailable) return false;
    output = fixture.route; return true;
}
bool validate_authenticated_route(const AuthenticatedRoute&) noexcept { return !fixture.routeChanges; }
bool register_peer_address(state::activity::AuthenticationKey owner, std::span<const std::byte> address,
                           PeerAddressHandle& out) noexcept {
    auto& transport = fixture.handoff;
    CHECK(owner == fixture.route.handle.owner && !transport.address);
    CHECK(address.size() == transport.alias.size());
    std::copy(address.begin(), address.end(), transport.alias.begin());
    out = transport.address = {owner, 7};
    return true;
}
bool release_route(RouteHandle route) noexcept {
    fixture.handoff.releasedContext = route;
    return true;
}
bool revoke_peer_address(PeerAddressHandle address) noexcept {
    auto& transport = fixture.handoff;
    CHECK(transport.address == address && !transport.slot);
    transport.address = {};
    ++transport.revocations;
    return true;
}
}
namespace dawn::server::gameplay::endpoint {
bool register_routed_consumer(RoutedConsumer consumer) noexcept {
    CHECK(consumer != nullptr);
    fixture.handoff.ingress = consumer;
    return true;
}
void unregister_routed_consumer(RoutedConsumer consumer) noexcept {
    CHECK(!fixture.handoff.ingress || fixture.handoff.ingress == consumer);
    fixture.handoff.ingress = nullptr;
}
RoutedSendResult send_resolved_on_route(const resolution::AuthenticatedRoute& route,
                                      std::span<const std::byte> payload) noexcept {
    auto& transport = fixture.handoff;
    CHECK(route.peerAddress == transport.address && transport.slot);
    transport.deliveredRoute = route;
    const auto bytes = std::span(reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size());
    transport.delivered.push_back(make_frame(mp::WorldFrameKind::datagram, bytes));
    return RoutedSendResult::sent;
}
state::gameplay::Endpoint advertised() noexcept { return {0x7F000001, 30976}; }
}
namespace dawn::server::gameplay::peer {
bool snapshot_resolved_connect(const resolution::AuthenticatedRoute& route, ResolvedConnectObservation& output) noexcept {
    output = {};
    if (!fixture.sourceConnect || route.handle != fixture.route.handle) return false;
    output.remoteAddress.back() = std::byte{6};
    return true;
}
}
namespace dawn::client::hooks::bootflow::native_identity_observation {
bool enabled() noexcept { return fixture.enabled; }
bool collect(std::span<observation::Observation> output, std::uint64_t, std::size_t& count) noexcept {
    ++fixture.collectCalls;
    for (auto& row : output) row = {};
    count = 0;
    if (fixture.collectFails || fixture.count > output.size()) return false;
    for (std::size_t index = 0; index < fixture.count; ++index) output[index] = fixture.observations[index];
    count = fixture.count;
    if (fixture.nativeChanges && fixture.collectCalls >= 2) ++output[0].generation;
    return true;
}
}
namespace dawn::client::hooks::bootflow::native_replication_observer {
bool snapshot_world_connection(std::uint64_t creator, std::uint64_t control, WorldConnection& output) noexcept {
    output = {};
    if (creator != fixture.world.creatorMachineId || control != fixture.world.controlMachineId) return false;
    output = fixture.world;
    ++fixture.worldReads;
    if (fixture.worldChanges && fixture.worldReads >= 2) ++output.generation;
    return true;
}
}
namespace dawn::core::multiplayer {
bool validate_traced_invitation_preflight(const InvitationPreflightObservation& observed) noexcept {
    ++fixture.inviteChecks;
    return observed.requestGeneration == 10 && !(fixture.invalidateInviteDuringCapture && fixture.inviteChecks == 2);
}
bool request_world_probe(const InvitationPreflightObservation&, const WorldDestination& destination,
                         WorldProbeToken& output) noexcept {
    if (!fixture.worldProbeEnabled || destination.package[0] != 't') return false;
    fixture.probe.ticket[0] = 'A';
    fixture.probe.nonce[0] = 'B';
    output = fixture.probe;
    return true;
}
bool respond_world_probe(const WorldProbeEvent&, bool ready) noexcept {
    fixture.guestReplied = true;
    fixture.guestReady = ready;
    return true;
}
bool open_world_handoff(const WorldProbeEvent& event) noexcept {
    auto& transport = fixture.handoff;
    CHECK(!transport.channelCurrent);
    transport.token = event.token;
    transport.channelCurrent = true;
    ++transport.opens;
    return true;
}
bool world_handoff_current(const WorldProbeToken& token) noexcept {
    return fixture.handoff.channelCurrent && fixture.handoff.token == token;
}
bool send_world_frame(const WorldProbeToken& token, WorldFrameKind kind, std::span<const std::uint8_t> bytes) noexcept {
    if (!world_handoff_current(token) || !fixture.handoff.canSend) return false;
    fixture.handoff.outgoing.push_back(make_frame(kind, bytes));
    return true;
}
bool take_world_frame(const WorldProbeToken& token, WorldFrame& frame) noexcept {
    auto& incoming = fixture.handoff.incoming;
    if (!world_handoff_current(token) || incoming.empty()) return false;
    frame = incoming.front();
    incoming.pop_front();
    return true;
}
void close_world_handoff(const WorldProbeToken& token) noexcept {
    auto& transport = fixture.handoff;
    CHECK(token == transport.token);
    transport.channelCurrent = false;
    transport.incoming.clear();
    ++transport.closes;
}
}
namespace dawn::core::log {
void write(Channel, Level, std::string_view line) noexcept {
    ++fixture.logs;
    if (line == "ev=world_activity_binding stage=accepted_invite result=observed admission=0")
        fixture.sawWorldInvite = true;
    if (line == "ev=world_probe stage=host result=both_worlds_observed admission=0")
        fixture.sawBothWorlds = true;
    if (line.starts_with("ev=world_player_source stage=host result=observed netaddr_method=6"))
        fixture.playerSourceObserved = true;
    if (line.starts_with("ev=world_player_source stage=guest result=no_identity_receipt"))
        fixture.missingIdentityObserved = true;
    if (line.starts_with("ev=world_player_source stage=guest result=incomplete_identity"))
        fixture.incompleteIdentityObserved = true;
    if (line.starts_with("ev=world_player_source stage=guest result=no_resolved_connect"))
        fixture.missingConnectObserved = true;
    if (line.starts_with("ev=world_player_source stage=guest result=changed_during_capture"))
        fixture.changedSourceObserved = true;
}
}

int main() {
    boundary_tests(); lifetime_tests(); world_binding_tests(); world_probe_tests(); player_wire_tests(); paired_tower_tests();
    CHECK(SetEnvironmentVariableW(L"DAWN_ACTIVITY_BINDING_TRACE", nullptr) != FALSE);
    reset(); binding::service(100); binding::reset();
    CHECK(fixture.creatorCalls == 0 && fixture.logs == 0);
    std::printf("PASS: %u activity binding and paired Tower controller checks\n", checks);
}
