#pragma once

#include <array>
#include <bit>
#include <cstdint>
#include <span>

#include "../../middleware/bap/activity_message/replicate_membership.h"
#include "../../middleware/encoding/byte_order.h"
#include "../../state/activity/membership/activity_membership_query.h"

namespace dawn::core::multiplayer::tower_player {

namespace wire = middleware::bap::activity_message::replicate_membership;
namespace order = middleware::encoding;
using RegionLeg = state::activity::membership::RegionLeg;

// GAME1 publication v1. Fixed byte order and size. A native address, transport
// credential, local pointer, account inventory or save is never a wire field.
using Bytes = std::array<std::uint8_t, 80>;
struct Publication {
    state::activity::membership::Identity identity{};
    state::activity::membership::MemberRegionState region{};
    friend constexpr bool operator==(const Publication&, const Publication&) noexcept = default;
};

inline bool valid_leg(const RegionLeg& leg) noexcept {
    if (!leg.present) return leg == RegionLeg{};
    return leg.sliceSetIndex >= -1 && leg.sliceSetIndex <= 1022 && leg.publicState >= -1
        && leg.publicState <= 2 && leg.auxState >= -1 && leg.auxState <= 2;
}

inline bool valid(const Publication& player) noexcept {
    const auto& id = player.identity;
    return id.memberKey && id.joinIdentity && id.joinIdentity != UINT64_MAX && id.accountSoid
        && id.opaqueSoid && id.opaqueSoid != UINT64_MAX && id.smallOpaque >= -1 && id.smallOpaque <= 1022
        && (player.region.hasTransitionToken || player.region.transitionToken == 0)
        && (player.region.hasSynchronizationToken || player.region.synchronizationToken == 0)
        && valid_leg(player.region.currentLeg) && valid_leg(player.region.pendingLeg);
}

inline void write_leg(std::span<std::byte, 14> bytes, const RegionLeg& leg) noexcept {
    order::write_u32_be(bytes.subspan<0,4>(), std::bit_cast<std::uint32_t>(leg.sliceSetIndex));
    order::write_u32_be(bytes.subspan<4,4>(), leg.sliceSetHash);
    order::write_u32_be(bytes.subspan<8,4>(), std::bit_cast<std::uint32_t>(leg.regionIndex));
    bytes[12] = static_cast<std::byte>(leg.publicState);
    bytes[13] = static_cast<std::byte>(leg.auxState);
}

inline RegionLeg read_leg(std::span<const std::byte, 14> bytes, bool present) noexcept {
    return {std::bit_cast<std::int32_t>(order::read_u32_be(bytes.subspan<0,4>())),
        order::read_u32_be(bytes.subspan<4,4>()),
        std::bit_cast<std::int32_t>(order::read_u32_be(bytes.subspan<8,4>())),
        std::bit_cast<std::int8_t>(bytes[12]), std::bit_cast<std::int8_t>(bytes[13]), present};
}

inline bool encode(const Publication& player, Bytes& output) noexcept {
    if (!valid(player)) return false;
    auto bytes = std::as_writable_bytes(std::span(output));
    const auto& region = player.region;
    bytes[0] = std::byte{1};
    bytes[1] = static_cast<std::byte>(region.hasTransitionToken | (region.hasSynchronizationToken << 1)
        | (region.currentLeg.present << 2) | (region.pendingLeg.present << 3));
    bytes[2] = static_cast<std::byte>(region.transitionToken);
    bytes[3] = static_cast<std::byte>(region.synchronizationToken);
    const auto& id = player.identity;
    order::write_u64_be(bytes.subspan<4,8>(), id.memberKey);
    order::write_u32_be(bytes.subspan<12,4>(), std::bit_cast<std::uint32_t>(id.smallOpaque));
    order::write_u32_be(bytes.subspan<16,4>(), std::bit_cast<std::uint32_t>(id.signedOpaque));
    order::write_u64_be(bytes.subspan<20,8>(), id.joinIdentity);
    order::write_u64_be(bytes.subspan<28,8>(), id.accountSoid);
    order::write_u64_be(bytes.subspan<36,8>(), id.opaqueSoid);
    order::write_u64_be(bytes.subspan<44,8>(), id.secondaryOpaque);
    write_leg(bytes.subspan<52,14>(), region.currentLeg);
    write_leg(bytes.subspan<66,14>(), region.pendingLeg);
    return true;
}

inline bool decode(std::span<const std::uint8_t> input, Publication& output) noexcept {
    if (input.size() != Bytes{}.size() || input[0] != 1 || input[1] > 15) return false;
    const auto bytes = std::as_bytes(input);
    Publication candidate{};
    candidate.identity = {order::read_u64_be(bytes.subspan<4,8>()),
        std::bit_cast<std::int32_t>(order::read_u32_be(bytes.subspan<12,4>())),
        std::bit_cast<std::int32_t>(order::read_u32_be(bytes.subspan<16,4>())),
        order::read_u64_be(bytes.subspan<20,8>()), order::read_u64_be(bytes.subspan<28,8>()),
        order::read_u64_be(bytes.subspan<36,8>()), order::read_u64_be(bytes.subspan<44,8>())};
    candidate.region = {input[2], input[3], (input[1] & 1) != 0, (input[1] & 2) != 0,
        read_leg(bytes.subspan<52,14>(), (input[1] & 4) != 0),
        read_leg(bytes.subspan<66,14>(), (input[1] & 8) != 0)};
    if (!valid(candidate)) return false;
    output = candidate;
    return true;
}

inline wire::RemoteHuman member(const Publication& player) noexcept {
    wire::RemoteHuman row{};
    const auto& id = player.identity;
    row.identity = {id.memberKey, id.smallOpaque, id.signedOpaque, id.joinIdentity,
                    id.accountSoid, id.opaqueSoid, id.secondaryOpaque};
    const auto leg = [](const RegionLeg& v) -> wire::RegionLeg {
        return {v.sliceSetIndex, v.sliceSetHash, v.regionIndex, v.publicState, v.auxState, v.present};
    };
    row.transitionToken = player.region.transitionToken;
    row.hasSynchronizationToken = player.region.hasSynchronizationToken;
    row.synchronizationToken = player.region.synchronizationToken;
    row.currentLeg = leg(player.region.currentLeg);
    row.pendingLeg = leg(player.region.pendingLeg);
    row.present = true;
    return row;
}

} // namespace dawn::core::multiplayer::tower_player
