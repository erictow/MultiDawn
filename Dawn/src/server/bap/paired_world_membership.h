#pragma once

#include "../../core/multiplayer/world_roster_projection.h"
#include "runtime.h"

namespace dawn::server::bap {

/** The handoff owner supplies a verified peer, retains the registration, and revokes it on teardown. */
[[nodiscard]] bool stage_paired_world_member(
    const CreatorActivitySnapshot& creator, const gameplay::resolution::AuthenticatedRoute& control,
    const core::multiplayer::world_roster::Peer& peer, core::multiplayer::world_roster::SlotHandle& slot) noexcept;
[[nodiscard]] bool retire_paired_world_member(state::activity::BindingKey creator,
    core::multiplayer::world_roster::SlotHandle slot) noexcept;
[[nodiscard]] bool renew_paired_world_member(state::activity::BindingKey creator,
    core::multiplayer::world_roster::SlotHandle slot, std::uint64_t deadline) noexcept;

struct Session;

/** BAP lock held by the calling transaction throughout projection and commit. */
[[nodiscard]] bool project_paired_world_members_locked(const Session& session, state::activity::HostRegionKey region,
    middleware::bap::activity_message::replicate_membership::MembershipSnapshot& wire) noexcept;
[[nodiscard]] bool paired_world_membership_due_locked(const Session& session, std::uint64_t now) noexcept;
[[nodiscard]] bool paired_world_frame_current_locked(const Session& session, std::uint32_t remoteSlots) noexcept;
void settle_paired_world_membership_locked(const Session& session, std::uint32_t remoteSlots) noexcept;

} // namespace dawn::server::bap
