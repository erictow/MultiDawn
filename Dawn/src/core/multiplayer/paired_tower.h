#pragma once

#include "activity_binding.h"
#include "companion.h"
#include "tower_player_publication.h"

namespace dawn::core::multiplayer::paired_tower {

/** Called once the current local Guardian and the accepted invite's world probe agree. */
void begin(const WorldProbeEvent& event, const activity_binding::WorldObservation& world,
           const tower_player::Publication& player) noexcept;
void service(std::uint64_t now) noexcept;
void reset() noexcept;
/** Static display text for the current session or exact invitation. */
const char* status(std::string_view ticket = {}) noexcept;

} // namespace dawn::core::multiplayer::paired_tower
