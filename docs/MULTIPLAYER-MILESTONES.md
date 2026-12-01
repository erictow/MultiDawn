# Multiplayer milestones

These are the remaining gameplay milestones. Acceptance requires in-game tests.

| Milestone | Target | Acceptance |
| --- | --- | --- |
| 3 | Two players | The host and guest share one Tower instance and see each other's Guardian move. Each player keeps their local profile and save. |
| 4 | Full fireteam | The host and two guests share an activity and see both other players move. Players can join and leave while the other fireteam members stay connected. |
| 5 | Six-player raid compatibility | Six Guardians enter and complete the same raid together. Combat, raid mechanics, objectives, death, revives and encounter transitions synchronize. Each player keeps their local profile and save. |

Milestone 3 is the current implementation target. Build `5d72d292` uses
**Launch native test** to attempt a Tower invitation handoff. Two-PC movement
verification is pending.
The launcher keeps regular multiplayer Play disabled during these tests.

Each PC keeps its account, inventory, local profile service and saves. The host
owns the shared activity. Guests must not replace the host's account or disable
their entire local backend when changing gameplay hosts.

Native membership storage now reserves up to six human identities plus one
control host. This preserves future capacity without advertising six-player
support. The separate BAP type-12 encoder can represent those six humans with
stable slots and per-human tokens; its offline tests do not activate admission
or replication. See [additional-human BAP membership](REMOTE-HUMAN-MEMBERSHIP.md).
Three maximum-width human gameplay membership rows fit the current tested queue;
six require further transport work. The current association table holds four
endpoints, and the reliable outbound queue holds 24 fragments of 32 bytes. A
maximum-width six-human membership body measures 1,048 bytes and is refused by
the current writer and queue. An offline sender now stages that body and feeds
its 33 fragments into the existing 24-entry send queue as acknowledgements
retire the prefix. This uses the same framing and acknowledgement code as the
live transport. An offline receiver assembles all 33 by draining contiguous
fragments from the existing 32-slot reorder window while awaiting the final
fragment. The existing live receiver still stops at 32. Integrating the new
assembler requires a per-link lifetime and acknowledgement policy for duplicates
and out-of-window fragments. Archived-game receiver support still needs a live
check before the longer message can be used for gameplay.

Launcher pairing, native social presence and invitation controls also currently
have one-partner assumptions. They must gain per-player connections and state
for Milestone 4. The [activity handoff design](LOCAL-PROFILE-ACTIVITY-HANDOFF.md)
and [identity correspondence notes](IDENTITY-ACTIVITY-CORRELATION.md) describe the
current runtime boundary.

For Milestone 3, the paired `f89bd0ad` run confirmed each game can spawn and
control its own Guardian. Build `5d72d292` connects the accepted invitation to
roster publication and packet forwarding. Validate live movement in both
directions on two PCs.

For Milestone 4, give each guest their own authenticated launcher connection,
invite and grant lifetime, route, and reliable queues. Keep surviving players'
slots stable across departure, and test disconnect and rejoin in a real
three-player activity. The current one-partner launcher remains the ceiling.

For Milestone 5, verify whether the archived game accepts the longer reliable
message. If its receiver cannot assemble that run, recover a native update
sequence that splits the roster into smaller valid publications. Confirm
capacity for five guests on their own routes before bringing up all six clients.
Use one authority for each shared encounter, with client movement and combat
inputs tied to the exact player and activity. Run a six-player raid with
encounter transitions, combat, death and revive, and a player leaving or
returning while each PC's save stays local.
