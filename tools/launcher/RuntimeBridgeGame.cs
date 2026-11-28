using System;
using System.Globalization;
using System.IO;
using System.Threading.Tasks;

namespace MultiDawn.Launcher
{
    internal sealed partial class RuntimeBridge
    {
        private const int MaximumGamePipeFrame = 2112, MaximumGamePayload = 1500;

        private static int NativeFrameLimit(string message)
        {
            return message != null && (message.StartsWith("GAME1_P ", StringComparison.Ordinal)
                || message.StartsWith("GAME1_D ", StringComparison.Ordinal)) ? MaximumGamePipeFrame : 1024;
        }

        private static ulong GameSequence(string text, string payload)
        {
            ulong sequence;
            if (!UInt64.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out sequence)
                || sequence == 0 || sequence.ToString(CultureInfo.InvariantCulture) != text
                || payload.Length == 0 || payload.Length > 4 * ((MaximumGamePayload + 2) / 3))
                throw new IOException("Invalid game datagram envelope.");
            byte[] data;
            try { data = Convert.FromBase64String(payload); }
            catch (FormatException) { throw new IOException("Invalid game datagram encoding."); }
            if (data.Length == 0 || data.Length > MaximumGamePayload || Convert.ToBase64String(data) != payload)
                throw new IOException("Invalid game datagram encoding.");
            return sequence;
        }

        private static bool GameData(string verb) { return verb == "P" || verb == "D"; }

        private bool CurrentGameLocked(WorldProbe attempt, string ticket, string nonce)
        {
            if (attempt == null || attempt != worldProbe || !attempt.Ready || attempt.Closed
                || !CurrentNativeLocked(attempt.Connection) || !attempt.Connection.GameCapable
                || remoteGameEpoch != remoteEpoch || !remoteRunning || !attempt.Invite.Active
                || attempt.Invite.Context.PeerEpoch != remoteEpoch || attempt.Invite.Context.PeerId != remoteId
                || attempt.Invite.Ticket != ticket || attempt.Nonce != nonce) return false;
            if (attempt.Opened) return true;
            long now = clock();
            return now >= attempt.Started && now - attempt.Started < WorldProbeLifetimeMilliseconds
                && WorldInviteLocked(attempt.Connection, ticket, attempt.Invite.Outgoing) == attempt.Invite;
        }

        private Task GameReceived(long generation, string source, string message)
        {
            // Order game traffic after all preceding invite/runtime controls and wait for
            // the local pipe before reading another game frame from this TCP connection.
            return Enqueue(delegate { return ReceivePeerGameAsync(generation, source, Split(message)); }, generation);
        }

        private async Task ReceivePeerGameAsync(long generation, string source, string[] fields)
        {
            if (fields.Length < 2) throw new IOException("Incomplete game message.");
            string verb = fields[1];
            bool data = GameData(verb);
            if ((data ? fields.Length != 8 : fields.Length != 6) || (!data && verb != "OPEN" && verb != "CLOSE")
                || !InviteLedger.Token(fields[2]) || !InviteLedger.Token(fields[3])
                || !InviteLedger.Token(fields[4]) || !InviteLedger.Token(fields[5]))
                throw new IOException("Invalid peer game message.");
            ulong sequence = data ? GameSequence(fields[6], fields[7]) : 0;
            WorldProbe attempt; bool needsOpen;
            lock (sync) {
                attempt = worldProbe;
                if (!CurrentControl(generation, source) || !CurrentGameLocked(attempt, fields[2], fields[5])
                    || attempt.Invite.HostEpoch != fields[3] || attempt.Invite.GuestEpoch != fields[4]) return;
                if (verb == "OPEN") attempt.PeerOpen = true;
                else if (verb == "CLOSE") attempt.Closed = true;
                else if (!attempt.LocalOpen || !attempt.PeerOpen) return;
                needsOpen = data && !attempt.Opened;
            }
            if (verb == "CLOSE") {
                await TrySendNativeAsync(attempt.Connection, "GAME1_CLOSE " + attempt.NativeFields).ConfigureAwait(false);
                return;
            }
            // The other native can send its first publication just as our own OPEN is
            // completing. Both OPEN and data take the same pipe write gate.
            if (needsOpen) await DeliverGameAsync(attempt, "OPEN", 0, null).ConfigureAwait(false);
            await DeliverGameAsync(attempt, verb, sequence, data ? fields[7] : null).ConfigureAwait(false);
        }

        private async Task DeliverGameAsync(WorldProbe attempt, string verb, ulong sequence, string payload)
        {
            NativeConnection target = attempt.Connection;
            await target.Writes.WaitAsync(cancellation).ConfigureAwait(false);
            try {
                Task write;
                lock (sync) {
                    if (!CurrentGameLocked(attempt, attempt.Invite.Ticket, attempt.Nonce) || !attempt.PeerOpen || !attempt.LocalOpen) return;
                    if (verb == "OPEN") {
                        if (attempt.Opened) return;
                        attempt.Opened = true;
                    } else {
                        if (!attempt.Opened) throw new IOException("Game datagram arrived before the mutual open.");
                        if (attempt.Received == UInt64.MaxValue || sequence != attempt.Received + 1)
                            throw new IOException("Invalid incoming game sequence.");
                        attempt.Received = sequence;
                    }
                    string message = "GAME1_" + verb + " " + attempt.NativeFields;
                    if (payload != null) message += " " + sequence.ToString(CultureInfo.InvariantCulture) + " " + payload;
                    write = WriteFrameCoreAsync(target.Pipe, message, cancellation);
                }
                await write.ConfigureAwait(false);
            }
            catch (IOException) { target.Pipe.Dispose(); throw; }
            catch (ObjectDisposedException) { target.Pipe.Dispose(); throw new IOException("Game companion disconnected."); }
            finally { target.Writes.Release(); }
        }

        private async Task ReceiveNativeGameAsync(NativeConnection connection, string[] fields)
        {
            if (fields[0] == "GAME1_CAP" && fields.Length == 1) {
                lock (sync) {
                    if (!CurrentNativeLocked(connection) || !connection.WorldProbeCapable || connection.GameCapable) return;
                    connection.GameCapable = true;
                }
                await PublishProfileAsync().ConfigureAwait(false);
                return;
            }
            string verb = fields[0].Substring("GAME1_".Length);
            bool data = GameData(verb);
            if ((data ? fields.Length != 5 : fields.Length != 3) || (!data && verb != "OPEN" && verb != "CLOSE")
                || !InviteLedger.Token(fields[1]) || !InviteLedger.Token(fields[2]))
                throw new IOException("Invalid native game message.");
            ulong sequence = data ? GameSequence(fields[3], fields[4]) : 0;
            WorldProbe attempt;
            lock (sync) {
                attempt = worldProbe;
                if (!CurrentNativeLocked(connection) || !CurrentGameLocked(attempt, fields[1], fields[2])
                    || attempt.Connection != connection) return;
                if (verb == "OPEN") {
                    if (attempt.LocalOpen) return;
                    attempt.LocalOpen = true;
                } else if (verb == "CLOSE") attempt.Closed = true;
                else {
                    if (!attempt.Opened) return;
                    if (attempt.Sent == UInt64.MaxValue || sequence != attempt.Sent + 1) throw new IOException("Invalid outgoing game sequence.");
                    attempt.Sent = sequence;
                }
            }
            string message = "GAME1 " + verb + " " + attempt.ProtectedFields;
            if (data) message += " " + fields[3] + " " + fields[4];
            await session.SendGameAsync(message, connection.Generation).ConfigureAwait(false);
            if (verb == "OPEN") await DeliverGameAsync(attempt, verb, 0, null).ConfigureAwait(false);
        }
    }
}
