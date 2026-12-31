using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SilentBridge.Core.Protocol;
using SilentBridge.Core.Session;
using SilentBridge.Core.Transfer;

if (args.Length != 5)
    throw new ArgumentException("Expected adb path, phone IPv4, PC IPv4, file bytes and drop offset (0 to disable).");

var phone = IPAddress.Parse(args[1]);
var pc = IPAddress.Parse(args[2]);
ulong size = ulong.Parse(args[3]);
ulong drop = ulong.Parse(args[4]);
if (size is 0 or > 7_000_000_000 || drop >= size) throw new ArgumentOutOfRangeException(nameof(size));

var root = Directory.CreateTempSubdirectory("relay-wifi-");
var identity = DeviceIdentityManager.CreateNeutralIdentityCertificate();
int? forwarded = null;
string AdbForward(string first, string second)
{
    using var process = Process.Start(new ProcessStartInfo(args[0]) {
        UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
        ArgumentList = { "-d", "forward", first, second }
    }) ?? throw new IOException("ADB forward did not start");
    string output = process.StandardOutput.ReadToEnd();
    process.WaitForExit();
    if (process.ExitCode != 0) throw new IOException("ADB forward failed");
    return output.Trim();
}
try
{
    if ((ulong)new DriveInfo(root.Root.FullName).AvailableFreeSpace < size * 2 + (1UL << 30))
        throw new IOException("Insufficient space for round trip");
    string path = Path.Combine(root.FullName, "fixture.bin");
    var random = new Random(1947);
    byte[] block = new byte[1024 * 1024];
    using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write))
    {
        for (ulong offset = 0; offset < size; offset += (ulong)block.Length)
        {
            random.NextBytes(block);
            file.Write(block, 0, (int)Math.Min((ulong)block.Length, size - offset));
        }
    }
    var source = new FileSourceDescriptor(path);
    var manifest = ((SourcePrepareResult.Resumable)Source.Prepare(source)).Manifest;
    Console.WriteLine($"Generated {size} bytes, SHA256 {Convert.ToHexStringLower(manifest.ExpectedFileSha256)}");
    var trust = new FileTrustStore(Path.Combine(root.FullName, "trust.json"));
    var journal = new Journal(new AtomicFileJournalDatabase(Path.Combine(root.FullName, "journal.json")));
    var pin = DeviceIdentityManager.ComputeFingerprintHex(identity);
    var start = new ProcessStartInfo(args[0]) {
        UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
        ArgumentList = {
            "-d", "shell", "am", "instrument", "-w", "-r",
            "-e", "class", "dev.silentbridge.DeviceWifiInstrumentedTest#roundTrip",
            "-e", "relayPcPin", pin, "-e", "relayPhone", phone.ToString(), "-e", "relayPc", pc.ToString(),
            "-e", "relaySize", size.ToString(), "-e", "relayDrop", drop.ToString(),
            "dev.silentbridge.test/androidx.test.runner.AndroidJUnitRunner"
        }
    };
    using var adb = Process.Start(start) ?? throw new IOException("ADB did not start");
    var ready = new TaskCompletionSource<string[]>(TaskCreationOptions.RunContinuationsAsynchronously);
    var log = Task.Run(async () => {
        bool ok = false;
        while (await adb.StandardOutput.ReadLineAsync() is string line)
        {
            if (line.StartsWith("INSTRUMENTATION_STATUS: relayEvent=READY "))
                ready.SetResult(line.Split(' ')[2..]);
            else if (line.Contains("relayEvent=") || line.StartsWith("INSTRUMENTATION_STATUS: stack=") || line.Contains("Caused by:"))
                Console.WriteLine(line.Replace(phone.ToString(), "[phone]").Replace(pc.ToString(), "[PC]"));
            if (line.Contains("OK (1 test)")) ok = true;
        }
        ready.TrySetException(new IOException("Phone ended before listening"));
        return ok;
    });
    string[] endpoint = await ready.Task.WaitAsync(TimeSpan.FromSeconds(30));
    int port = int.Parse(endpoint[0]);
    if (IPAddress.IsLoopback(phone))
    {
        port = int.Parse(AdbForward("tcp:0", $"tcp:{port}"));
        forwarded = port;
        Console.WriteLine("USB tunnel");
    }
    string phonePin = endpoint[1], invitation = endpoint[2];
    async Task<SslStream> Connect(bool enrollment)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        socket.Bind(new IPEndPoint(pc, 0));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await socket.ConnectAsync(phone, port, timeout.Token);
        var tls = new SslStream(new NetworkStream(socket, ownsSocket: true), false,
            (_, cert, _, _) => DeviceIdentityManager.VerifyPeerCertificate(cert, trust, enrollment, phonePin).Accepted);
        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
            TargetHost = phone.ToString(), ClientCertificates = new X509CertificateCollection { identity },
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck
        }, timeout.Token);
        if (!tls.IsMutuallyAuthenticated) throw new AuthenticationException("Missing client certificate");
        return tls;
    }

    using (var tls = await Connect(true))
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(32);
        var client = Convert.FromHexString(pin);
        Write(tls, new PairRequest(invitation, client, nonce), 1);
        var challenge = (PairChallenge)Read(tls);
        if (challenge.InvitationId != invitation || !challenge.DeviceCertSha256.SequenceEqual(Convert.FromHexString(phonePin)))
            throw new AuthenticationException("Invitation or peer mismatch");
        var hash = PairingCoordinator.ComputeTranscriptHash(invitation, client, challenge.DeviceCertSha256, nonce, challenge.ServerNonce);
        if (PairingCoordinator.GenerateSixDigitCode(hash) != challenge.VerificationCode)
            throw new AuthenticationException("Verification codes differ");
        Write(tls, new PairConfirm(invitation, true, hash), 2);
        if (Read(tls) is not PairResult { Paired: true }) throw new AuthenticationException("Pairing failed");
        trust.SavePeer(new PeerIdentity("phone", phonePin, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()));
        Console.WriteLine($"Paired over {tls.SslProtocol} with matching verification codes");
    }

    var timer = Stopwatch.StartNew();
    ulong resume = 0;
    while (true)
    {
        using var tls = await Connect(false);
        if (resume != 0)
        {
            Write(tls, new StatusQuery("outbound", manifest.ManifestSha256), 1);
            var status = (StatusReply)Read(tls);
            if (status.TransferId != "outbound" || status.DurableOffset != resume)
                throw new IOException("Unexpected resume checkpoint");
        }
        ulong last = resume;
        try
        {
            var result = await new Sender().SendFileAsync(source, manifest, "outbound", 1, resume,
                BridgeConstants.MaxWindowChunks, BridgeConstants.MaxWindowBytes,
                async (frame, ct) => await tls.WriteAsync(FrameCodec.EncodeFrame(frame), ct),
                async ct => {
                    var reply = await ReadAsync(tls, ct);
                    if (reply.Payload is ChunkAck ack) {
                        if (ack.DurableOffset / 268435456 != last / 268435456)
                            Console.WriteLine($"PC -> phone {ack.DurableOffset} bytes at {timer.Elapsed.TotalSeconds:F1}s");
                        last = ack.DurableOffset;
                    }
                    return reply;
                },
                (id, total) => {
                    journal.RecordOutboundBeforeOffer("phone", id, manifest.ManifestSha256, total, path);
                    return Task.CompletedTask;
                }, CancellationToken.None);
            if (!result.Completed) throw new InvalidDataException(result.Detail);
        }
        catch (IOException) when (drop > 0 && resume == 0 && last > 0 && last < drop)
        {
            resume = last;
            Console.WriteLine($"Session interrupted. Last durable byte {resume}. Waiting 60s before reconnect.");
            await Task.Delay(TimeSpan.FromSeconds(60));
            continue;
        }
        Console.WriteLine($"PC -> phone confirmed {size} bytes at {timer.Elapsed.TotalSeconds:F2}s");
        var offer = (Offer)Read(tls);
        if (offer.TotalBytes != size || !offer.ExpectedFileSha256.SequenceEqual(manifest.ExpectedFileSha256))
            throw new InvalidDataException("Return offer differs from fixture");
        var dest = root.CreateSubdirectory("return");
        var staging = dest.CreateSubdirectory("staging");
        var target = new TargetDirectory(dest.FullName, staging.FullName);
        var handle = ((ReserveResult.Reserved)Inbox.Reserve(offer, target)).Handle;
        journal.RecordStaging("phone", offer, handle);
        timer.Restart();
        ulong seq = 1;
        Write(tls, new OfferReply(offer.TransferId, OfferDecision.OfferAccept), seq++);
        using (var receiver = new Receiver(offer, handle,
            persistDurableOffset: offset => journal.AdvanceDurableOffset("phone", offer.TransferId, offset)))
        {
            while (true)
            {
                var frame = Read(tls);
                if (frame is Finish finish)
                {
                    if (receiver.FinalizeAndVerify(finish) is { } error) throw new IOException(error.ToString());
                    break;
                }
                var chunk = (ChunkData)frame;
                var progress = (AcceptChunkResult.Progress)receiver.AcceptChunk(chunk.TransferId, chunk.ChunkIndex,
                    chunk.OffsetBytes, chunk.Data, chunk.ChunkSha256);
                var ack = progress.Ack;
                if (ack.BytesWritten == ack.DurableOffset) Write(tls, ack, seq++);
                if (ack.DurableOffset > 0 && ack.DurableOffset % 268435456 == 0 && ack.BytesWritten == ack.DurableOffset)
                    Console.WriteLine($"Phone -> PC {ack.DurableOffset} bytes at {timer.Elapsed.TotalSeconds:F1}s");
            }
        }
        journal.RecordPrepared("phone", offer.TransferId, offer.ExpectedFileSha256);
        if (Inbox.PublishAtomically(handle, true) is not PublishResult.Published published)
            throw new IOException("Windows publication failed");
        using var readback = File.OpenRead(published.FinalPath);
        byte[] actual = SHA256.HashData(readback);
        if (!actual.SequenceEqual(manifest.ExpectedFileSha256) || (ulong)readback.Length != size)
            throw new InvalidDataException("Published file mismatch");
        Write(tls, journal.RecordCommitted("phone", offer.TransferId, actual, size), seq++);
        Console.WriteLine($"Phone -> PC confirmed {size} bytes at {timer.Elapsed.TotalSeconds:F2}s, SHA256 {Convert.ToHexStringLower(actual)}");
        break;
    }
    if (!await log.WaitAsync(TimeSpan.FromSeconds(30))) throw new IOException("Phone instrumentation failed");
    trust.RevokePeer("phone", DateTimeOffset.UtcNow);
    if (!trust.IsRevoked("phone") || (drop != 0 && resume == 0)) throw new IOException("Revoke or interruption check failed");
    Console.WriteLine("PASS verified round trip, both test peers revoked");
}
catch (Exception error)
{
    Console.Error.WriteLine($"FAIL {error.GetType().Name} {error.Message} at {error.StackTrace?.Split('\n')[0]}");
    Environment.ExitCode = 1;
}
finally
{
    DeviceIdentityManager.DisposeTemporaryCertificate(identity);
    root.Delete(recursive: true);
    if (forwarded.HasValue) AdbForward("--remove", $"tcp:{forwarded.Value}");
}

static void Write(SslStream tls, EnvelopePayload payload, ulong seq) =>
    tls.Write(FrameCodec.EncodeFrame(new Envelope(BridgeConstants.ProtocolMajor, BridgeConstants.ProtocolMinor, 1, seq, payload)));

static EnvelopePayload Read(SslStream tls)
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
    return ReadAsync(tls, timeout.Token).GetAwaiter().GetResult().Payload;
}

static async Task<Envelope> ReadAsync(SslStream tls, CancellationToken ct)
{
    byte[] header = new byte[BridgeConstants.FrameHeaderBytes];
    await tls.ReadExactlyAsync(header, ct);
    if (!FrameCodec.TryParseHeader(header, out var parsed, out _, out var detail))
        throw new InvalidDataException(detail);
    byte[] bytes = new byte[parsed.PayloadLength];
    await tls.ReadExactlyAsync(bytes, ct);
    return ProtoCodec.DecodeEnvelope(bytes);
}
