using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;

namespace SilentBridge.Probe;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        try
        {
            return await RunAsync(args);
        }
        catch (Exception error) when (error is AuthenticationException or IOException or SocketException)
        {
            Console.Error.WriteLine($"[FAIL] {error.GetType().Name}: {error.GetBaseException().Message}");
            return 2;
        }
    }

    private static async Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0)
            return await RunInteractiveAsync();

        string cmd = args[0].ToLowerInvariant();
        return cmd switch
        {
            "--help" or "-h" => PrintHelp(),
            "--verify" => RunVerify(),
            "--storage" => RunStorageCommand(args[1..]),
            "--self-test" => await RunSelfTestAsync(args[1..]),
            "--tls-accept" => await RunTlsAcceptCommand(args[1..]),
            "--tls-send" => await RunTlsSendCommand(args[1..]),
            _ => UnknownArg(args[0])
        };
    }

    private static int PrintHelp()
    {
        Console.WriteLine("Relay G0 PC Probe (disposable lab tool)");
        Console.WriteLine("Usage:");
        Console.WriteLine("  Bridge.Probe                                        Interactive menu (Send / Accept / Verify / Storage / SelfTest / Stop)");
        Console.WriteLine("  Bridge.Probe --self-test [--bytes N] [--temp-dir P] [--keep-temp]");
        Console.WriteLine("  Bridge.Probe --storage   [--bytes N] [--temp-dir P] [--keep-temp]");
        Console.WriteLine("  Bridge.Probe --tls-accept [--bind IP] [--port N] [--peer-pin HEX]");
        Console.WriteLine("  Bridge.Probe --tls-send   --host IP --port N [--peer-pin HEX]");
        Console.WriteLine("  Bridge.Probe --verify");
        return 0;
    }

    private static int UnknownArg(string arg)
    {
        Console.Error.WriteLine($"Unknown option: {arg}");
        PrintHelp();
        return 1;
    }

    private static int RunVerify()
    {
        using var id = ProbeIdentity.CreateEphemeral("verify");
        Console.WriteLine($"Runtime      : {RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"OS           : {RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture})");
        Console.WriteLine($"Process Arch : {RuntimeInformation.ProcessArchitecture}");
        Console.WriteLine($"Local Ephemeral Cert SHA-256 : {id.FingerprintHex}");
        Console.WriteLine($"Cert Subject : {id.Certificate.Subject} (no personal fields)");
        Console.WriteLine($"HasPrivateKey: {id.Certificate.HasPrivateKey}");
        return 0;
    }

    private static async Task<int> RunInteractiveAsync()
    {
        Console.WriteLine("=== Relay G0 Windows Lab Probe ===");
        Console.WriteLine("Actions: [1] Accept (TLS)  [2] Send (TLS)  [3] Verify  [4] Storage (1 GiB)  [5] Self-Test  [6] Stop/Exit");
        Console.Write("Select action: ");
        string? choice = Console.ReadLine()?.Trim();

        return choice switch
        {
            "1" => await InteractiveAcceptAsync(),
            "2" => await InteractiveSendAsync(),
            "3" => RunVerify(),
            "4" => RunStorageCommand(Array.Empty<string>()),
            "5" => await RunSelfTestAsync(Array.Empty<string>()),
            "6" or null => 0,
            _ => UnknownArg(choice)
        };
    }

    private static async Task<int> InteractiveAcceptAsync()
    {
        Console.Write("Bind IP [127.0.0.1]: ");
        string ipStr = Console.ReadLine()?.Trim() is { Length: > 0 } s ? s : "127.0.0.1";
        Console.Write("Port [0=ephemeral]: ");
        string portStr = Console.ReadLine()?.Trim() is { Length: > 0 } p ? p : "0";
        Console.Write("Expected peer SHA-256 fingerprint (blank = interactive prompt): ");
        string? pin = Console.ReadLine()?.Trim();

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        using var id = ProbeIdentity.CreateEphemeral("accept");
        Console.WriteLine($"Local Identity SHA-256: {id.FingerprintHex}");

        TlsExchangeResult res = await TlsProbe.RunAcceptAsync(
            IPAddress.Parse(ipStr),
            int.Parse(portStr),
            id,
            string.IsNullOrWhiteSpace(pin) ? null : pin,
            ep => Console.WriteLine($"Listening on {ep} (Press Ctrl+C to Stop)"),
            ConfirmFingerprintInteractive,
            cts.Token);

        PrintTlsResult(res);
        return res.DigestsMatch ? 0 : 2;
    }

    private static async Task<int> InteractiveSendAsync()
    {
        Console.Write("Target IP: ");
        string ipStr = Console.ReadLine()?.Trim() ?? string.Empty;
        Console.Write("Target Port: ");
        string portStr = Console.ReadLine()?.Trim() ?? string.Empty;
        Console.Write("Expected peer SHA-256 fingerprint (blank = interactive prompt): ");
        string? pin = Console.ReadLine()?.Trim();

        using var id = ProbeIdentity.CreateEphemeral("send");
        Console.WriteLine($"Local Identity SHA-256: {id.FingerprintHex}");

        TlsExchangeResult res = await TlsProbe.RunSendAsync(
            IPAddress.Parse(ipStr),
            int.Parse(portStr),
            id,
            string.IsNullOrWhiteSpace(pin) ? null : pin,
            ConfirmFingerprintInteractive);

        PrintTlsResult(res);
        return res.DigestsMatch ? 0 : 2;
    }

    private static bool ConfirmFingerprintInteractive(string peerHex)
    {
        Console.Write($"Verify peer SHA-256 out of band: {peerHex} — Accept? [y/N]: ");
        string? reply = Console.ReadLine()?.Trim();
        return string.Equals(reply, "y", StringComparison.OrdinalIgnoreCase)
            || string.Equals(reply, "yes", StringComparison.OrdinalIgnoreCase);
    }

    private static int RunStorageCommand(string[] args)
    {
        long totalBytes = ParseLongOption(args, "--bytes") ?? StorageProbe.DefaultTotalBytes;
        string? customTemp = ParseStringOption(args, "--temp-dir");
        bool keepTemp = args.Contains("--keep-temp", StringComparer.OrdinalIgnoreCase);

        string tempRoot = customTemp is not null
            ? Path.GetFullPath(customTemp)
            : Path.Combine(Path.GetTempPath(), $"silentbridge-g0-storage-{Guid.NewGuid():N}");

        try
        {
            StorageProbeResult res = StorageProbe.Run(tempRoot, "probe-fixture.bin", totalBytes);
            PrintStorageResult(res);
            return res.Passed ? 0 : 2;
        }
        finally
        {
            if (!keepTemp && customTemp is null)
                TryDeleteDirectory(tempRoot);
        }
    }

    private static async Task<int> RunSelfTestAsync(string[] args)
    {
        long totalBytes = ParseLongOption(args, "--bytes") ?? StorageProbe.DefaultTotalBytes;
        string? customTemp = ParseStringOption(args, "--temp-dir");
        bool keepTemp = args.Contains("--keep-temp", StringComparer.OrdinalIgnoreCase);

        string tempRoot = customTemp is not null
            ? Path.GetFullPath(customTemp)
            : Path.Combine(Path.GetTempPath(), $"silentbridge-g0-selftest-{Guid.NewGuid():N}");

        bool allPassed = true;
        try
        {
            Console.WriteLine("=== Relay G0 PC Probe Self-Test ===");
            Console.WriteLine($"Runtime  : {RuntimeInformation.FrameworkDescription}");
            Console.WriteLine($"Temp Root: {tempRoot} (outside repo)");

            // A. Deterministic byte generator repeatability check.
            var a = new byte[131073];
            var b = new byte[131073];
            DeterministicData.Fill(a, 5000);
            DeterministicData.Fill(b, 5000);
            bool genOk = a.AsSpan().SequenceEqual(b);
            Console.WriteLine($"[{(genOk ? "PASS" : "FAIL")}] Deterministic offset-addressable generator repeatability");
            allPassed &= genOk;

            // B. Storage probe (default 1 GiB -> checkpoint beyond halfway -> reopen -> finish -> publish -> independent SHA-256).
            string storageDir = Path.Combine(tempRoot, "storage-ok");
            StorageProbeResult storage = StorageProbe.Run(storageDir, "probe-1gib.bin", totalBytes);
            PrintStorageResult(storage);
            allPassed &= storage.Passed;

            // C. Storage negative checks (cancel, denied destination, no-overwrite, unsafe names).
            IReadOnlyList<StorageNegativeCheckResult> negChecks = StorageProbe.RunNegativeChecks(Path.Combine(tempRoot, "storage-neg"));
            foreach (var c in negChecks)
            {
                Console.WriteLine($"[{(c.Passed ? "PASS" : "FAIL")}] Storage: {c.Name} ({c.Detail})");
                allPassed &= c.Passed;
            }

            // D. TLS interop loopback checks (1 MiB bidirectional, missing cert reject, wrong peer reject, clean Stop).
            IReadOnlyList<TlsCheckResult> tlsChecks = await TlsProbe.RunSelfTestsAsync();
            foreach (var t in tlsChecks)
            {
                Console.WriteLine($"[{(t.Passed ? "PASS" : "FAIL")}] TLS: {t.Name} ({t.Detail})");
                allPassed &= t.Passed;
            }

            Console.WriteLine($"=== Overall Self-Test Result: {(allPassed ? "PASS" : "FAIL")} ===");
            return allPassed ? 0 : 2;
        }
        finally
        {
            if (!keepTemp && customTemp is null)
                TryDeleteDirectory(tempRoot);
        }
    }

    private static async Task<int> RunTlsAcceptCommand(string[] args)
    {
        IPAddress bind = IPAddress.Parse(ParseStringOption(args, "--bind") ?? "127.0.0.1");
        int port = (int)(ParseLongOption(args, "--port") ?? 0);
        string? peerPin = ParseStringOption(args, "--peer-pin");

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
        using var id = ProbeIdentity.CreateEphemeral("accept");
        Console.WriteLine($"Local Identity SHA-256: {id.FingerprintHex}");

        TlsExchangeResult res = await TlsProbe.RunAcceptAsync(
            bind, port, id, peerPin,
            ep => Console.WriteLine($"Listening on {ep}"),
            ConfirmFingerprintInteractive,
            cts.Token);

        PrintTlsResult(res);
        return res.DigestsMatch ? 0 : 2;
    }

    private static async Task<int> RunTlsSendCommand(string[] args)
    {
        string? host = ParseStringOption(args, "--host");
        long? port = ParseLongOption(args, "--port");
        if (string.IsNullOrWhiteSpace(host) || port is null)
        {
            Console.Error.WriteLine("--tls-send requires --host <ip> and --port <port>.");
            return 1;
        }

        string? peerPin = ParseStringOption(args, "--peer-pin");
        using var id = ProbeIdentity.CreateEphemeral("send");
        Console.WriteLine($"Local Identity SHA-256: {id.FingerprintHex}");

        TlsExchangeResult res = await TlsProbe.RunSendAsync(
            IPAddress.Parse(host), (int)port.Value, id, peerPin, ConfirmFingerprintInteractive);

        PrintTlsResult(res);
        return res.DigestsMatch ? 0 : 2;
    }

    private static void PrintStorageResult(StorageProbeResult r)
    {
        Console.WriteLine($"[{(r.Passed ? "PASS" : "FAIL")}] Storage probe ({r.TotalBytes:N0} bytes, checkpoint={r.CheckpointOffset:N0}, chunk={r.ChunkSize:N0})");
        Console.WriteLine($"  write1={r.WritePart1.TotalMilliseconds:F1}ms  flush1={r.FlushPart1.TotalMilliseconds:F1}ms  reopenVerify={r.ReopenVerifyPrefix.TotalMilliseconds:F1}ms");
        Console.WriteLine($"  write2={r.WritePart2.TotalMilliseconds:F1}ms  flush2={r.FlushPart2.TotalMilliseconds:F1}ms  publish={r.Publish.TotalMilliseconds:F1}ms  independentHash={r.IndependentHash.TotalMilliseconds:F1}ms");
        Console.WriteLine($"  expectedSha256={r.ExpectedSha256Hex}");
        Console.WriteLine($"  actualSha256  ={r.ActualSha256Hex}");
        Console.WriteLine($"  finalObjects={r.FinalObjectCount}  remainingStaging={r.RemainingStagingCount}");
    }

    private static void PrintTlsResult(TlsExchangeResult r)
    {
        Console.WriteLine($"[{(r.DigestsMatch ? "PASS" : "FAIL")}] TLS {r.Role} <-> {r.RemoteEndpoint}");
        Console.WriteLine($"  Protocol={r.Protocol}  Cipher={r.CipherSuite}  Payload={r.PayloadBytes:N0} bytes  Elapsed={r.Elapsed.TotalMilliseconds:F1}ms");
        Console.WriteLine($"  ClientCertPresent={r.ClientCertPresent}  ServerCertPresent={r.ServerCertPresent}");
        Console.WriteLine($"  SentSha256    ={r.SentSha256Hex}");
        Console.WriteLine($"  ReceivedSha256={r.ReceivedSha256Hex}");
    }

    private static string? ParseStringOption(string[] args, string name)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }
        return null;
    }

    private static long? ParseLongOption(string[] args, string name)
    {
        string? raw = ParseStringOption(args, name);
        return raw is not null && long.TryParse(raw, out long value) ? value : null;
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
