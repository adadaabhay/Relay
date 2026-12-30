using SilentBridge.Core.Protocol;

namespace SilentBridge.App;

/// <summary>
/// SilentBridge Windows session host entrypoint (UI shell attaches here on desktop builds).
/// Intentionally opens NO sockets and alters NO firewall/power settings unless explicitly invoked.
/// </summary>
public static class Program
{
    public static int Main(string[] args)
    {
        if (args.Contains("--version", StringComparer.OrdinalIgnoreCase))
        {
            Console.WriteLine($"silentbridge.v{BridgeConstants.ProtocolMajor}.{BridgeConstants.ProtocolMinor}");
            return 0;
        }

        Console.WriteLine("SilentBridge Windows Host (Gate G1 shell)");
        Console.WriteLine($"Protocol: silentbridge.v{BridgeConstants.ProtocolMajor}.{BridgeConstants.ProtocolMinor}");
        Console.WriteLine($"Frame cap: {BridgeConstants.MaxFrameBytes} B | Default chunk: {BridgeConstants.DefaultChunkBytes} B | Max window: {BridgeConstants.MaxWindowBytes} B");
        Console.WriteLine("No listener started (explicit user endpoint selection required).");
        Console.WriteLine("Use --version to print protocol version.");
        return 0;
    }
}
