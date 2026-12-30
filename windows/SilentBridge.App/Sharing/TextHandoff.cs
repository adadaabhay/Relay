using System.Text;
using SilentBridge.Core.Protocol;

namespace SilentBridge.App.Sharing;

/// <summary>
/// Optional user-configured hotkey hook (never registers global hooks unprompted).
/// </summary>
public interface IHotkeyBinding
{
    bool IsRegistered { get; }
    void Register(string gesture, Action onTriggered);
    void Unregister();
}

/// <summary>
/// Clipboard adapter honoring Windows monitor-exclusion / sensitive formats.
/// Implementations MUST never read the clipboard while locked/unfocused and
/// MUST never auto-clear the OS system clipboard (F16).
/// </summary>
public interface IClipboardBridge
{
    bool TryWriteText(string text, bool excludeFromHistoryAndMonitoring);
    string? PeekCurrentTextForTestOnly();
}

/// <summary>
/// In-app text offer record with strict redaction: <see cref="ToString"/> NEVER outputs raw text.
/// </summary>
public sealed record StoredTextOffer(
    string TextId,
    byte[] Utf8Bytes,
    ulong CreatedAtUtcMs,
    ulong ExpiresAtUtcMs,
    bool MarkedSensitive,
    bool CopiedByUser = false
)
{
    public override string ToString() =>
        $"StoredTextOffer(TextId={TextId}, ByteLength={Utf8Bytes.Length}, MarkedSensitive={MarkedSensitive}, ExpiresAtUtcMs={ExpiresAtUtcMs}, Copied={CopiedByUser})";
}

public abstract record TextSendResult
{
    public sealed record Ready(TextOffer Offer) : TextSendResult;
    public sealed record Rejected(ErrorCode ErrorCode, string Detail) : TextSendResult;
}

public abstract record TextReceiveResult
{
    public sealed record Stored(TextAck Ack, StoredTextOffer Offer) : TextReceiveResult;
    public sealed record Rejected(TextAck Ack) : TextReceiveResult;
}

public abstract record TextCopyResult
{
    public sealed record Copied(string TextId, bool MarkedSensitive) : TextCopyResult;
    public sealed record Rejected(ErrorCode ErrorCode, string Detail) : TextCopyResult;
}

/// <summary>
/// Deliberate, bounded (≤ 32 KiB UTF-8), 60 s expiring text handoff manager.
/// - Enforces size and TTL on BOTH receipt AND use.
/// - Requires explicit recipient Copy (never auto-overwrites clipboard on receipt).
/// - Never auto-clears the OS system clipboard when the in-app offer expires.
/// - Never stores raw text in logs, history, or <see cref="object.ToString"/>.
/// - Supports same-text recopy with distinct offer IDs and fresh TTL.
/// Authority: plan.md §5.3, HANDOFF.md G5 5.1, research/constraint-review.md F16.
/// </summary>
public sealed class TextHandoff
{
    private readonly object _gate = new();
    private readonly Dictionary<string, StoredTextOffer> _offers = new(StringComparer.Ordinal);
    private readonly TimeProvider _time;

    public int PendingOfferCount
    {
        get { lock (_gate) return _offers.Count; }
    }

    public TextHandoff(TimeProvider? timeProvider = null)
    {
        _time = timeProvider ?? TimeProvider.System;
    }

    public TextSendResult PrepareDeliberateSend(
        string text,
        bool isDesktopUnlocked,
        bool isPanelFocused,
        bool isPeerOnline,
        bool markedSensitive = false)
    {
        if (!isDesktopUnlocked)
        {
            return new TextSendResult.Rejected(ErrorCode.ErrorUnauthorized, "Desktop is locked; text handoff is blocked.");
        }
        if (!isPanelFocused)
        {
            return new TextSendResult.Rejected(ErrorCode.ErrorUnauthorized, "SilentBridge panel must be focused to read/send deliberate text.");
        }
        if (!isPeerOnline)
        {
            return new TextSendResult.Rejected(ErrorCode.ErrorUnauthorized, "Peer is offline; text offers are never queued for background wake.");
        }

        byte[] utf8 = Encoding.UTF8.GetBytes(text ?? string.Empty);
        ulong nowMs = (ulong)_time.GetUtcNow().ToUnixTimeMilliseconds();
        ulong expiresMs = nowMs + ((ulong)BridgeConstants.TextOfferTtlSeconds * 1000UL);

        var err = ChunkMath.ValidateTextOffer(utf8, nowMs, expiresMs, nowMs);
        if (err.HasValue)
        {
            return new TextSendResult.Rejected(
                err.Value,
                err.Value == ErrorCode.ErrorQuotaExceeded
                    ? $"Text exceeds MAX_TEXT_BYTES ({BridgeConstants.MaxTextBytes} UTF-8 bytes)."
                    : "Text offer expiry is invalid.");
        }

        // Distinct ID every call so same-text recopy creates a fresh independent 60 s offer.
        string textId = $"txt-{Guid.NewGuid():N}";
        var offer = new TextOffer(textId, utf8, nowMs, expiresMs, markedSensitive);
        return new TextSendResult.Ready(offer);
    }

    /// <summary>
    /// Validates size and TTL on receipt. Does NOT write the OS clipboard automatically.
    /// </summary>
    public TextReceiveResult ReceiveOffer(TextOffer offer, bool isDeskSessionActive = true)
    {
        ArgumentNullException.ThrowIfNull(offer);

        if (!isDeskSessionActive)
        {
            return new TextReceiveResult.Rejected(
                new TextAck(offer.TextId, Accepted: false, ErrorCode.ErrorExpired, "Desk mode is inactive; text offer rejected."));
        }

        ulong nowMs = (ulong)_time.GetUtcNow().ToUnixTimeMilliseconds();
        var err = ChunkMath.ValidateTextOffer(offer.Utf8Text, offer.CreatedAtUtcMs, offer.ExpiresAtUtcMs, nowMs);
        if (err.HasValue)
        {
            string msg = err.Value == ErrorCode.ErrorQuotaExceeded
                ? $"Text exceeds MAX_TEXT_BYTES ({BridgeConstants.MaxTextBytes} bytes)."
                : "Text offer expired on receipt.";
            return new TextReceiveResult.Rejected(new TextAck(offer.TextId, Accepted: false, err.Value, msg));
        }

        var stored = new StoredTextOffer(
            offer.TextId,
            (byte[])offer.Utf8Text.Clone(),
            offer.CreatedAtUtcMs,
            offer.ExpiresAtUtcMs,
            offer.MarkedSensitive);

        lock (_gate)
        {
            _offers[offer.TextId] = stored;
        }

        return new TextReceiveResult.Stored(
            new TextAck(offer.TextId, Accepted: true, ErrorCode.ErrorUnspecified, "Ready for explicit Copy."),
            stored);
    }

    /// <summary>
    /// Explicit recipient Copy action. Re-validates TTL on use and honors sensitive exclusion flag.
    /// Never clears the OS system clipboard on expiry or failure.
    /// </summary>
    public TextCopyResult CopyOfferToClipboard(
        string textId,
        bool isDesktopUnlocked,
        bool isPanelFocused,
        IClipboardBridge clipboard)
    {
        ArgumentNullException.ThrowIfNull(clipboard);

        if (!isDesktopUnlocked)
        {
            return new TextCopyResult.Rejected(ErrorCode.ErrorUnauthorized, "Unlock desktop before copying text.");
        }
        if (!isPanelFocused)
        {
            return new TextCopyResult.Rejected(ErrorCode.ErrorUnauthorized, "Focus SilentBridge panel before copying text.");
        }

        StoredTextOffer? offer;
        lock (_gate)
        {
            if (!_offers.TryGetValue(textId, out offer))
            {
                return new TextCopyResult.Rejected(ErrorCode.ErrorExpired, "Text offer not found or already expired.");
            }
        }

        ulong nowMs = (ulong)_time.GetUtcNow().ToUnixTimeMilliseconds();
        if (nowMs >= offer.ExpiresAtUtcMs)
        {
            RemoveOffer(textId);
            return new TextCopyResult.Rejected(ErrorCode.ErrorExpired, "Text offer expired before Copy.");
        }

        string text = Encoding.UTF8.GetString(offer.Utf8Bytes);
        bool wrote = clipboard.TryWriteText(text, excludeFromHistoryAndMonitoring: offer.MarkedSensitive);
        if (!wrote)
        {
            return new TextCopyResult.Rejected(ErrorCode.ErrorInternal, "Clipboard write failed.");
        }

        lock (_gate)
        {
            if (_offers.TryGetValue(textId, out var current))
            {
                _offers[textId] = current with { CopiedByUser = true };
            }
        }

        return new TextCopyResult.Copied(textId, offer.MarkedSensitive);
    }

    public void ExpireStaleOffers()
    {
        ulong nowMs = (ulong)_time.GetUtcNow().ToUnixTimeMilliseconds();
        lock (_gate)
        {
            foreach (var kvp in _offers.Where(x => nowMs >= x.Value.ExpiresAtUtcMs).ToArray())
            {
                Array.Clear(kvp.Value.Utf8Bytes);
                _offers.Remove(kvp.Key);
            }
        }
    }

    /// <summary>
    /// Clears all pending in-app offers when Desk mode ends. Never touches OS system clipboard.
    /// </summary>
    public void ExpireAllOffers()
    {
        lock (_gate)
        {
            foreach (var offer in _offers.Values)
            {
                Array.Clear(offer.Utf8Bytes);
            }
            _offers.Clear();
        }
    }

    private void RemoveOffer(string textId)
    {
        lock (_gate)
        {
            if (_offers.TryGetValue(textId, out var old))
            {
                Array.Clear(old.Utf8Bytes);
                _offers.Remove(textId);
            }
        }
    }
}
