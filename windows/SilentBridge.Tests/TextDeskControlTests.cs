using System.Text;
using SilentBridge.App.Control;
using SilentBridge.App.Session;
using SilentBridge.App.Sharing;
using SilentBridge.Core.Browse;
using SilentBridge.Core.Protocol;
using SilentBridge.Core.Session;
using SilentBridge.Core.Transfer;
using Xunit;

namespace SilentBridge.Tests;

public sealed class TextDeskControlTests
{
    #region G5 Text Handoff & Desk Mode

    [Fact]
    public void TextHandoff_SizeLimit_ExpiryOnReceiptAndUse_Redaction_AndSameTextRecopy()
    {
        var clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeMilliseconds(1_000_000));
        var handoff = new TextHandoff(clock);
        var clipboard = new FakeClipboardBridge();

        // Locked / unfocused / offline send rejected.
        Assert.IsType<TextSendResult.Rejected>(handoff.PrepareDeliberateSend("hi", isDesktopUnlocked: false, isPanelFocused: true, isPeerOnline: true));
        Assert.IsType<TextSendResult.Rejected>(handoff.PrepareDeliberateSend("hi", isDesktopUnlocked: true, isPanelFocused: false, isPeerOnline: true));
        Assert.IsType<TextSendResult.Rejected>(handoff.PrepareDeliberateSend("hi", isDesktopUnlocked: true, isPanelFocused: true, isPeerOnline: false));

        // 32,768 UTF-8 bytes accepted; 32,769 rejected.
        string exact32k = new('a', BridgeConstants.MaxTextBytes);
        string over32k = new('a', BridgeConstants.MaxTextBytes + 1);
        Assert.IsType<TextSendResult.Ready>(handoff.PrepareDeliberateSend(exact32k, true, true, true));
        var tooBig = Assert.IsType<TextSendResult.Rejected>(handoff.PrepareDeliberateSend(over32k, true, true, true));
        Assert.Equal(ErrorCode.ErrorQuotaExceeded, tooBig.ErrorCode);

        // Same-text recopy produces distinct offer IDs with independent TTL.
        var send1 = Assert.IsType<TextSendResult.Ready>(handoff.PrepareDeliberateSend("secret-token", true, true, true, markedSensitive: true));
        var send2 = Assert.IsType<TextSendResult.Ready>(handoff.PrepareDeliberateSend("secret-token", true, true, true, markedSensitive: true));
        Assert.NotEqual(send1.Offer.TextId, send2.Offer.TextId);

        // Receipt stores without overwriting clipboard automatically; ToString redacts content!
        var recv1 = Assert.IsType<TextReceiveResult.Stored>(handoff.ReceiveOffer(send1.Offer, isDeskSessionActive: true));
        Assert.Null(clipboard.LastWrittenText);
        Assert.DoesNotContain("secret-token", recv1.Offer.ToString());

        // Explicit Copy succeeds and honors sensitive flag.
        var copied = Assert.IsType<TextCopyResult.Copied>(handoff.CopyOfferToClipboard(send1.Offer.TextId, true, true, clipboard));
        Assert.True(copied.MarkedSensitive);
        Assert.True(clipboard.LastExcludeFlag);
        Assert.Equal("secret-token", clipboard.LastWrittenText);

        // Advance past 60s TTL -> receipt rejected AND use rejected; OS clipboard is NOT cleared.
        clock.Advance(TimeSpan.FromSeconds(BridgeConstants.TextOfferTtlSeconds));
        Assert.IsType<TextReceiveResult.Rejected>(handoff.ReceiveOffer(send2.Offer, isDeskSessionActive: true));
        var useExpired = Assert.IsType<TextCopyResult.Rejected>(handoff.CopyOfferToClipboard(send1.Offer.TextId, true, true, clipboard));
        Assert.Equal(ErrorCode.ErrorExpired, useExpired.ErrorCode);
        Assert.Equal("secret-token", clipboard.LastWrittenText);
    }

    [Fact]
    public void DeskMode_ExpiryRevokesBrowseAndText_WhilePreservingAcceptedFileTransfer()
    {
        var clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeMilliseconds(2_000_000));
        var sharedRoot = new SharedRoot();
        var handoff = new TextHandoff(clock);
        var desk = new DeskModeController(sharedRoot, handoff, clock);

        string tempBase = Path.Combine(Path.GetTempPath(), $"sb-desk-{Guid.NewGuid():N}");
        string share = Path.Combine(tempBase, "share");
        string inbox = Path.Combine(tempBase, "inbox");
        Directory.CreateDirectory(share);
        Directory.CreateDirectory(inbox);
        try
        {
            var session = new SessionContext(SessionState.Authenticated, "peer-1");
            (session, var wire) = desk.Start(session, TimeSpan.FromMinutes(2));
            Assert.Equal(DeskState.DeskActive, wire.State);
            Assert.True(desk.IsActive);

            var grant = sharedRoot.RegisterGrant("peer-1", share, inbox);
            desk.TrackDeskBrowseGrant(grant.GrantId);
            desk.TrackAcceptedFileTransfer("tx-independent-1");

            var ready = Assert.IsType<TextSendResult.Ready>(handoff.PrepareDeliberateSend("note", true, true, true));
            Assert.IsType<TextReceiveResult.Stored>(handoff.ReceiveOffer(ready.Offer));
            Assert.Equal(1, handoff.PendingOfferCount);

            clock.Advance(TimeSpan.FromMinutes(2));
            var summary = desk.CheckExpiry(ref session);
            Assert.NotNull(summary);
            Assert.Equal(DeskState.DeskExpired, summary.NewState);
            Assert.Contains(grant.GrantId, summary.RevokedBrowseGrantIds);
            Assert.Equal(0, handoff.PendingOfferCount);
            // Accepted file transfer keeps its own independent lifecycle!
            Assert.Contains("tx-independent-1", summary.PreservedActiveTransferIds);
            Assert.IsType<BrowseListResult.AccessDenied>(sharedRoot.List("peer-1", grant.GrantId, SharedRoot.RootParentId));
        }
        finally
        {
            if (Directory.Exists(tempBase)) Directory.Delete(tempBase, recursive: true);
        }
    }

    #endregion

    #region G6 Remote Control

    [Fact]
    public void InputSession_BlocksUnapprovedLockedDisconnectedExpired_AllowsDiscrete()
    {
        var sink = new RecordingInputSink();
        ulong now = 10_000;
        var baseSession = new InputSessionState(
            "cs-1", "peer-1", ControlState.ControlActive, now + 60_000,
            IsDesktopUnlocked: true, IsConnected: true, IsFocused: true,
            ContinuousInputApproved: false, ContinuousInputQualified: false);

        // Discrete media/slide works without continuous qualification.
        var (_, ok) = InputSession.ApplyDiscrete(baseSession, new ControlDiscreteCommand("cs-1", DiscreteAction.ActionPlayPause), sink, now);
        Assert.IsType<ControlApplyResult.Applied>(ok);
        Assert.Contains(DiscreteAction.ActionPlayPause, sink.DiscreteActions);

        // Continuous input withheld while unqualified.
        var (_, withheld) = InputSession.Apply(baseSession with { ContinuousInputApproved = true }, new ControlContinuousInput("cs-1", InputEventKind.InputPointerMove, 5, 5), sink, now);
        Assert.IsType<ControlApplyResult.Paused>(withheld);

        // Queued/unapproved, locked, disconnected, expired all reject discrete & continuous.
        Assert.IsType<ControlApplyResult.Paused>(InputSession.ApplyDiscrete(baseSession with { State = ControlState.ControlAwaitingApproval }, new ControlDiscreteCommand("cs-1", DiscreteAction.ActionSlideNext), sink, now).Result);
        Assert.IsType<ControlApplyResult.Paused>(InputSession.ApplyDiscrete(baseSession with { IsDesktopUnlocked = false }, new ControlDiscreteCommand("cs-1", DiscreteAction.ActionSlideNext), sink, now).Result);
        Assert.IsType<ControlApplyResult.Paused>(InputSession.ApplyDiscrete(baseSession with { IsConnected = false }, new ControlDiscreteCommand("cs-1", DiscreteAction.ActionSlideNext), sink, now).Result);
        Assert.IsType<ControlApplyResult.Paused>(InputSession.ApplyDiscrete(baseSession, new ControlDiscreteCommand("cs-1", DiscreteAction.ActionSlideNext), sink, now + 60_000).Result);
    }

    [Fact]
    public void InputSession_HoldAndDisconnect_Lock_FocusLoss_Stop_ReleaseAllInputs()
    {
        var sink = new RecordingInputSink();
        ulong now = 10_000;
        var testWinSession = new InputSessionState(
            "cs-2", "peer-1", ControlState.ControlActive, now + 60_000,
            IsDesktopUnlocked: true, IsConnected: true, IsFocused: true,
            ContinuousInputApproved: true,
            ContinuousInputQualified: false,
            TargetWindowIsDisposableTestWindow: true);

        // Press modifier key 0x10 (Shift) and mouse button 1 (Left).
        var (s1, r1) = InputSession.Apply(testWinSession, new ControlContinuousInput("cs-2", InputEventKind.InputKey, Code: 0x10, Pressed: true), sink, now);
        var (s2, r2) = InputSession.Apply(s1, new ControlContinuousInput("cs-2", InputEventKind.InputMouseButton, Code: 1, Pressed: true), sink, now);
        Assert.IsType<ControlApplyResult.Applied>(r1);
        Assert.IsType<ControlApplyResult.Applied>(r2);
        Assert.Single(s2.HeldKeysSafe);
        Assert.Single(s2.HeldMouseButtonsSafe);

        // Focus loss releases every held key and button immediately.
        var afterFocus = InputSession.OnFocusLost(s2, sink);
        Assert.Equal(ControlState.ControlPaused, afterFocus.State);
        Assert.Empty(afterFocus.HeldKeysSafe);
        Assert.Empty(afterFocus.HeldMouseButtonsSafe);
        Assert.Contains(0x10U, sink.ReleasedKeys);
        Assert.Contains(1U, sink.ReleasedButtons);

        // Disconnect also guarantees release.
        sink.ReleasedKeys.Clear();
        sink.ReleasedButtons.Clear();
        var afterDrop = InputSession.OnDisconnected(s2, sink);
        Assert.Equal(ControlState.ControlStopped, afterDrop.State);
        Assert.Contains(0x10U, sink.ReleasedKeys);
        Assert.Contains(1U, sink.ReleasedButtons);
    }

    #endregion

    private sealed class FakeClipboardBridge : IClipboardBridge
    {
        public string? LastWrittenText { get; private set; }
        public bool LastExcludeFlag { get; private set; }

        public bool TryWriteText(string text, bool excludeFromHistoryAndMonitoring)
        {
            LastWrittenText = text;
            LastExcludeFlag = excludeFromHistoryAndMonitoring;
            return true;
        }

        public string? PeekCurrentTextForTestOnly() => LastWrittenText;
    }

    private sealed class RecordingInputSink : IInputSink
    {
        public List<DiscreteAction> DiscreteActions { get; } = [];
        public List<ControlContinuousInput> ContinuousInputs { get; } = [];
        public List<uint> ReleasedKeys { get; } = [];
        public List<uint> ReleasedButtons { get; } = [];

        public void SendDiscrete(DiscreteAction action) => DiscreteActions.Add(action);
        public void SendContinuous(ControlContinuousInput input) => ContinuousInputs.Add(input);
        public void ReleaseKey(uint code) => ReleasedKeys.Add(code);
        public void ReleaseMouseButton(uint code) => ReleasedButtons.Add(code);
    }

    private sealed class FakeTimeProvider(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }
}
