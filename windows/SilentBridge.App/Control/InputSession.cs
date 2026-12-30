using SilentBridge.Core.Protocol;

namespace SilentBridge.App.Control;

public interface IInputSink
{
    void SendDiscrete(DiscreteAction action);
    void SendContinuous(ControlContinuousInput input);
    void ReleaseKey(uint code);
    void ReleaseMouseButton(uint code);
}

public abstract record ControlApplyResult
{
    public sealed record Applied(string Detail) : ControlApplyResult;
    public sealed record Paused(string Reason) : ControlApplyResult;
}

public sealed record InputSessionState(
    string SessionId,
    string TargetPeerId,
    ControlState State,
    ulong ExpiresAtUtcMs,
    bool IsDesktopUnlocked,
    bool IsConnected,
    bool IsFocused,
    bool ContinuousInputApproved,
    /// <summary>
    /// Continuous touchpad/keyboard MUST remain withheld by default until disposable-window
    /// hold-and-disconnect release tests pass (plan.md §5.4, F17).
    /// </summary>
    bool ContinuousInputQualified = false,
    bool TargetWindowIsDisposableTestWindow = false,
    IReadOnlyCollection<uint>? HeldKeys = null,
    IReadOnlyCollection<uint>? HeldMouseButtons = null
)
{
    public IReadOnlyCollection<uint> HeldKeysSafe => HeldKeys ?? [];
    public IReadOnlyCollection<uint> HeldMouseButtonsSafe => HeldMouseButtons ?? [];
}

/// <summary>
/// Time-bounded, PC-approved remote control session manager.
/// - Blocks ALL input when queued, locked, disconnected, expired, unfocused, or unapproved.
/// - Discrete media/slide actions ship first.
/// - Continuous touchpad/keyboard is gated behind <c>ContinuousInputQualified</c> (defaults <c>false</c>)
///   or an explicit disposable foreground test window.
/// - Guarantees <see cref="ReleaseAllInputs"/> on disconnect, lock, expiry, focus loss, or Stop so
///   zero keys or mouse buttons remain stuck.
/// - Never elevates privileges (no UIPI bypass) and never replays missed inputs.
/// Authority: plan.md §5.4, HANDOFF.md G6 6.1 & 6.2, research/constraint-review.md F17.
/// </summary>
public static class InputSession
{
    public static (InputSessionState Next, ControlApplyResult Result) ApplyDiscrete(
        InputSessionState session,
        ControlDiscreteCommand command,
        IInputSink sink,
        ulong nowUtcMs)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(sink);

        if (!string.Equals(session.SessionId, command.SessionId, StringComparison.Ordinal))
        {
            return (session, new ControlApplyResult.Paused("Session ID mismatch."));
        }

        if (TryPauseAndRelease(session, sink, nowUtcMs, out var pausedSession, out var pauseReason))
        {
            return (pausedSession, new ControlApplyResult.Paused(pauseReason));
        }

        if (command.Action == DiscreteAction.ActionUnspecified)
        {
            return (session, new ControlApplyResult.Paused("Unspecified discrete action rejected."));
        }

        sink.SendDiscrete(command.Action);
        return (session, new ControlApplyResult.Applied($"Executed {command.Action}."));
    }

    public static (InputSessionState Next, ControlApplyResult Result) Apply(
        InputSessionState session,
        ControlContinuousInput input,
        IInputSink sink,
        ulong nowUtcMs)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(sink);

        if (!string.Equals(session.SessionId, input.SessionId, StringComparison.Ordinal))
        {
            return (session, new ControlApplyResult.Paused("Session ID mismatch."));
        }

        if (input.Kind == InputEventKind.InputReleaseAll)
        {
            return (ReleaseAllInputs(session, sink, session.State), new ControlApplyResult.Applied("Released all held inputs."));
        }

        if (TryPauseAndRelease(session, sink, nowUtcMs, out var pausedSession, out var pauseReason))
        {
            return (pausedSession, new ControlApplyResult.Paused(pauseReason));
        }

        if (!session.IsFocused)
        {
            var released = ReleaseAllInputs(session, sink, ControlState.ControlPaused);
            return (released, new ControlApplyResult.Paused("Focus lost; released all inputs and paused."));
        }

        // Gate continuous input until hold-and-disconnect release is qualified (F17).
        if (!session.ContinuousInputQualified && !session.TargetWindowIsDisposableTestWindow)
        {
            return (session, new ControlApplyResult.Paused("Continuous input withheld until hold-and-disconnect qualification passes."));
        }

        if (!session.ContinuousInputApproved)
        {
            return (session, new ControlApplyResult.Paused("Continuous input not approved for this session."));
        }

        var keys = new HashSet<uint>(session.HeldKeysSafe);
        var buttons = new HashSet<uint>(session.HeldMouseButtonsSafe);

        switch (input.Kind)
        {
            case InputEventKind.InputKey:
                if (input.Pressed) keys.Add(input.Code);
                else keys.Remove(input.Code);
                break;
            case InputEventKind.InputMouseButton:
                if (input.Pressed) buttons.Add(input.Code);
                else buttons.Remove(input.Code);
                break;
        }

        sink.SendContinuous(input);
        return (session with { HeldKeys = keys, HeldMouseButtons = buttons }, new ControlApplyResult.Applied($"Applied {input.Kind}."));
    }

    public static InputSessionState ReleaseAllInputs(InputSessionState session, IInputSink sink, ControlState newState)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(sink);

        foreach (uint key in session.HeldKeysSafe)
        {
            sink.ReleaseKey(key);
        }
        foreach (uint button in session.HeldMouseButtonsSafe)
        {
            sink.ReleaseMouseButton(button);
        }

        return session with
        {
            State = newState,
            HeldKeys = [],
            HeldMouseButtons = [],
        };
    }

    public static InputSessionState Stop(InputSessionState session, IInputSink sink) =>
        ReleaseAllInputs(session, sink, ControlState.ControlStopped);

    public static InputSessionState OnLocked(InputSessionState session, IInputSink sink) =>
        ReleaseAllInputs(session with { IsDesktopUnlocked = false }, sink, ControlState.ControlPaused);

    public static InputSessionState OnDisconnected(InputSessionState session, IInputSink sink) =>
        ReleaseAllInputs(session with { IsConnected = false }, sink, ControlState.ControlStopped);

    public static InputSessionState OnFocusLost(InputSessionState session, IInputSink sink) =>
        ReleaseAllInputs(session with { IsFocused = false }, sink, ControlState.ControlPaused);

    public static InputSessionState OnDeskExpired(InputSessionState session, IInputSink sink) =>
        ReleaseAllInputs(session, sink, ControlState.ControlExpired);

    private static bool TryPauseAndRelease(
        InputSessionState session,
        IInputSink sink,
        ulong nowUtcMs,
        out InputSessionState next,
        out string reason)
    {
        if (!session.IsDesktopUnlocked)
        {
            next = ReleaseAllInputs(session, sink, ControlState.ControlPaused);
            reason = "Desktop session is locked; remote input denied.";
            return true;
        }
        if (!session.IsConnected)
        {
            next = ReleaseAllInputs(session, sink, ControlState.ControlStopped);
            reason = "Peer disconnected; remote input denied.";
            return true;
        }
        if (nowUtcMs >= session.ExpiresAtUtcMs)
        {
            next = ReleaseAllInputs(session, sink, ControlState.ControlExpired);
            reason = "Remote control session expired.";
            return true;
        }
        if (session.State != ControlState.ControlActive)
        {
            next = ReleaseAllInputs(session, sink, session.State);
            reason = $"Remote control session is not active ({session.State}).";
            return true;
        }

        next = session;
        reason = string.Empty;
        return false;
    }
}
