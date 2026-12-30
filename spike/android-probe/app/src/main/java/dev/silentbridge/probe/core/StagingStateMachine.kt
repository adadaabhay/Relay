package dev.silentbridge.probe.core

/**
 * Pure state machine governing G0 staging, checkpointing, cancellation, publication, and
 * untracked-staging checks (F08, F09, F11, F12, F13).
 */
enum class StageState {
    IDLE,
    PREFLIGHT,
    STAGING,
    CHECKPOINTED,
    HASHING,
    PREPARED,
    PUBLISHED,
    CANCELING,
    CANCELED,
    BLOCKED,
    REVIEW,
    FAILED,
}

sealed class StageEvent {
    data class Start(val transferId: String, val stagingPath: String) : StageEvent()
    data object PreflightPassed : StageEvent()
    data class PreflightFailed(val reason: String) : StageEvent()
    data class BytesWritten(val offset: Long) : StageEvent()
    data class CheckpointSaved(val durableOffset: Long) : StageEvent()
    data object PauseForReopen : StageEvent()
    data class ReopenVerified(val verifiedOffset: Long) : StageEvent()
    data object AllBytesWritten : StageEvent()
    data class HashVerified(val sha256Hex: String) : StageEvent()
    data object PrepareCommit : StageEvent()
    data class PublishSucceeded(val publishedRef: String) : StageEvent()
    data class PublishFailed(val reason: String) : StageEvent()
    data object RequestCancel : StageEvent()
    data object CancelCleanedUp : StageEvent()
    data class CorruptionDetected(val reason: String) : StageEvent()
    data object Reset : StageEvent()
}

data class StageSnapshot(
    val state: StageState = StageState.IDLE,
    val transferId: String? = null,
    val activeStagingPath: String? = null,
    val durableOffsetBytes: Long = 0L,
    val verifiedSha256Hex: String? = null,
    val publishedRef: String? = null,
    val reason: String? = null,
    val trackedStagingPaths: Set<String> = emptySet(),
)

object StagingStateMachine {
    fun transition(current: StageSnapshot, event: StageEvent): StageSnapshot {
        if (event is StageEvent.Reset) {
            return StageSnapshot()
        }

        // Cancel is idempotent and must obey the PREPARED boundary (F12, F13).
        if (event is StageEvent.RequestCancel) {
            return when (current.state) {
                StageState.IDLE -> current.copy(state = StageState.CANCELED, reason = "Canceled before start")
                StageState.CANCELED -> current
                StageState.CANCELING -> current
                StageState.PUBLISHED -> current.copy(
                    state = StageState.REVIEW,
                    reason = "Cancel requested after publication; reconcile final state",
                )
                StageState.PREPARED -> current.copy(
                    state = StageState.REVIEW,
                    reason = "Cancel requested at PREPARED boundary; must reconcile instead of deleting",
                )
                StageState.PREFLIGHT,
                StageState.STAGING,
                StageState.CHECKPOINTED,
                StageState.HASHING,
                -> current.copy(
                    state = StageState.CANCELING,
                    reason = "Cancel requested before PREPARED",
                )
                StageState.BLOCKED,
                StageState.REVIEW,
                StageState.FAILED,
                -> current
            }
        }

        return when (current.state) {
            StageState.IDLE -> when (event) {
                is StageEvent.Start -> StageSnapshot(
                    state = StageState.PREFLIGHT,
                    transferId = event.transferId,
                    activeStagingPath = event.stagingPath,
                    trackedStagingPaths = setOf(event.stagingPath),
                )
                else -> invalid(current, event)
            }

            StageState.PREFLIGHT -> when (event) {
                StageEvent.PreflightPassed -> current.copy(state = StageState.STAGING, reason = null)
                is StageEvent.PreflightFailed -> current.copy(
                    state = StageState.BLOCKED,
                    activeStagingPath = null,
                    trackedStagingPaths = emptySet(),
                    reason = event.reason,
                )
                else -> invalid(current, event)
            }

            StageState.STAGING -> when (event) {
                is StageEvent.BytesWritten -> current
                is StageEvent.CheckpointSaved -> {
                    if (event.durableOffset < current.durableOffsetBytes) {
                        current.copy(
                            state = StageState.FAILED,
                            reason = "Checkpoint regressed: ${event.durableOffset} < ${current.durableOffsetBytes}",
                        )
                    } else {
                        current.copy(
                            state = StageState.CHECKPOINTED,
                            durableOffsetBytes = event.durableOffset,
                        )
                    }
                }
                StageEvent.AllBytesWritten -> current.copy(state = StageState.HASHING)
                is StageEvent.CorruptionDetected -> current.copy(
                    state = StageState.REVIEW,
                    reason = event.reason,
                )
                is StageEvent.PublishFailed -> current.copy(
                    state = StageState.FAILED,
                    reason = event.reason,
                )
                else -> invalid(current, event)
            }

            StageState.CHECKPOINTED -> when (event) {
                StageEvent.PauseForReopen -> current
                is StageEvent.ReopenVerified -> {
                    if (event.verifiedOffset != current.durableOffsetBytes) {
                        current.copy(
                            state = StageState.REVIEW,
                            reason = "Reopen offset mismatch: ${event.verifiedOffset} != ${current.durableOffsetBytes}",
                        )
                    } else {
                        current.copy(state = StageState.STAGING)
                    }
                }
                is StageEvent.CheckpointSaved -> {
                    if (event.durableOffset < current.durableOffsetBytes) {
                        current.copy(
                            state = StageState.FAILED,
                            reason = "Checkpoint regressed: ${event.durableOffset} < ${current.durableOffsetBytes}",
                        )
                    } else {
                        current.copy(durableOffsetBytes = event.durableOffset)
                    }
                }
                StageEvent.AllBytesWritten -> current.copy(state = StageState.HASHING)
                is StageEvent.CorruptionDetected -> current.copy(
                    state = StageState.REVIEW,
                    reason = event.reason,
                )
                else -> invalid(current, event)
            }

            StageState.HASHING -> when (event) {
                is StageEvent.HashVerified -> current.copy(verifiedSha256Hex = event.sha256Hex)
                StageEvent.PrepareCommit -> {
                    if (current.verifiedSha256Hex == null) {
                        current.copy(
                            state = StageState.FAILED,
                            reason = "Cannot enter PREPARED without verified SHA-256",
                        )
                    } else {
                        current.copy(state = StageState.PREPARED)
                    }
                }
                is StageEvent.CorruptionDetected -> current.copy(
                    state = StageState.FAILED,
                    reason = event.reason,
                )
                else -> invalid(current, event)
            }

            StageState.PREPARED -> when (event) {
                is StageEvent.PublishSucceeded -> current.copy(
                    state = StageState.PUBLISHED,
                    publishedRef = event.publishedRef,
                    activeStagingPath = null,
                    trackedStagingPaths = emptySet(),
                    reason = null,
                )
                is StageEvent.PublishFailed -> current.copy(
                    state = StageState.REVIEW,
                    reason = event.reason,
                )
                is StageEvent.CorruptionDetected -> current.copy(
                    state = StageState.REVIEW,
                    reason = event.reason,
                )
                else -> invalid(current, event)
            }

            StageState.CANCELING -> when (event) {
                StageEvent.CancelCleanedUp -> current.copy(
                    state = StageState.CANCELED,
                    activeStagingPath = null,
                    trackedStagingPaths = emptySet(),
                    reason = "Canceled and staging cleaned up",
                )
                else -> invalid(current, event)
            }

            StageState.CANCELED,
            StageState.PUBLISHED,
            StageState.BLOCKED,
            StageState.REVIEW,
            StageState.FAILED,
            -> invalid(current, event)
        }
    }

    /** Returns any files present in the staging directory that are NOT tracked by active state. */
    fun findUntrackedStaging(trackedPaths: Set<String>, actualEntries: Collection<String>): List<String> =
        actualEntries.filterNot { it in trackedPaths }.sorted()

    private fun invalid(current: StageSnapshot, event: StageEvent): StageSnapshot =
        current.copy(
            state = StageState.FAILED,
            reason = "Invalid event ${event::class.simpleName} in state ${current.state}",
        )
}
