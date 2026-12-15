package com.digicert.validation.utils;

/**
 * Thrown by {@link FutureUtils#await(java.util.concurrent.Future)} and
 * {@link FutureUtils#awaitNext(java.util.concurrent.ExecutorCompletionService)} when the calling
 * thread is interrupted while waiting for a submitted lookup to complete.
 * <p>
 * This is distinct from a lookup task itself failing: the wait was abandoned rather than decided,
 * so callers that otherwise tolerate individual lookup failures (merging them, falling back to a
 * sibling result, etc.) must still propagate this exception instead of folding it into that
 * handling. Modeling interruption as its own exception type lets callers express that directly:
 * {@code catch (LookupInterruptedException e) { throw e; }} ahead of a broader
 * {@code catch (RuntimeException e)} block, rather than catching broadly and then inspecting the
 * caught exception's type/cause to decide whether it represents interruption.
 */
public class LookupInterruptedException extends RuntimeException {

    /**
     * @param message a description of what was being awaited when the interruption occurred
     * @param cause   the {@link InterruptedException} that triggered this exception
     */
    public LookupInterruptedException(String message, InterruptedException cause) {
        super(message, cause);
    }
}
