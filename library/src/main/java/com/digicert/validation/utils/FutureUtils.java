package com.digicert.validation.utils;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Predicate;

/**
 * Utility methods for working with {@link Future}s submitted to an {@link ExecutorService}.
 * <p>
 * Intended for use by any DCV method handler that races independent lookups (e.g. DNS or file
 * validation) against each other on a configurable executor. Unlike plain {@link Future#get()},
 * {@link #await(Future)}/{@link #awaitNext(ExecutorCompletionService)} unwrap the original task
 * failure and distinguish interruption as its own {@link LookupInterruptedException} type.
 * {@link #race(ExecutorService, List, Predicate)} goes further: it is the single, shared
 * implementation of the submit-then-race-then-cancel-the-rest shape every such handler needs,
 * so that shape isn't hand-rolled (and subtly varied) per handler.
 */
public final class FutureUtils {

    private FutureUtils() {
    }

    /**
     * Blocks on the given future using the interruptible {@link Future#get()}, and rethrows
     * either the original (unwrapped) task failure or a {@link LookupInterruptedException},
     * rather than the {@link ExecutionException} wrapper {@code Future.get()} normally throws.
     *
     * @param future the future to await
     * @param <T> the future's result type
     * @return the future's result
     * @throws RuntimeException the original (unwrapped) cause if the task failed with a
     *         {@link RuntimeException}, a new {@link IllegalStateException} wrapping any other
     *         cause, or a {@link LookupInterruptedException} if the current thread was
     *         interrupted while waiting (the interrupt flag is restored on the current thread
     *         in that case)
     */
    public static <T> T await(Future<T> future) {
        try {
            return future.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LookupInterruptedException("Interrupted while awaiting lookup result", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException runtimeException) {
                throw runtimeException;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw new IllegalStateException("Lookup task failed", cause);
        }
    }

    /**
     * Blocks until the next task submitted to the given {@link ExecutorCompletionService} completes,
     * then unwraps its result or failure via {@link #await(Future)}.
     * <p>
     * <strong>Liveness caveat:</strong> if the executor backing {@code completionService} silently
     * drops a task (e.g. {@code shutdownNow()} while it is queued, or a discarding rejection policy),
     * that task never completes, so this blocks forever waiting for it. See {@link #race}.
     *
     * @param completionService the completion service that tasks were submitted to
     * @param <T> the task result type
     * @return the completed task's result
     * @throws RuntimeException the original (unwrapped) cause if the task failed with a
     *         {@link RuntimeException}, a new {@link IllegalStateException} wrapping any other
     *         cause, or a {@link LookupInterruptedException} if the current thread was interrupted
     *         while waiting (the interrupt flag is restored on the current thread in that case)
     */
    public static <T> T awaitNext(ExecutorCompletionService<T> completionService) {
        Future<T> future;
        try {
            future = completionService.take();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LookupInterruptedException("Interrupted while awaiting next completed lookup", e);
        }
        return await(future);
    }

    /**
     * Submits every task in {@code tasks} to {@code executor} and races them: awaits completions
     * in finish order, returning immediately (as a {@link RaceResult.Valid}) the first one that
     * satisfies {@code isValid}. If none do, every outcome and failure collected along the way is
     * returned as a {@link RaceResult.NeitherValid} for the caller to reconcile.
     * <p>
     * {@code race(...)} owns both submission and cancellation (every future is cancelled in a
     * {@code finally} block on every exit path), so the number of tasks raced is always exactly
     * {@code tasks.size()} - there's no separate count that could drift from what was submitted.
     * <p>
     * A {@link LookupInterruptedException} propagates directly if the calling thread is
     * interrupted while waiting. A {@link LookupSubmissionRejectedException} is thrown if
     * {@code executor} rejects a submission (e.g. shut down or saturated); callers wanting a
     * sequential fallback should catch it specifically.
     * <p>
     * <strong>Liveness caveat:</strong> the {@code executor} must either run or visibly reject (throw
     * {@link RejectedExecutionException}) every task submitted to it. If it silently drops one, that
     * task never completes and this method blocks forever, since no timeout guards against it (the
     * MPIC client/service is relied upon to bound lookups). Known cases:
     * <ul>
     *   <li>forcibly shutting the executor down ({@code shutdownNow()}) while a task is still queued
     *       - prefer a graceful {@code shutdown()};</li>
     *   <li>a bounded {@link java.util.concurrent.ThreadPoolExecutor} with
     *       {@link java.util.concurrent.ThreadPoolExecutor.DiscardPolicy} or
     *       {@link java.util.concurrent.ThreadPoolExecutor.DiscardOldestPolicy} - the latter can also
     *       hang an unrelated request by evicting its queued task. Use the default
     *       {@code AbortPolicy}, which this method turns into a sequential fallback, or an unbounded
     *       executor such as a virtual-thread-per-task executor.</li>
     * </ul>
     *
     * @param executor the executor to submit every task in {@code tasks} to
     * @param tasks the candidate tasks to race; exactly {@code tasks.size()} of them are raced
     * @param isValid predicate deciding whether a completed outcome is conclusive enough to
     *                 return immediately without awaiting any remaining task
     * @param <T> the task result type
     * @return a {@link RaceResult.Valid} wrapping the first outcome that satisfies {@code isValid},
     *         or a {@link RaceResult.NeitherValid} carrying every outcome/failure if none did
     * @throws IllegalArgumentException if {@code tasks} is empty
     * @throws LookupSubmissionRejectedException if {@code executor} rejects a submission
     */
    public static <T> RaceResult<T> race(ExecutorService executor, List<Callable<T>> tasks, Predicate<T> isValid) {
        if (tasks.isEmpty()) {
            throw new IllegalArgumentException("race() requires at least one candidate task");
        }
        ExecutorCompletionService<T> completionService = new ExecutorCompletionService<>(executor);
        List<Future<T>> futures = new ArrayList<>(tasks.size());
        try {
            try {
                for (Callable<T> task : tasks) {
                    futures.add(completionService.submit(task));
                }
            } catch (RejectedExecutionException e) {
                throw new LookupSubmissionRejectedException("Executor rejected a lookup submission", e);
            }

            List<T> outcomes = new ArrayList<>(tasks.size());
            List<RuntimeException> exceptions = new ArrayList<>(tasks.size());

            for (int i = 0; i < tasks.size(); i++) {
                T outcome;
                try {
                    outcome = awaitNext(completionService);
                } catch (LookupInterruptedException e) {
                    throw e;
                } catch (RuntimeException e) {
                    exceptions.add(e);
                    continue;
                }
                if (isValid.test(outcome)) {
                    return new RaceResult.Valid<>(outcome);
                }
                outcomes.add(outcome);
            }

            return new RaceResult.NeitherValid<>(List.copyOf(outcomes), List.copyOf(exceptions));
        } finally {
            // Always cancel every future, regardless of how we exit this method. Cancelling an
            // already-completed future is a harmless no-op, so it is safe to do unconditionally
            // even on the success paths above.
            for (Future<T> future : futures) {
                future.cancel(true);
            }
        }
    }

    /**
     * The outcome of {@link #race}: either one of the raced tasks was conclusive ({@link Valid}),
     * or none were, in which case the caller receives every non-conclusive outcome and every
     * failure collected while racing, to reconcile itself ({@link NeitherValid}).
     *
     * @param <T> the task result type
     */
    public sealed interface RaceResult<T> {

        /** A raced task completed with a result that satisfied the caller's validity predicate. */
        record Valid<T>(T result) implements RaceResult<T> {
        }

        /**
         * No raced task completed with a result that satisfied the caller's validity predicate;
         * the caller must reconcile the collected outcomes and/or failures itself. {@code
         * outcomes} holds every task that completed normally but was not conclusive; {@code
         * exceptions} holds every task that instead failed exceptionally. Together their sizes
         * equal the number of tasks passed to {@link #race}.
         */
        record NeitherValid<T>(List<T> outcomes, List<RuntimeException> exceptions) implements RaceResult<T> {
        }
    }
}
