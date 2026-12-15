package com.digicert.validation.utils;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class FutureUtilsTest {

    @Test
    void await_returnsResult_onSuccess() {
        Future<String> future = CompletableFuture.completedFuture("value");

        assertEquals("value", FutureUtils.await(future));
    }

    @Test
    void await_rethrowsOriginalRuntimeException_unwrapped() {
        CompletableFuture<String> future = new CompletableFuture<>();
        IllegalArgumentException original = new IllegalArgumentException("boom");
        future.completeExceptionally(original);

        IllegalArgumentException thrown = assertThrows(IllegalArgumentException.class, () -> FutureUtils.await(future));

        assertSame(original, thrown);
    }

    @Test
    void await_rethrowsOriginalError_unwrapped() {
        CompletableFuture<String> future = new CompletableFuture<>();
        OutOfMemoryError original = new OutOfMemoryError("simulated");
        future.completeExceptionally(original);

        OutOfMemoryError thrown = assertThrows(OutOfMemoryError.class, () -> FutureUtils.await(future));

        assertSame(original, thrown);
    }

    @Test
    void await_wrapsNonRuntimeCause_inIllegalStateException() throws Exception {
        // A checked exception can only surface as an ExecutionException cause via a raw
        // FutureTask backed by a Callable that declares a checked exception - CompletableFuture's
        // API does not allow completing exceptionally with a checked exception directly.
        Exception checkedCause = new Exception("checked failure");
        FutureTask<String> futureTask = new FutureTask<>(() -> {
            throw checkedCause;
        });
        futureTask.run();

        IllegalStateException thrown = assertThrows(IllegalStateException.class, () -> FutureUtils.await(futureTask));

        assertEquals("Lookup task failed", thrown.getMessage());
        assertSame(checkedCause, thrown.getCause());
    }

    @Test
    void await_restoresInterruptFlag_andThrows_whenInterrupted() throws Exception {
        ExecutorService executorService = Executors.newSingleThreadExecutor();
        try {
            Future<String> future = executorService.submit(() -> {
                Thread.sleep(5000);
                return "should not complete";
            });

            Thread awaitingThread = new Thread(() -> {
                try {
                    FutureUtils.await(future);
                    fail("Expected LookupInterruptedException due to interruption");
                } catch (LookupInterruptedException e) {
                    assertEquals("Interrupted while awaiting lookup result", e.getMessage());
                    assertInstanceOf(InterruptedException.class, e.getCause());
                    assertTrue(Thread.currentThread().isInterrupted(), "Interrupt flag should be restored");
                }
            });

            awaitingThread.start();
            // Give the awaiting thread a moment to actually enter future.get() before interrupting it.
            Thread.sleep(200);
            awaitingThread.interrupt();
            awaitingThread.join(5000);

            assertFalse(awaitingThread.isAlive(), "Awaiting thread should have completed after interruption");
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void awaitNext_returnsResult_forFirstCompletedTask() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            ExecutorCompletionService<String> completionService = new ExecutorCompletionService<>(executorService);
            completionService.submit(() -> "value");

            assertEquals("value", FutureUtils.awaitNext(completionService));
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void awaitNext_rethrowsOriginalRuntimeException_unwrapped() throws Exception {
        ExecutorService executorService = Executors.newSingleThreadExecutor();
        try {
            ExecutorCompletionService<String> completionService = new ExecutorCompletionService<>(executorService);
            IllegalArgumentException original = new IllegalArgumentException("boom");
            completionService.submit(() -> {
                throw original;
            });

            IllegalArgumentException thrown = assertThrows(IllegalArgumentException.class, () -> FutureUtils.awaitNext(completionService));

            assertSame(original, thrown);
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void awaitNext_restoresInterruptFlag_andThrows_whenInterrupted() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(1);
        try {
            ExecutorCompletionService<String> completionService = new ExecutorCompletionService<>(executorService);

            Thread awaitingThread = new Thread(() -> {
                try {
                    FutureUtils.awaitNext(completionService);
                    fail("Expected LookupInterruptedException due to interruption");
                } catch (LookupInterruptedException e) {
                    assertEquals("Interrupted while awaiting next completed lookup", e.getMessage());
                    assertInstanceOf(InterruptedException.class, e.getCause());
                    assertTrue(Thread.currentThread().isInterrupted(), "Interrupt flag should be restored");
                }
            });

            awaitingThread.start();
            // Give the awaiting thread a moment to actually enter completionService.take() before
            // interrupting it; no task is ever submitted, so take() blocks until interrupted.
            Thread.sleep(200);
            awaitingThread.interrupt();
            awaitingThread.join(5000);

            assertFalse(awaitingThread.isAlive(), "Awaiting thread should have completed after interruption");
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void race_returnsValid_forFirstCompletedTask_whenValid() {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            List<Callable<String>> tasks = List.of(
                    () -> "value",
                    () -> {
                        Thread.sleep(5000);
                        return "should not be awaited";
                    });

            FutureUtils.RaceResult<String> result = FutureUtils.race(executorService, tasks, s -> true);

            assertInstanceOf(FutureUtils.RaceResult.Valid.class, result);
            assertEquals("value", ((FutureUtils.RaceResult.Valid<String>) result).result());
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void race_awaitsRemainingTasks_whenFirstIsInvalid() {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            List<Callable<String>> tasks = List.of(() -> "invalid", () -> "valid");

            FutureUtils.RaceResult<String> result = FutureUtils.race(executorService, tasks, "valid"::equals);

            assertInstanceOf(FutureUtils.RaceResult.Valid.class, result);
            assertEquals("valid", ((FutureUtils.RaceResult.Valid<String>) result).result());
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void race_returnsValid_whenAConclusiveTaskArrivesAfterSeveralInconclusiveOnes() {
        ExecutorService executorService = Executors.newFixedThreadPool(4);
        try {
            List<Callable<String>> tasks = List.of(
                    () -> "invalid-1", () -> "invalid-2", () -> "invalid-3", () -> "valid");

            FutureUtils.RaceResult<String> result = FutureUtils.race(executorService, tasks, "valid"::equals);

            assertInstanceOf(FutureUtils.RaceResult.Valid.class, result);
            assertEquals("valid", ((FutureUtils.RaceResult.Valid<String>) result).result());
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void race_returnsNeitherValid_withAllOutcomes_whenNoneSatisfyPredicate() {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            List<Callable<String>> tasks = List.of(() -> "a", () -> "b");

            FutureUtils.RaceResult<String> result = FutureUtils.race(executorService, tasks, s -> false);

            assertInstanceOf(FutureUtils.RaceResult.NeitherValid.class, result);
            FutureUtils.RaceResult.NeitherValid<String> neither = (FutureUtils.RaceResult.NeitherValid<String>) result;
            assertTrue(neither.exceptions().isEmpty());
            assertEquals(Set.of("a", "b"), Set.copyOf(neither.outcomes()));
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void race_returnsNeitherValid_withAllExceptions_whenEveryTaskThrows() {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            IllegalArgumentException firstFailure = new IllegalArgumentException("first");
            IllegalArgumentException secondFailure = new IllegalArgumentException("second");
            List<Callable<String>> tasks = List.of(
                    () -> {
                        throw firstFailure;
                    },
                    () -> {
                        throw secondFailure;
                    });

            FutureUtils.RaceResult<String> result = FutureUtils.race(executorService, tasks, s -> true);

            assertInstanceOf(FutureUtils.RaceResult.NeitherValid.class, result);
            FutureUtils.RaceResult.NeitherValid<String> neither = (FutureUtils.RaceResult.NeitherValid<String>) result;
            assertTrue(neither.outcomes().isEmpty());
            assertEquals(Set.of(firstFailure, secondFailure), Set.copyOf(neither.exceptions()));
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void race_propagatesLookupInterruptedException_withoutAwaitingRemainingTasks() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(1);
        try {
            CountDownLatch neverCounts = new CountDownLatch(1);
            // First task blocks forever, so awaitNext() blocks until interrupted.
            List<Callable<String>> tasks = List.of(
                    () -> {
                        neverCounts.await();
                        return "should not complete";
                    },
                    () -> "second");

            AtomicReference<Object> outcome = new AtomicReference<>();
            Thread awaitingThread = new Thread(() -> {
                try {
                    outcome.set(FutureUtils.race(executorService, tasks, s -> false));
                } catch (Exception e) {
                    outcome.set(e);
                }
            });

            awaitingThread.start();
            Thread.sleep(300);
            awaitingThread.interrupt();
            awaitingThread.join(5000);

            assertFalse(awaitingThread.isAlive());
            assertInstanceOf(LookupInterruptedException.class, outcome.get());
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void race_throwsLookupSubmissionRejectedException_whenExecutorRejectsATask() {
        ExecutorService executorService = Executors.newFixedThreadPool(1);
        executorService.shutdown(); // No new submissions accepted, but this call itself is synchronous.

        List<Callable<String>> tasks = List.of(() -> "a", () -> "b");

        LookupSubmissionRejectedException thrown = assertThrows(LookupSubmissionRejectedException.class,
                () -> FutureUtils.race(executorService, tasks, s -> true));

        assertInstanceOf(RejectedExecutionException.class, thrown.getCause());
    }

    @Test
    void race_throwsIllegalArgumentException_whenTasksIsEmpty() {
        ExecutorService executorService = Executors.newFixedThreadPool(1);
        try {
            assertThrows(IllegalArgumentException.class, () -> FutureUtils.race(executorService, List.of(), s -> true));
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void race_propagatesPredicateException_ratherThanRecordingItAsALookupFailure() {
        // Predicate exceptions must propagate, not be recorded as lookup failures (review nit).
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            List<Callable<String>> tasks = List.of(() -> "a", () -> "b");
            IllegalStateException predicateBug = new IllegalStateException("predicate bug, not a lookup failure");

            IllegalStateException thrown = assertThrows(IllegalStateException.class, () -> FutureUtils.race(executorService, tasks, s -> {
                throw predicateBug;
            }));

            assertSame(predicateBug, thrown);
        } finally {
            executorService.shutdownNow();
        }
    }

    /**
     * Documents a known, unfixed liveness limitation: {@code shutdownNow()} on a queued task can
     * make {@code race(...)} hang forever. Bounded here via an outer timeout so this can't hang CI.
     */
    @Test
    void race_demonstratesKnownLimitation_shutdownNowCanDropAQueuedTaskAndHangIndefinitely() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(1);
        ExecutorService caller = Executors.newSingleThreadExecutor();
        try {
            CountDownLatch firstStarted = new CountDownLatch(1);
            List<Callable<String>> tasks = List.of(
                    () -> {
                        firstStarted.countDown();
                        new CountDownLatch(1).await(); // blocks until interrupted by shutdownNow()
                        return "labeled";
                    },
                    () -> "base" // queued behind the first task on this single-thread pool
            );

            // race() runs on its own thread so shutdownNow() below happens concurrently, not before.
            Future<?> raceCall = caller.submit(() -> FutureUtils.race(pool, tasks, s -> false));

            assertTrue(firstStarted.await(2, TimeUnit.SECONDS), "First task should have started running");
            pool.shutdownNow(); // interrupts the running task; silently drops the queued one

            assertThrows(TimeoutException.class, () -> raceCall.get(3, TimeUnit.SECONDS));
        } finally {
            caller.shutdownNow();
            pool.shutdownNow();
        }
    }

    /**
     * Documents the same known limitation for a saturated pool whose rejection policy silently drops
     * tasks ({@link ThreadPoolExecutor.DiscardPolicy}): the dropped task never completes and never
     * triggers a {@code RejectedExecutionException}, so {@code race(...)} hangs. Bounded by an outer timeout.
     */
    @Test
    void race_demonstratesKnownLimitation_discardPolicyDropsTasksSilentlyAndHangsIndefinitely() throws Exception {
        ThreadPoolExecutor pool = new ThreadPoolExecutor(1, 1, 0, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(1), new ThreadPoolExecutor.DiscardPolicy());
        ExecutorService caller = Executors.newSingleThreadExecutor();
        CountDownLatch releaseBlocker = new CountDownLatch(1);
        try {
            CountDownLatch blockerStarted = new CountDownLatch(1);
            pool.execute(() -> {
                blockerStarted.countDown();
                try {
                    releaseBlocker.await();
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            });
            assertTrue(blockerStarted.await(2, TimeUnit.SECONDS), "Blocker should be occupying the only thread");
            pool.execute(() -> { }); // fills the single queue slot, so every later submission is discarded

            List<Callable<String>> tasks = List.of(() -> "labeled", () -> "base");
            Future<?> raceCall = caller.submit(() -> FutureUtils.race(pool, tasks, s -> false));

            assertThrows(TimeoutException.class, () -> raceCall.get(3, TimeUnit.SECONDS));
        } finally {
            releaseBlocker.countDown();
            caller.shutdownNow();
            pool.shutdownNow();
        }
    }
}
