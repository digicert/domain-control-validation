package com.digicert.validation.utils;

import java.util.concurrent.RejectedExecutionException;

/**
 * Thrown by {@link FutureUtils#race(java.util.concurrent.ExecutorService, java.util.List,
 * java.util.function.Predicate)} when the executor rejects a lookup submission (e.g. shut down
 * or saturated). Callers wanting a sequential fallback should catch this specifically.
 */
public class LookupSubmissionRejectedException extends RuntimeException {

    public LookupSubmissionRejectedException(String message, RejectedExecutionException cause) {
        super(message, cause);
    }
}
