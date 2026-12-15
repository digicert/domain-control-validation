package com.digicert.validation.mpic;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.slf4j.LoggerFactory;
import com.digicert.validation.DcvConfiguration;
import com.digicert.validation.DcvContext;
import com.digicert.validation.enums.DcvError;
import com.digicert.validation.methods.file.validate.MpicFileDetails;
import com.digicert.validation.mpic.api.AgentStatus;
import com.digicert.validation.mpic.api.MpicStatus;
import com.digicert.validation.mpic.api.dns.DnssecStatus;
import com.digicert.validation.mpic.api.file.MpicFileResponse;
import com.digicert.validation.mpic.api.file.PrimaryFileResponse;
import com.digicert.validation.mpic.api.file.SecondaryFileResponse;
import com.digicert.validation.utils.LookupInterruptedException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static com.digicert.validation.mpic.api.AgentStatus.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.when;

class MpicFileServiceTest {

    private DcvContext dcvContext;
    private MpicClientInterface mpicClient;
    private MpicFileService mpicFileService;

    @BeforeEach
    void setUp() {
        DcvConfiguration config = new DcvConfiguration.DcvConfigurationBuilder().build();
        dcvContext = spy(new DcvContext(config));
        mpicClient = mock(MpicClientInterface.class);
        doReturn(mpicClient).when(dcvContext).get(MpicClientInterface.class);
        mpicFileService = new MpicFileService(dcvContext);
    }

    private MpicFileService mpicFileServiceWithExecutor(ExecutorService executorService) {
        DcvConfiguration config = new DcvConfiguration.DcvConfigurationBuilder()
                .fileLookupExecutor(executorService)
                .build();
        DcvContext executorDcvContext = spy(new DcvContext(config));
        doReturn(mpicClient).when(executorDcvContext).get(MpicClientInterface.class);
        return new MpicFileService(executorDcvContext);
    }

    private MpicFileResponse createMpicFileResponse(PrimaryFileResponse primary,
                                                    List<SecondaryFileResponse> secondary,
                                                    MpicStatus mpicStatus) {
        return new MpicFileResponse(primary, secondary, mpicStatus, 2, null );
    }

    @Test
    void returnsInvalidResponseWhenMpicFileResponseIsNull() {
        when(mpicClient.getMpicFileResponse("url", "randomValue")).thenReturn(null);
        MpicFileDetails details = mpicFileService.getMpicFileDetails(List.of("url"), "randomValue");
        assertEquals(DcvError.MPIC_INVALID_RESPONSE, details.dcvError());
        assertEquals("url", details.fileUrl());
    }

    @Test
    void returnsInvalidResponseWhenPrimaryFileResponseIsNull() {
        MpicFileResponse response = createMpicFileResponse(null, Collections.emptyList(), MpicStatus.CORROBORATED);
        when(mpicClient.getMpicFileResponse("url", "randomValue")).thenReturn(response);
        MpicFileDetails details = mpicFileService.getMpicFileDetails(List.of("url"), "randomValue");
        assertEquals(DcvError.MPIC_INVALID_RESPONSE, details.dcvError());
    }

    @Test
    void returnsInvalidResponseWhenMpicStatusIsError() {
        PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "abc", "abc", "file-contents");
        MpicFileResponse response = createMpicFileResponse(primary, Collections.emptyList(), MpicStatus.ERROR);
        when(mpicClient.getMpicFileResponse("url", "randomValue")).thenReturn(response);
        MpicFileDetails details = mpicFileService.getMpicFileDetails(List.of("url"), "randomValue");
        assertEquals(DcvError.MPIC_INVALID_RESPONSE, details.dcvError());
    }

    @Test
    void returnsMappedErrorWhenAgentStatusIsNotFileSuccess() {
        PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 400, FILE_CLIENT_ERROR, "abc", "abc", "file-contents");
        MpicFileResponse response = createMpicFileResponse(primary, Collections.emptyList(), MpicStatus.CORROBORATED);
        when(mpicClient.getMpicFileResponse("url", "randomValue")).thenReturn(response);

        MpicFileDetails details = mpicFileService.getMpicFileDetails(List.of("url"), "randomValue");
        assertEquals(DcvError.FILE_VALIDATION_CLIENT_ERROR, details.dcvError());
    }

    @Test
    void returnsEmptyResponseErrorWhenFileContentsIsNull() {
        PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "abc", "abc", null);
        MpicFileResponse response = createMpicFileResponse(primary, Collections.emptyList(), MpicStatus.CORROBORATED);
        when(mpicClient.getMpicFileResponse("url", "randomValue")).thenReturn(response);

        MpicFileDetails details = mpicFileService.getMpicFileDetails(List.of("url"), "randomValue");
        assertEquals(DcvError.FILE_VALIDATION_EMPTY_RESPONSE, details.dcvError());
    }

    @Test
    void returnsEmptyResponseErrorWhenFileContentsIsEmpty() {
        PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "abc", "abc", "");
        MpicFileResponse response = createMpicFileResponse(primary, Collections.emptyList(), MpicStatus.CORROBORATED);
        when(mpicClient.getMpicFileResponse("url", "randomValue")).thenReturn(response);

        MpicFileDetails details = mpicFileService.getMpicFileDetails(List.of("url"), "randomValue");
        assertEquals(DcvError.FILE_VALIDATION_EMPTY_RESPONSE, details.dcvError());
    }

    @Test
    void returnsCorroborationErrorWhenStatusNonCorroborated() {
        PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "abc", "abc", "file-contents");
        MpicFileResponse response = createMpicFileResponse(primary, Collections.emptyList(), MpicStatus.NON_CORROBORATED);
        when(mpicClient.getMpicFileResponse("url", "randomValue")).thenReturn(response);

        MpicFileDetails details = mpicFileService.getMpicFileDetails(List.of("url"), "randomValue");
        assertEquals(DcvError.MPIC_CORROBORATION_ERROR, details.dcvError());
    }

    @Test
    void returnsValidWhenAllIsGood() {
        PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "abc", "abc", "file-contents");
        SecondaryFileResponse secondary = new SecondaryFileResponse("agent2", 200, FILE_SUCCESS, true);
        MpicFileResponse response = createMpicFileResponse(primary, List.of(secondary), MpicStatus.CORROBORATED);
        when(mpicClient.getMpicFileResponse("url", "randomValue")).thenReturn(response);

        MpicFileDetails details = mpicFileService.getMpicFileDetails(List.of("url"), "randomValue");
        assertNull(details.dcvError());
        assertEquals("file-contents", details.fileContents());
        assertEquals("url", details.fileUrl());
        assertEquals(200, details.statusCode());
        assertNotNull(details.mpicDetails());
        assertTrue(details.mpicDetails().corroborated());
        assertEquals("agent1", details.mpicDetails().primaryAgentId());
        assertEquals(1, details.mpicDetails().secondaryServersChecked());
        assertEquals(1, details.mpicDetails().secondaryServersCorroborated());
        assertTrue(details.mpicDetails().agentIdToCorroboration().get("agent2"));
    }

    @Test
    void returnsFirstValidOrFirstErrorForMultipleUrls() {
        // First URL returns error, second is valid
        PrimaryFileResponse errorPrimary = new PrimaryFileResponse("agent1", 400, FILE_CLIENT_ERROR, "abc", "abc", "file-contents");
        MpicFileResponse errorResponse = createMpicFileResponse(errorPrimary, Collections.emptyList(), MpicStatus.CORROBORATED);

        PrimaryFileResponse validPrimary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "abc", "abc", "file-contents");
        MpicFileResponse validResponse = createMpicFileResponse(validPrimary, Collections.emptyList(), MpicStatus.CORROBORATED);

        when(mpicClient.getMpicFileResponse("url1", "randomValue")).thenReturn(errorResponse);
        when(mpicClient.getMpicFileResponse("url2", "randomValue")).thenReturn(validResponse);

        MpicFileDetails details = mpicFileService.getMpicFileDetails(List.of("url1", "url2"), "randomValue");
        assertNull(details.dcvError());
        assertEquals("file-contents", details.fileContents());

        // Now, both error
        when(mpicClient.getMpicFileResponse("url2", "randomValue")).thenReturn(errorResponse);
        MpicFileDetails errorDetails = mpicFileService.getMpicFileDetails(List.of("url1", "url2"), "randomValue");
        assertEquals(DcvError.FILE_VALIDATION_CLIENT_ERROR, errorDetails.dcvError());
    }

    @ParameterizedTest
    @MethodSource("agentStatusToErrorMapping")
    void mapsDifferentAgentStatusesToCorrectDcvErrors(AgentStatus agentStatus, DcvError expectedError) {
        // Setup
        PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 400, agentStatus, "abc", "abc", "file-contents");
        MpicFileResponse response = createMpicFileResponse(primary, Collections.emptyList(), MpicStatus.CORROBORATED);
        when(mpicClient.getMpicFileResponse("url", "randomValue")).thenReturn(response);

        // Execute
        MpicFileDetails details = mpicFileService.getMpicFileDetails(List.of("url"), "randomValue");

        // Verify
        assertEquals(expectedError, details.dcvError());
        assertEquals("url", details.fileUrl());
        assertEquals("file-contents", details.fileContents());
    }

    @Test
    void getMpicFileSingleUrlSuccess(){
        PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "abc", "abc", "file-contents");
        SecondaryFileResponse secondary = new SecondaryFileResponse("agent2", 200, FILE_SUCCESS, true);
        MpicFileResponse response = createMpicFileResponse(primary, List.of(secondary), MpicStatus.CORROBORATED);
        when(mpicClient.getMpicFileResponse("url", "randomValue")).thenReturn(response);

        MpicFileDetails details = mpicFileService.getMpicFileDetails("url", "randomValue");
        assertNull(details.dcvError());
        assertEquals("file-contents", details.fileContents());
        assertEquals("url", details.fileUrl());
        assertEquals(200, details.statusCode());
        assertNotNull(details.mpicDetails());
        assertTrue(details.mpicDetails().corroborated());
        assertEquals("agent1", details.mpicDetails().primaryAgentId());
        assertEquals(1, details.mpicDetails().secondaryServersChecked());
        assertEquals(1, details.mpicDetails().secondaryServersCorroborated());
        assertTrue(details.mpicDetails().agentIdToCorroboration().get("agent2"));
    }

    @Test
    void getMpicFileSingleUrlErrorValueNotFound(){
        PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "abc", "abc", "file-contents");
        MpicFileResponse response = createMpicFileResponse(primary, Collections.emptyList(), MpicStatus.VALUE_NOT_FOUND);
        when(mpicClient.getMpicFileResponse("url", "randomValue")).thenReturn(response);

        MpicFileDetails details = mpicFileService.getMpicFileDetails("url", "randomValue");
        assertEquals(DcvError.FILE_VALIDATION_NOT_FOUND, details.dcvError());
        assertEquals("url", details.fileUrl());
    }

    @Test
    void getPrimaryOnlyFileResponseFileSuccess(){
        PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "abc", "abc", "file-contents");
        when(mpicClient.getPrimaryOnlyFileResponse("url")).thenReturn(primary);

        PrimaryFileResponse response = mpicFileService.getPrimaryOnlyFileResponse(List.of("url"));
        assertEquals(primary, response);
    }

    @Test
    void getPrimaryOnlyFileResponseFileFirstResultIsError(){
        PrimaryFileResponse primary1 = new PrimaryFileResponse("agent1", 500, FILE_CLIENT_ERROR, "abc", "abc", "bad-contents");
        when(mpicClient.getPrimaryOnlyFileResponse("url1")).thenReturn(primary1);
        PrimaryFileResponse primary2 = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "abc", "abc", "file-contents");
        when(mpicClient.getPrimaryOnlyFileResponse("url2")).thenReturn(primary2);

        PrimaryFileResponse response = mpicFileService.getPrimaryOnlyFileResponse(List.of("url1", "url2"));
        assertEquals(primary2, response);
    }

    @Test
    void getPrimaryOnlyFileResponseAllResultsAreErrors(){
        PrimaryFileResponse primary1 = new PrimaryFileResponse("agent1", 500, FILE_CLIENT_ERROR, "abc", "abc", "bad-contents");
        when(mpicClient.getPrimaryOnlyFileResponse("url1")).thenReturn(primary1);
        PrimaryFileResponse primary2 = new PrimaryFileResponse("agent1", 400, FILE_BAD_REQUEST, "abc", "abc", "worse-contents");
        when(mpicClient.getPrimaryOnlyFileResponse("url2")).thenReturn(primary2);

        PrimaryFileResponse response = mpicFileService.getPrimaryOnlyFileResponse(List.of("url1", "url2"));
        assertEquals(primary1, response);
    }

    @Test
    void dnssecDetailsIsAlwaysNotCheckedForFileValidation() {
        PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "abc", "abc", "file-contents");
        MpicFileResponse response = createMpicFileResponse(primary, Collections.emptyList(), MpicStatus.CORROBORATED);
        when(mpicClient.getMpicFileResponse("url", "randomValue")).thenReturn(response);

        MpicFileDetails details = mpicFileService.getMpicFileDetails("url", "randomValue");

        assertNotNull(details.mpicDetails().dnssecDetails());
        assertEquals(DnssecStatus.NOT_CHECKED, details.mpicDetails().dnssecDetails().dnssecStatus());
        assertNull(details.mpicDetails().dnssecDetails().dnssecError());
        assertNull(details.mpicDetails().dnssecDetails().errorLocation());
        assertNull(details.mpicDetails().dnssecDetails().errorDetails());
    }

    @Test
    void mapAgentStatusToDcvError_returnsFileValidationTimeoutWhenAgentStatusIsNull() {
        DcvError result = MpicFileService.mapAgentStatusToDcvError(null);
        assertEquals(DcvError.MPIC_INVALID_RESPONSE, result);
    }

    static Stream<Arguments> agentStatusToErrorMapping() {
        return Stream.of(
                Arguments.of(FILE_BAD_REQUEST, DcvError.FILE_VALIDATION_BAD_REQUEST),
                Arguments.of(FILE_CLIENT_ERROR, DcvError.FILE_VALIDATION_CLIENT_ERROR),
                Arguments.of(FILE_REQUEST_TIMEOUT, DcvError.FILE_VALIDATION_TIMEOUT),
                Arguments.of(FILE_BAD_RESPONSE, DcvError.FILE_VALIDATION_BAD_RESPONSE),
                Arguments.of(FILE_NOT_FOUND, DcvError.FILE_VALIDATION_NOT_FOUND),
                Arguments.of(FILE_TOO_LARGE, DcvError.FILE_VALIDATION_INVALID_CONTENT),
                Arguments.of(FILE_SERVER_ERROR, DcvError.FILE_VALIDATION_INVALID_STATUS_CODE),

                // This should never happen, but we handle it gracefully
                Arguments.of(DNS_LOOKUP_BAD_REQUEST, DcvError.MPIC_INVALID_RESPONSE)
        );
    }

    // --- Concurrent (fileLookupExecutor-configured) behavior: getMpicFileDetails(List, String) ---

    @Test
    void getMpicFileDetails_withExecutor_submitsBothLookupsConcurrently() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            // Both lookups must have actually started (not merely be queued) before either is
            // allowed to complete. If the implementation were still sequential, the second lookup
            // would never start until the first one returns, and this latch would time out.
            CountDownLatch bothLookupsStarted = new CountDownLatch(2);
            CountDownLatch releaseLookups = new CountDownLatch(1);

            when(mpicClient.getMpicFileResponse("url1", "randomValue")).thenAnswer(invocation -> {
                bothLookupsStarted.countDown();
                releaseLookups.await(5, TimeUnit.SECONDS);
                PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url1", "url1", "file-contents");
                return createMpicFileResponse(primary, Collections.emptyList(), MpicStatus.CORROBORATED);
            });
            when(mpicClient.getMpicFileResponse("url2", "randomValue")).thenAnswer(invocation -> {
                bothLookupsStarted.countDown();
                releaseLookups.await(5, TimeUnit.SECONDS);
                PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url2", "url2", "file-contents");
                return createMpicFileResponse(primary, Collections.emptyList(), MpicStatus.CORROBORATED);
            });

            Thread caller = new Thread(() -> concurrentService.getMpicFileDetails(List.of("url1", "url2"), "randomValue"));
            caller.start();
            try {
                assertTrue(bothLookupsStarted.await(5, TimeUnit.SECONDS),
                        "both URL lookups should have been submitted and started concurrently");
            } finally {
                releaseLookups.countDown();
                caller.join(5000);
            }
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getMpicFileDetails_withExecutor_cancelsSlowerLookup_whenFasterOneSucceeds() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            // Block the slower URL's lookup until interrupted, recording whether it genuinely was
            // interrupted (not merely abandoned) once the faster lookup wins the race.
            CountDownLatch secondLookupStarted = new CountDownLatch(1);
            CountDownLatch secondLookupInterrupted = new CountDownLatch(1);
            lenient().when(mpicClient.getMpicFileResponse("url2", "randomValue")).thenAnswer(invocation -> {
                secondLookupStarted.countDown();
                try {
                    new CountDownLatch(1).await(5, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    secondLookupInterrupted.countDown();
                    throw e;
                }
                PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url2", "url2", "file-contents");
                return createMpicFileResponse(primary, Collections.emptyList(), MpicStatus.CORROBORATED);
            });

            // Only return url1's result once url2 has genuinely started running, so cancellation
            // is guaranteed to race against an already-running task rather than possibly
            // pre-empting it before it was ever scheduled (which would also leave it uninterrupted
            // but for an uninteresting reason - it never ran at all).
            PrimaryFileResponse validPrimary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url1", "url1", "file-contents");
            MpicFileResponse validResponse = createMpicFileResponse(validPrimary, Collections.emptyList(), MpicStatus.CORROBORATED);
            when(mpicClient.getMpicFileResponse("url1", "randomValue")).thenAnswer(invocation -> {
                assertTrue(secondLookupStarted.await(5, TimeUnit.SECONDS), "second lookup should have started first");
                return validResponse;
            });

            long start = System.nanoTime();
            MpicFileDetails details = concurrentService.getMpicFileDetails(List.of("url1", "url2"), "randomValue");
            long elapsedMillis = (System.nanoTime() - start) / 1_000_000;

            assertNull(details.dcvError());
            assertEquals("url1", details.fileUrl());
            // getMpicFileDetails() must not have waited for the (still-blocked) second lookup.
            assertTrue(elapsedMillis < 5000, "getMpicFileDetails() should not wait on the pre-empted second lookup");

            assertTrue(secondLookupStarted.await(2, TimeUnit.SECONDS), "second lookup should have started");
            assertTrue(secondLookupInterrupted.await(2, TimeUnit.SECONDS),
                    "second lookup's future should have been interrupted via cancel(true), not merely abandoned");
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getMpicFileDetails_withExecutor_fallsBackToSecondUrl_whenFirstFails() {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            PrimaryFileResponse errorPrimary = new PrimaryFileResponse("agent1", 400, FILE_CLIENT_ERROR, "url1", "url1", "file-contents");
            MpicFileResponse errorResponse = createMpicFileResponse(errorPrimary, Collections.emptyList(), MpicStatus.CORROBORATED);
            when(mpicClient.getMpicFileResponse("url1", "randomValue")).thenReturn(errorResponse);

            PrimaryFileResponse validPrimary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url2", "url2", "file-contents");
            MpicFileResponse validResponse = createMpicFileResponse(validPrimary, Collections.emptyList(), MpicStatus.CORROBORATED);
            when(mpicClient.getMpicFileResponse("url2", "randomValue")).thenReturn(validResponse);

            MpicFileDetails details = concurrentService.getMpicFileDetails(List.of("url1", "url2"), "randomValue");

            assertNull(details.dcvError());
            assertEquals("url2", details.fileUrl());
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getMpicFileDetails_withExecutor_gracefulDegradation_whenOneLookupThrowsAndOtherIsInvalid() {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            RuntimeException lookupFailure = new RuntimeException("simulated MPIC client failure");
            when(mpicClient.getMpicFileResponse("url1", "randomValue")).thenThrow(lookupFailure);

            PrimaryFileResponse errorPrimary = new PrimaryFileResponse("agent1", 404, FILE_NOT_FOUND, "url2", "url2", "file-contents");
            MpicFileResponse errorResponse = createMpicFileResponse(errorPrimary, Collections.emptyList(), MpicStatus.CORROBORATED);
            when(mpicClient.getMpicFileResponse("url2", "randomValue")).thenReturn(errorResponse);

            // A sibling lookup's technical failure (exception) must not turn an otherwise
            // understandable inconclusive validation result into a handler exception: the
            // normal (if invalid) result from url2 should be returned, not the exception.
            MpicFileDetails details = concurrentService.getMpicFileDetails(List.of("url1", "url2"), "randomValue");

            assertEquals(DcvError.FILE_VALIDATION_NOT_FOUND, details.dcvError());
            assertEquals("url2", details.fileUrl());
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getMpicFileDetails_withExecutor_propagatesExceptionWithSuppressedSibling_whenBothLookupsThrow() {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            RuntimeException firstFailure = new RuntimeException("first simulated MPIC client failure");
            RuntimeException secondFailure = new RuntimeException("second simulated MPIC client failure");
            when(mpicClient.getMpicFileResponse("url1", "randomValue")).thenThrow(firstFailure);
            when(mpicClient.getMpicFileResponse("url2", "randomValue")).thenThrow(secondFailure);

            RuntimeException thrown = assertThrows(RuntimeException.class,
                    () -> concurrentService.getMpicFileDetails(List.of("url1", "url2"), "randomValue"));

            assertEquals(1, thrown.getSuppressed().length);
            assertTrue(thrown == firstFailure || thrown == secondFailure);
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getMpicFileDetails_withExecutor_matchesSequentialErrorSelection_regardlessOfFinishOrder() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            // Force url2 to complete (and be enqueued in the completion service) well before
            // url1 returns - the opposite of list order - and assert the result still matches
            // url1 (the first URL in the list), proving selection follows list order rather than
            // race-finish order, matching the sequential path's deterministic behavior.
            CountDownLatch url2Returning = new CountDownLatch(1);

            PrimaryFileResponse errorPrimary1 = new PrimaryFileResponse("agent1", 400, FILE_CLIENT_ERROR, "url1", "url1", "file-contents");
            MpicFileResponse errorResponse1 = createMpicFileResponse(errorPrimary1, Collections.emptyList(), MpicStatus.CORROBORATED);
            when(mpicClient.getMpicFileResponse("url1", "randomValue")).thenAnswer(invocation -> {
                assertTrue(url2Returning.await(5, TimeUnit.SECONDS), "url2 lookup should have completed first");
                // Give url2's future time to actually complete and be enqueued in the
                // completion service before url1 returns its own result.
                Thread.sleep(200);
                return errorResponse1;
            });

            PrimaryFileResponse errorPrimary2 = new PrimaryFileResponse("agent1", 404, FILE_NOT_FOUND, "url2", "url2", "file-contents");
            MpicFileResponse errorResponse2 = createMpicFileResponse(errorPrimary2, Collections.emptyList(), MpicStatus.CORROBORATED);
            when(mpicClient.getMpicFileResponse("url2", "randomValue")).thenAnswer(invocation -> {
                url2Returning.countDown();
                return errorResponse2;
            });

            MpicFileDetails details = concurrentService.getMpicFileDetails(List.of("url1", "url2"), "randomValue");

            assertEquals(DcvError.FILE_VALIDATION_CLIENT_ERROR, details.dcvError());
            assertEquals("url1", details.fileUrl());

            // Confirm the sequential path (same inputs) would make the identical choice.
            MpicFileDetails sequential = mpicFileService.getMpicFileDetails(List.of("url1", "url2"), "randomValue");
            assertEquals(sequential.dcvError(), details.dcvError());
            assertEquals(sequential.fileUrl(), details.fileUrl());
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getMpicFileDetails_withExecutor_singleUrl_behavesSameAsSequential() {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url", "url", "file-contents");
            MpicFileResponse response = createMpicFileResponse(primary, Collections.emptyList(), MpicStatus.CORROBORATED);
            when(mpicClient.getMpicFileResponse("url", "randomValue")).thenReturn(response);

            MpicFileDetails details = concurrentService.getMpicFileDetails(List.of("url"), "randomValue");

            assertNull(details.dcvError());
            assertEquals("url", details.fileUrl());
        } finally {
            executorService.shutdownNow();
        }
    }

    // --- Concurrent (fileLookupExecutor-configured) behavior: getPrimaryOnlyFileResponse(List) ---

    @Test
    void getPrimaryOnlyFileResponse_withExecutor_submitsBothLookupsConcurrently() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            CountDownLatch bothLookupsStarted = new CountDownLatch(2);
            CountDownLatch releaseLookups = new CountDownLatch(1);

            when(mpicClient.getPrimaryOnlyFileResponse("url1")).thenAnswer(invocation -> {
                bothLookupsStarted.countDown();
                releaseLookups.await(5, TimeUnit.SECONDS);
                return new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url1", "url1", "file-contents");
            });
            when(mpicClient.getPrimaryOnlyFileResponse("url2")).thenAnswer(invocation -> {
                bothLookupsStarted.countDown();
                releaseLookups.await(5, TimeUnit.SECONDS);
                return new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url2", "url2", "file-contents");
            });

            Thread caller = new Thread(() -> concurrentService.getPrimaryOnlyFileResponse(List.of("url1", "url2")));
            caller.start();
            try {
                assertTrue(bothLookupsStarted.await(5, TimeUnit.SECONDS),
                        "both URL lookups should have been submitted and started concurrently");
            } finally {
                releaseLookups.countDown();
                caller.join(5000);
            }
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getPrimaryOnlyFileResponse_withExecutor_cancelsSlowerLookup_whenFasterOneSucceeds() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            CountDownLatch secondLookupStarted = new CountDownLatch(1);
            CountDownLatch secondLookupInterrupted = new CountDownLatch(1);
            lenient().when(mpicClient.getPrimaryOnlyFileResponse("url2")).thenAnswer(invocation -> {
                secondLookupStarted.countDown();
                try {
                    new CountDownLatch(1).await(5, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    secondLookupInterrupted.countDown();
                    throw e;
                }
                return new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url2", "url2", "file-contents");
            });

            // Only return url1's result once url2 has genuinely started running, so cancellation
            // is guaranteed to race against an already-running task rather than possibly
            // pre-empting it before it was ever scheduled.
            PrimaryFileResponse primary1 = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url1", "url1", "file-contents");
            when(mpicClient.getPrimaryOnlyFileResponse("url1")).thenAnswer(invocation -> {
                assertTrue(secondLookupStarted.await(5, TimeUnit.SECONDS), "second lookup should have started first");
                return primary1;
            });

            long start = System.nanoTime();
            PrimaryFileResponse response = concurrentService.getPrimaryOnlyFileResponse(List.of("url1", "url2"));
            long elapsedMillis = (System.nanoTime() - start) / 1_000_000;

            assertEquals(primary1, response);
            assertTrue(elapsedMillis < 5000, "getPrimaryOnlyFileResponse() should not wait on the pre-empted second lookup");

            assertTrue(secondLookupStarted.await(2, TimeUnit.SECONDS), "second lookup should have started");
            assertTrue(secondLookupInterrupted.await(2, TimeUnit.SECONDS),
                    "second lookup's future should have been interrupted via cancel(true), not merely abandoned");
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getPrimaryOnlyFileResponse_withExecutor_fallsBackToSecondUrl_whenFirstFails() {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            PrimaryFileResponse primary1 = new PrimaryFileResponse("agent1", 500, FILE_CLIENT_ERROR, "url1", "url1", "bad-contents");
            when(mpicClient.getPrimaryOnlyFileResponse("url1")).thenReturn(primary1);
            PrimaryFileResponse primary2 = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url2", "url2", "file-contents");
            when(mpicClient.getPrimaryOnlyFileResponse("url2")).thenReturn(primary2);

            PrimaryFileResponse response = concurrentService.getPrimaryOnlyFileResponse(List.of("url1", "url2"));

            assertEquals(primary2, response);
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getPrimaryOnlyFileResponse_withExecutor_gracefulDegradation_whenOneLookupThrowsAndOtherIsInvalid() {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            RuntimeException lookupFailure = new RuntimeException("simulated MPIC client failure");
            when(mpicClient.getPrimaryOnlyFileResponse("url1")).thenThrow(lookupFailure);

            PrimaryFileResponse errorPrimary = new PrimaryFileResponse("agent1", 404, FILE_NOT_FOUND, "url2", "url2", "file-contents");
            when(mpicClient.getPrimaryOnlyFileResponse("url2")).thenReturn(errorPrimary);

            PrimaryFileResponse response = concurrentService.getPrimaryOnlyFileResponse(List.of("url1", "url2"));

            assertEquals(errorPrimary, response);
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getPrimaryOnlyFileResponse_withExecutor_propagatesExceptionWithSuppressedSibling_whenBothLookupsThrow() {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            RuntimeException firstFailure = new RuntimeException("first simulated MPIC client failure");
            RuntimeException secondFailure = new RuntimeException("second simulated MPIC client failure");
            when(mpicClient.getPrimaryOnlyFileResponse("url1")).thenThrow(firstFailure);
            when(mpicClient.getPrimaryOnlyFileResponse("url2")).thenThrow(secondFailure);

            RuntimeException thrown = assertThrows(RuntimeException.class,
                    () -> concurrentService.getPrimaryOnlyFileResponse(List.of("url1", "url2")));

            assertEquals(1, thrown.getSuppressed().length);
            assertTrue(thrown == firstFailure || thrown == secondFailure);
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getPrimaryOnlyFileResponse_withExecutor_matchesSequentialErrorSelection_regardlessOfFinishOrder() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            // Force url2 to complete (and be enqueued in the completion service) well before
            // url1 returns - the opposite of list order - and assert the result still matches
            // url1 (the first URL in the list), proving selection follows list order rather than
            // race-finish order, matching the sequential path's deterministic behavior.
            CountDownLatch url2Returning = new CountDownLatch(1);

            PrimaryFileResponse primary1 = new PrimaryFileResponse("agent1", 500, FILE_CLIENT_ERROR, "url1", "url1", "bad-contents");
            when(mpicClient.getPrimaryOnlyFileResponse("url1")).thenAnswer(invocation -> {
                assertTrue(url2Returning.await(5, TimeUnit.SECONDS), "url2 lookup should have completed first");
                // Give url2's future time to actually complete and be enqueued in the
                // completion service before url1 returns its own result.
                Thread.sleep(200);
                return primary1;
            });

            PrimaryFileResponse primary2 = new PrimaryFileResponse("agent1", 400, FILE_BAD_REQUEST, "url2", "url2", "worse-contents");
            when(mpicClient.getPrimaryOnlyFileResponse("url2")).thenAnswer(invocation -> {
                url2Returning.countDown();
                return primary2;
            });

            PrimaryFileResponse response = concurrentService.getPrimaryOnlyFileResponse(List.of("url1", "url2"));

            assertEquals(primary1, response);

            // Confirm the sequential path (same inputs) would make the identical choice.
            PrimaryFileResponse sequential = mpicFileService.getPrimaryOnlyFileResponse(List.of("url1", "url2"));
            assertEquals(sequential, response);
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getPrimaryOnlyFileResponse_withExecutor_singleUrl_behavesSameAsSequential() {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            PrimaryFileResponse primary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url", "url", "file-contents");
            when(mpicClient.getPrimaryOnlyFileResponse("url")).thenReturn(primary);

            PrimaryFileResponse response = concurrentService.getPrimaryOnlyFileResponse(List.of("url"));

            assertEquals(primary, response);
        } finally {
            executorService.shutdownNow();
        }
    }

    // --- Executor rejection, interruption propagation, and degradation logging ---

    @Test
    void getMpicFileDetails_withExecutor_fallsBackToSequential_whenExecutorRejectsTasks() {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        executorService.shutdown();
        MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

        PrimaryFileResponse validPrimary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url1", "url1", "file-contents");
        MpicFileResponse validResponse = createMpicFileResponse(validPrimary, Collections.emptyList(), MpicStatus.CORROBORATED);
        when(mpicClient.getMpicFileResponse("url1", "randomValue")).thenReturn(validResponse);
        lenient().when(mpicClient.getMpicFileResponse("url2", "randomValue")).thenReturn(validResponse);

        MpicFileDetails details = concurrentService.getMpicFileDetails(List.of("url1", "url2"), "randomValue");

        assertNull(details.dcvError());
        assertEquals("url1", details.fileUrl());
    }

    @Test
    void getPrimaryOnlyFileResponse_withExecutor_fallsBackToSequential_whenExecutorRejectsTasks() {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        executorService.shutdown();
        MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

        PrimaryFileResponse primary1 = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url1", "url1", "file-contents");
        when(mpicClient.getPrimaryOnlyFileResponse("url1")).thenReturn(primary1);
        lenient().when(mpicClient.getPrimaryOnlyFileResponse("url2")).thenReturn(primary1);

        PrimaryFileResponse response = concurrentService.getPrimaryOnlyFileResponse(List.of("url1", "url2"));

        assertEquals(primary1, response);
    }

    @Test
    void getMpicFileDetails_withExecutor_propagatesInterruption_insteadOfReturningInconclusiveResult() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            // url1 completes quickly with an inconclusive result; url2 stays in flight, so the
            // calling thread is blocked on the second await when it is interrupted.
            CountDownLatch releaseUrl2 = new CountDownLatch(1);
            PrimaryFileResponse errorPrimary = new PrimaryFileResponse("agent1", 404, FILE_NOT_FOUND, "url1", "url1", "file-contents");
            MpicFileResponse errorResponse = createMpicFileResponse(errorPrimary, Collections.emptyList(), MpicStatus.CORROBORATED);
            when(mpicClient.getMpicFileResponse("url1", "randomValue")).thenReturn(errorResponse);
            when(mpicClient.getMpicFileResponse("url2", "randomValue")).thenAnswer(invocation -> {
                releaseUrl2.await(5, TimeUnit.SECONDS);
                return errorResponse;
            });

            AtomicReference<Object> outcome = new AtomicReference<>();
            AtomicBoolean interruptFlagRestored = new AtomicBoolean();
            Thread caller = new Thread(() -> {
                try {
                    outcome.set(concurrentService.getMpicFileDetails(List.of("url1", "url2"), "randomValue"));
                } catch (Exception e) {
                    outcome.set(e);
                }
                interruptFlagRestored.set(Thread.currentThread().isInterrupted());
            });
            caller.start();
            Thread.sleep(300);
            caller.interrupt();
            caller.join(5000);
            releaseUrl2.countDown();

            assertFalse(caller.isAlive());
            assertInstanceOf(LookupInterruptedException.class, outcome.get(),
                    "interruption must propagate, not be converted into a validation result");
            assertTrue(interruptFlagRestored.get());
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getMpicFileDetails_withExecutor_logsLookupFailure_whenGracefullyDegrading() throws Exception {
        Logger serviceLogger = (Logger) LoggerFactory.getLogger(MpicFileService.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        serviceLogger.addAppender(appender);
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            RuntimeException lookupFailure = new RuntimeException("MPIC infrastructure down");
            when(mpicClient.getMpicFileResponse("url1", "randomValue")).thenThrow(lookupFailure);

            PrimaryFileResponse errorPrimary = new PrimaryFileResponse("agent1", 404, FILE_NOT_FOUND, "url2", "url2", "file-contents");
            MpicFileResponse errorResponse = createMpicFileResponse(errorPrimary, Collections.emptyList(), MpicStatus.CORROBORATED);
            when(mpicClient.getMpicFileResponse("url2", "randomValue")).thenReturn(errorResponse);

            concurrentService.getMpicFileDetails(List.of("url1", "url2"), "randomValue");

            ILoggingEvent warning = appender.list.stream()
                    .filter(event -> event.getFormattedMessage().contains("file_lookup_failed_degraded"))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("expected a degradation warning to be logged"));
            assertEquals(Level.WARN, warning.getLevel());
            // No caller-supplied value (e.g. the URL) is written to the log.
            assertFalse(warning.getFormattedMessage().contains("url1"));
            assertFalse(warning.getFormattedMessage().contains("url2"));
            assertNotNull(warning.getThrowableProxy());
            assertEquals("MPIC infrastructure down", warning.getThrowableProxy().getMessage());
        } finally {
            serviceLogger.detachAppender(appender);
            executorService.shutdownNow();
        }
    }

    // --- N-candidate generalization (3+ URLs), end-to-end through the real service ---

    @Test
    void getMpicFileDetails_withExecutor_returnsValid_whenThirdOfThreeCandidatesIsConclusive() {
        ExecutorService executorService = Executors.newFixedThreadPool(3);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            PrimaryFileResponse errorPrimary1 = new PrimaryFileResponse("agent1", 404, FILE_NOT_FOUND, "url1", "url1", "file-contents");
            MpicFileResponse errorResponse1 = createMpicFileResponse(errorPrimary1, Collections.emptyList(), MpicStatus.CORROBORATED);
            PrimaryFileResponse errorPrimary2 = new PrimaryFileResponse("agent1", 404, FILE_NOT_FOUND, "url2", "url2", "file-contents");
            MpicFileResponse errorResponse2 = createMpicFileResponse(errorPrimary2, Collections.emptyList(), MpicStatus.CORROBORATED);
            PrimaryFileResponse validPrimary = new PrimaryFileResponse("agent1", 200, FILE_SUCCESS, "url3", "url3", "file-contents");
            MpicFileResponse validResponse = createMpicFileResponse(validPrimary, Collections.emptyList(), MpicStatus.CORROBORATED);

            when(mpicClient.getMpicFileResponse("url1", "randomValue")).thenReturn(errorResponse1);
            when(mpicClient.getMpicFileResponse("url2", "randomValue")).thenReturn(errorResponse2);
            when(mpicClient.getMpicFileResponse("url3", "randomValue")).thenReturn(validResponse);

            MpicFileDetails details = concurrentService.getMpicFileDetails(List.of("url1", "url2", "url3"), "randomValue");

            assertNull(details.dcvError());
            assertEquals("url3", details.fileUrl());
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getMpicFileDetails_withExecutor_gracefullyDegrades_whenOneOfThreeCandidatesThrows() {
        ExecutorService executorService = Executors.newFixedThreadPool(3);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            PrimaryFileResponse errorPrimary1 = new PrimaryFileResponse("agent1", 404, FILE_NOT_FOUND, "url1", "url1", "file-contents");
            MpicFileResponse errorResponse1 = createMpicFileResponse(errorPrimary1, Collections.emptyList(), MpicStatus.CORROBORATED);
            PrimaryFileResponse errorPrimary2 = new PrimaryFileResponse("agent1", 404, FILE_NOT_FOUND, "url2", "url2", "file-contents");
            MpicFileResponse errorResponse2 = createMpicFileResponse(errorPrimary2, Collections.emptyList(), MpicStatus.CORROBORATED);

            when(mpicClient.getMpicFileResponse("url1", "randomValue")).thenReturn(errorResponse1);
            when(mpicClient.getMpicFileResponse("url2", "randomValue")).thenReturn(errorResponse2);
            when(mpicClient.getMpicFileResponse("url3", "randomValue")).thenThrow(new RuntimeException("MPIC infrastructure down"));

            MpicFileDetails details = concurrentService.getMpicFileDetails(List.of("url1", "url2", "url3"), "randomValue");

            // Graceful degradation: an inconclusive result from one of the surviving two
            // candidates wins over the third candidate's exception, rather than throwing.
            assertNotNull(details.dcvError());
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void getMpicFileDetails_withExecutor_propagatesWithTwoSuppressed_whenAllThreeOfThreeCandidatesThrow() {
        ExecutorService executorService = Executors.newFixedThreadPool(3);
        try {
            MpicFileService concurrentService = mpicFileServiceWithExecutor(executorService);

            when(mpicClient.getMpicFileResponse("url1", "randomValue")).thenThrow(new RuntimeException("failure 1"));
            when(mpicClient.getMpicFileResponse("url2", "randomValue")).thenThrow(new RuntimeException("failure 2"));
            when(mpicClient.getMpicFileResponse("url3", "randomValue")).thenThrow(new RuntimeException("failure 3"));

            RuntimeException thrown = assertThrows(RuntimeException.class,
                    () -> concurrentService.getMpicFileDetails(List.of("url1", "url2", "url3"), "randomValue"));

            assertEquals(2, thrown.getSuppressed().length);
        } finally {
            executorService.shutdownNow();
        }
    }
}
