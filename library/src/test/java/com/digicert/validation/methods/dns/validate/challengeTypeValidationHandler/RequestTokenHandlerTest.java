package com.digicert.validation.methods.dns.validate.challengeTypeValidationHandler;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.slf4j.LoggerFactory;
import com.digicert.validation.DcvConfiguration;
import com.digicert.validation.DcvContext;
import com.digicert.validation.challenges.BasicRequestTokenData;
import com.digicert.validation.challenges.ChallengeValidationResponse;
import com.digicert.validation.challenges.RequestTokenValidator;
import com.digicert.validation.common.ValidationState;
import com.digicert.validation.enums.ChallengeType;
import com.digicert.validation.enums.DcvError;
import com.digicert.validation.enums.DcvMethod;
import com.digicert.validation.enums.DnsType;
import com.digicert.validation.exceptions.InputException;
import com.digicert.validation.methods.dns.validate.DnsValidationRequest;
import com.digicert.validation.methods.dns.validate.DnsValidationResponse;
import com.digicert.validation.methods.dns.validate.handlers.RequestTokenHandler;
import com.digicert.validation.mpic.MpicDetails;
import com.digicert.validation.mpic.MpicDnsService;
import com.digicert.validation.mpic.api.AgentStatus;
import com.digicert.validation.mpic.api.MpicStatus;
import com.digicert.validation.mpic.api.dns.DnsRecord;
import com.digicert.validation.mpic.api.dns.DnssecDetails;
import com.digicert.validation.mpic.api.dns.MpicDnsDetails;
import com.digicert.validation.mpic.api.dns.PrimaryDnsResponse;
import com.digicert.validation.utils.LookupInterruptedException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RequestTokenHandlerTest {

    @Mock
    private MpicDnsService mpicDnsService;

    @Mock
    private RequestTokenValidator requestTokenValidator;

    private RequestTokenHandler handler;

    private static final String DOMAIN = "example.com";
    private static final String LABEL = "_dnsauth.";
    private static final String TOKEN = "valid-token";

    @BeforeEach
    void setUp() {
        DcvConfiguration config = new DcvConfiguration.DcvConfigurationBuilder().dnsDomainLabel(LABEL).build();

        DcvContext dcvContext = spy(new DcvContext(config));
        doReturn(mpicDnsService).when(dcvContext).get(MpicDnsService.class);
        doReturn(requestTokenValidator).when(dcvContext).get(RequestTokenValidator.class);
        handler = new RequestTokenHandler(dcvContext);
    }

    private RequestTokenHandler handlerWithExecutor(ExecutorService executorService) {
        DcvConfiguration config = new DcvConfiguration.DcvConfigurationBuilder()
                .dnsDomainLabel(LABEL)
                .dnsLookupExecutor(executorService)
                .build();

        DcvContext dcvContext = spy(new DcvContext(config));
        doReturn(mpicDnsService).when(dcvContext).get(MpicDnsService.class);
        doReturn(requestTokenValidator).when(dcvContext).get(RequestTokenValidator.class);
        return new RequestTokenHandler(dcvContext);
    }

    @Test
    void validate_usesLabelPath_whenPrimaryAndDnsRecordsMatch() throws Exception {
        DnsValidationRequest request = requestTokenRequest("", DcvMethod.BR_3_2_2_4_7, true);
        String labeledDomain = LABEL + DOMAIN;

        PrimaryDnsResponse primary = primaryResponse(labeledDomain, List.of(dnsRecord(labeledDomain, "candidate")));
        when(mpicDnsService.getPrimaryDnsDetails(labeledDomain, DnsType.TXT)).thenReturn(primary);
        when(requestTokenValidator.validate(request.getRequestTokenData(), "candidate")).thenReturn(success(TOKEN));
        when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, TOKEN))
                .thenReturn(mpicDetails(labeledDomain, List.of(dnsRecord(labeledDomain, TOKEN)), null));
        when(requestTokenValidator.validate(request.getRequestTokenData(), TOKEN)).thenReturn(success(TOKEN));

        DnsValidationResponse response = handler.validate(request);

        assertTrue(response.isValid());
        assertEquals(labeledDomain, response.dnsRecordName());
        assertEquals(TOKEN, response.validRequestToken());
        verify(mpicDnsService).getPrimaryDnsDetails(labeledDomain, DnsType.TXT);
        verify(mpicDnsService, never()).getPrimaryDnsDetails(DOMAIN, DnsType.TXT);
    }

    @Test
    void validate_fallsBackToUnlabeled_whenLabeledPathFails() throws Exception {
        DnsValidationRequest request = requestTokenRequest("", DcvMethod.BR_3_2_2_4_7, true);
        String labeledDomain = LABEL + DOMAIN;

        PrimaryDnsResponse labeledPrimary = primaryResponse(labeledDomain, List.of(dnsRecord(labeledDomain, "bad-candidate")));
        PrimaryDnsResponse barePrimary = primaryResponse(DOMAIN, List.of(dnsRecord(DOMAIN, "bare-candidate")));

        when(mpicDnsService.getPrimaryDnsDetails(labeledDomain, DnsType.TXT)).thenReturn(labeledPrimary);
        when(mpicDnsService.getPrimaryDnsDetails(DOMAIN, DnsType.TXT)).thenReturn(barePrimary);

        when(requestTokenValidator.validate(request.getRequestTokenData(), "bad-candidate")).thenReturn(failure(DcvError.REQUEST_TOKEN_ERROR_NOT_FOUND));
        when(requestTokenValidator.validate(request.getRequestTokenData(), "bare-candidate")).thenReturn(success(TOKEN));

        when(mpicDnsService.getDnsDetails(DOMAIN, DnsType.TXT, TOKEN))
                .thenReturn(mpicDetails(DOMAIN, List.of(dnsRecord(DOMAIN, TOKEN)), null));
        when(requestTokenValidator.validate(request.getRequestTokenData(), TOKEN)).thenReturn(success(TOKEN));

        DnsValidationResponse response = handler.validate(request);

        assertTrue(response.isValid());
        assertEquals(DOMAIN, response.dnsRecordName());
        assertEquals(TOKEN, response.validRequestToken());
        verify(mpicDnsService).getPrimaryDnsDetails(labeledDomain, DnsType.TXT);
        verify(mpicDnsService).getPrimaryDnsDetails(DOMAIN, DnsType.TXT);
    }

    @Test
    void validate_returnsInvalidResponse_whenBothPrimaryLookupsFail() throws Exception {
        DnsValidationRequest request = requestTokenRequest("", DcvMethod.BR_3_2_2_4_7, true);
        String labeledDomain = LABEL + DOMAIN;

        when(mpicDnsService.getPrimaryDnsDetails(labeledDomain, DnsType.TXT)).thenReturn(null);
        when(mpicDnsService.getPrimaryDnsDetails(DOMAIN, DnsType.TXT)).thenReturn(null);
        when(mpicDnsService.mapToDcvErrorOrNull(null, MpicStatus.VALUE_NOT_FOUND)).thenReturn(DcvError.MPIC_INVALID_RESPONSE);

        DnsValidationResponse response = handler.validate(request);

        assertFalse(response.isValid());
        assertTrue(response.errors().contains(DcvError.MPIC_INVALID_RESPONSE));
        assertNull(response.validRequestToken());
    }

    static Stream<Arguments> validateRequestTokenScenarios() {
        return Stream.of(
                Arguments.of(List.of("candidate"), List.of(success(TOKEN)), Optional.of(TOKEN), Set.of()),
                Arguments.of(List.of("candidate"), List.of(failure(DcvError.REQUEST_TOKEN_ERROR_NOT_FOUND)), Optional.empty(), Set.of(DcvError.REQUEST_TOKEN_ERROR_NOT_FOUND)),
                Arguments.of(List.of(), List.of(), Optional.empty(), Set.of(DcvError.DNS_LOOKUP_RECORD_NOT_FOUND))
        );
    }

    @ParameterizedTest
    @MethodSource("validateRequestTokenScenarios")
    void validateRequestToken_behavesAsExpected(List<String> values,
                                                List<ChallengeValidationResponse> validatorResponses,
                                                Optional<String> expectedValue,
                                                Set<DcvError> expectedErrors) {
        DnsValidationRequest request = requestTokenRequest("", DcvMethod.BR_3_2_2_4_7, true);
        for (int i = 0; i < values.size(); i++) {
            when(requestTokenValidator.validate(request.getRequestTokenData(), values.get(i))).thenReturn(validatorResponses.get(i));
        }

        ChallengeValidationResponse response = handler.validateRequestToken(values, request);

        assertEquals(expectedValue, response.challengeValue());
        assertEquals(expectedErrors, response.errors());
    }

    @ParameterizedTest
    @MethodSource("invalidRequestScenarios")
    void validate_throwsForInvalidRequest(DnsValidationRequest request, DcvError expectedError) {
        InputException exception = assertThrows(InputException.class, () -> handler.validate(request));
        assertTrue(exception.getErrors().contains(expectedError));
        verifyNoInteractions(mpicDnsService);
    }

    static Stream<Arguments> invalidRequestScenarios() {
        return Stream.of(
                Arguments.of(requestTokenRequest("", DcvMethod.BR_3_2_2_4_22, true), DcvError.INVALID_DCV_METHOD),
                Arguments.of(requestTokenRequest("", DcvMethod.BR_3_2_2_4_7, false), DcvError.REQUEST_TOKEN_DATA_REQUIRED)
        );
    }

    // --- Concurrent (executor-configured) behavior: true race semantics ---

    @Test
    void validate_withExecutor_returnsFirstCompletedValidPair_evenWhenItIsBaseDomain() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RequestTokenHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = requestTokenRequest("", DcvMethod.BR_3_2_2_4_7, true);
            String labeledDomain = LABEL + DOMAIN;

            // Block the labeled pair's primary lookup so the base-domain pair is the one that
            // completes first, proving the race prefers whichever finishes first rather than
            // always the labeled FQDN.
            CountDownLatch releaseLabeledLookup = new CountDownLatch(1);
            lenient().when(mpicDnsService.getPrimaryDnsDetails(labeledDomain, DnsType.TXT)).thenAnswer(invocation -> {
                releaseLabeledLookup.await(5, TimeUnit.SECONDS);
                return primaryResponse(labeledDomain, List.of(dnsRecord(labeledDomain, "candidate")));
            });
            lenient().when(requestTokenValidator.validate(request.getRequestTokenData(), "candidate")).thenReturn(success(TOKEN));
            lenient().when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, TOKEN))
                    .thenReturn(mpicDetails(labeledDomain, List.of(dnsRecord(labeledDomain, TOKEN)), null));

            PrimaryDnsResponse barePrimary = primaryResponse(DOMAIN, List.of(dnsRecord(DOMAIN, "bare-candidate")));
            when(mpicDnsService.getPrimaryDnsDetails(DOMAIN, DnsType.TXT)).thenReturn(barePrimary);
            when(requestTokenValidator.validate(request.getRequestTokenData(), "bare-candidate")).thenReturn(success(TOKEN));
            when(mpicDnsService.getDnsDetails(DOMAIN, DnsType.TXT, TOKEN))
                    .thenReturn(mpicDetails(DOMAIN, List.of(dnsRecord(DOMAIN, TOKEN)), null));
            when(requestTokenValidator.validate(request.getRequestTokenData(), TOKEN)).thenReturn(success(TOKEN));

            long start = System.nanoTime();
            DnsValidationResponse response = concurrentHandler.validate(request);
            long elapsedMillis = (System.nanoTime() - start) / 1_000_000;

            assertTrue(response.isValid());
            assertEquals(DOMAIN, response.dnsRecordName());
            assertEquals(TOKEN, response.validRequestToken());
            assertTrue(elapsedMillis < 5000, "validate() should not wait on the pre-empted labeled pair");

            releaseLabeledLookup.countDown();
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void validate_withExecutor_fallsBackToSibling_whenFirstCompletedPairIsInvalid() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RequestTokenHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = requestTokenRequest("", DcvMethod.BR_3_2_2_4_7, true);
            String labeledDomain = LABEL + DOMAIN;

            PrimaryDnsResponse labeledPrimary = primaryResponse(labeledDomain, List.of(dnsRecord(labeledDomain, "bad-candidate")));
            PrimaryDnsResponse barePrimary = primaryResponse(DOMAIN, List.of(dnsRecord(DOMAIN, "bare-candidate")));

            // The valid base-domain pair is held back until the labeled pair has run, so the labeled pair
            // is guaranteed to start (and finish invalid) before the race can be decided. Without this, an
            // instant base-domain win could cancel the labeled pair before it ever started.
            CountDownLatch labeledPairRan = new CountDownLatch(1);
            when(mpicDnsService.getPrimaryDnsDetails(labeledDomain, DnsType.TXT)).thenAnswer(invocation -> {
                labeledPairRan.countDown();
                return labeledPrimary;
            });
            when(mpicDnsService.getPrimaryDnsDetails(DOMAIN, DnsType.TXT)).thenAnswer(invocation -> {
                assertTrue(labeledPairRan.await(5, TimeUnit.SECONDS), "labeled pair should have run");
                return barePrimary;
            });

            when(requestTokenValidator.validate(request.getRequestTokenData(), "bad-candidate")).thenReturn(failure(DcvError.REQUEST_TOKEN_ERROR_NOT_FOUND));
            when(requestTokenValidator.validate(request.getRequestTokenData(), "bare-candidate")).thenReturn(success(TOKEN));

            when(mpicDnsService.getDnsDetails(DOMAIN, DnsType.TXT, TOKEN))
                    .thenReturn(mpicDetails(DOMAIN, List.of(dnsRecord(DOMAIN, TOKEN)), null));
            when(requestTokenValidator.validate(request.getRequestTokenData(), TOKEN)).thenReturn(success(TOKEN));

            DnsValidationResponse response = concurrentHandler.validate(request);

            assertTrue(response.isValid());
            assertEquals(TOKEN, response.validRequestToken());
            verify(mpicDnsService).getPrimaryDnsDetails(labeledDomain, DnsType.TXT);
            verify(mpicDnsService).getPrimaryDnsDetails(DOMAIN, DnsType.TXT);
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void validate_withExecutor_returnsInvalidResponse_whenBothPairsInvalid() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RequestTokenHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = requestTokenRequest("", DcvMethod.BR_3_2_2_4_7, true);
            String labeledDomain = LABEL + DOMAIN;

            when(mpicDnsService.getPrimaryDnsDetails(labeledDomain, DnsType.TXT)).thenReturn(null);
            when(mpicDnsService.getPrimaryDnsDetails(DOMAIN, DnsType.TXT)).thenReturn(null);
            when(mpicDnsService.mapToDcvErrorOrNull(null, MpicStatus.VALUE_NOT_FOUND)).thenReturn(DcvError.MPIC_INVALID_RESPONSE);

            DnsValidationResponse response = concurrentHandler.validate(request);

            assertFalse(response.isValid());
            assertTrue(response.errors().contains(DcvError.MPIC_INVALID_RESPONSE));
            assertNull(response.validRequestToken());
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void validate_withExecutor_returnsGracefulDegradation_whenOnePairThrowsAndOtherIsInvalid() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RequestTokenHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = requestTokenRequest("", DcvMethod.BR_3_2_2_4_7, true);
            String labeledDomain = LABEL + DOMAIN;

            when(mpicDnsService.getPrimaryDnsDetails(labeledDomain, DnsType.TXT))
                    .thenThrow(new RuntimeException("simulated MPIC failure"));
            when(mpicDnsService.getPrimaryDnsDetails(DOMAIN, DnsType.TXT)).thenReturn(null);
            when(mpicDnsService.mapToDcvErrorOrNull(null, MpicStatus.VALUE_NOT_FOUND)).thenReturn(DcvError.MPIC_INVALID_RESPONSE);

            DnsValidationResponse response = concurrentHandler.validate(request);

            assertFalse(response.isValid());
            assertTrue(response.errors().contains(DcvError.MPIC_INVALID_RESPONSE));
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void validate_withExecutor_propagatesExceptionWithSuppressedSibling_whenBothPairsThrow() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RequestTokenHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = requestTokenRequest("", DcvMethod.BR_3_2_2_4_7, true);
            String labeledDomain = LABEL + DOMAIN;

            when(mpicDnsService.getPrimaryDnsDetails(labeledDomain, DnsType.TXT))
                    .thenThrow(new RuntimeException("labeled pair failed"));
            when(mpicDnsService.getPrimaryDnsDetails(DOMAIN, DnsType.TXT))
                    .thenThrow(new RuntimeException("base-domain pair failed"));

            RuntimeException exception = assertThrows(RuntimeException.class, () -> concurrentHandler.validate(request));

            assertEquals(1, exception.getSuppressed().length);
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void validate_withExecutor_fallsBackToSequential_whenExecutorRejectsTasks() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        executorService.shutdown();
        RequestTokenHandler concurrentHandler = handlerWithExecutor(executorService);
        DnsValidationRequest request = requestTokenRequest("", DcvMethod.BR_3_2_2_4_7, true);
        String labeledDomain = LABEL + DOMAIN;

        when(mpicDnsService.getPrimaryDnsDetails(labeledDomain, DnsType.TXT))
                .thenReturn(primaryResponse(labeledDomain, List.of(dnsRecord(labeledDomain, "candidate"))));
        when(requestTokenValidator.validate(request.getRequestTokenData(), "candidate")).thenReturn(success(TOKEN));
        when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, TOKEN))
                .thenReturn(mpicDetails(labeledDomain, List.of(dnsRecord(labeledDomain, TOKEN)), null));
        when(requestTokenValidator.validate(request.getRequestTokenData(), TOKEN)).thenReturn(success(TOKEN));

        DnsValidationResponse response = concurrentHandler.validate(request);

        assertTrue(response.isValid());
        assertEquals(labeledDomain, response.dnsRecordName());
    }

    @Test
    void validate_withExecutor_propagatesInterruption_insteadOfReturningInvalidResult() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RequestTokenHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = requestTokenRequest("", DcvMethod.BR_3_2_2_4_7, true);
            String labeledDomain = LABEL + DOMAIN;

            // Labeled lookup completes quickly with an invalid result; base-domain lookup stays in flight,
            // so the calling thread is blocked on the second await when it is interrupted.
            CountDownLatch releaseBaseDomainLookup = new CountDownLatch(1);
            when(mpicDnsService.getPrimaryDnsDetails(labeledDomain, DnsType.TXT)).thenReturn(null);
            when(mpicDnsService.mapToDcvErrorOrNull(null, MpicStatus.VALUE_NOT_FOUND)).thenReturn(DcvError.MPIC_INVALID_RESPONSE);
            when(mpicDnsService.getPrimaryDnsDetails(DOMAIN, DnsType.TXT)).thenAnswer(invocation -> {
                releaseBaseDomainLookup.await(5, TimeUnit.SECONDS);
                return null;
            });

            AtomicReference<Object> outcome = new AtomicReference<>();
            AtomicBoolean interruptFlagRestored = new AtomicBoolean();
            Thread caller = new Thread(() -> {
                try {
                    outcome.set(concurrentHandler.validate(request));
                } catch (Exception e) {
                    outcome.set(e);
                }
                interruptFlagRestored.set(Thread.currentThread().isInterrupted());
            });
            caller.start();
            Thread.sleep(300);
            caller.interrupt();
            caller.join(5000);
            releaseBaseDomainLookup.countDown();

            assertFalse(caller.isAlive());
            assertInstanceOf(LookupInterruptedException.class, outcome.get(),
                    "interruption must propagate, not be converted into a validation result");
            assertTrue(interruptFlagRestored.get());
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void validate_withExecutor_logsLookupFailure_whenGracefullyDegrading() throws Exception {
        Logger handlerLogger = (Logger) LoggerFactory.getLogger(RequestTokenHandler.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        handlerLogger.addAppender(appender);
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RequestTokenHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = requestTokenRequest("", DcvMethod.BR_3_2_2_4_7, true);
            String labeledDomain = LABEL + DOMAIN;

            when(mpicDnsService.getPrimaryDnsDetails(labeledDomain, DnsType.TXT))
                    .thenThrow(new RuntimeException("MPIC infrastructure down"));
            when(mpicDnsService.getPrimaryDnsDetails(DOMAIN, DnsType.TXT)).thenReturn(null);
            when(mpicDnsService.mapToDcvErrorOrNull(null, MpicStatus.VALUE_NOT_FOUND)).thenReturn(DcvError.MPIC_INVALID_RESPONSE);

            concurrentHandler.validate(request);

            ILoggingEvent warning = appender.list.stream()
                    .filter(event -> event.getFormattedMessage().contains("dns_lookup_failed_degraded"))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("expected a degradation warning to be logged"));
            assertEquals(Level.WARN, warning.getLevel());
            // No caller-supplied value (e.g. the domain) is written to the log.
            assertFalse(warning.getFormattedMessage().contains(DOMAIN));
            assertNotNull(warning.getThrowableProxy());
            assertEquals("MPIC infrastructure down", warning.getThrowableProxy().getMessage());
            // The request carries secrets and must never be logged.
            assertFalse(warning.getFormattedMessage().contains(TOKEN));
        } finally {
            handlerLogger.detachAppender(appender);
            executorService.shutdownNow();
        }
    }

    private static DnsValidationRequest requestTokenRequest(String domainLabel, DcvMethod method, boolean includeRequestTokenData) {
        DnsValidationRequest.DnsValidationRequestBuilder builder = DnsValidationRequest.builder()
                .domain(DOMAIN)
                .dnsType(DnsType.TXT)
                .challengeType(ChallengeType.REQUEST_TOKEN)
                .domainLabel(domainLabel)
                .validationState(new ValidationState(DOMAIN, Instant.now(), method));
        if (includeRequestTokenData) {
            builder.requestTokenData(new BasicRequestTokenData("hash-key", "hash-value"));
        }
        return builder.build();
    }

    private static PrimaryDnsResponse primaryResponse(String domain, List<DnsRecord> records) {
        return new PrimaryDnsResponse("primary-agent",
                AgentStatus.DNS_LOOKUP_SUCCESS,
                DnssecDetails.notChecked(),
                records,
                DnsType.TXT,
                domain,
                null);
    }

    private static DnsRecord dnsRecord(String name, String value) {
        return new DnsRecord(DnsType.TXT, name, value, 300, 0, "");
    }

    private static MpicDnsDetails mpicDetails(String domain, List<DnsRecord> records, DcvError error) {
        return new MpicDnsDetails(new MpicDetails(true,
                "primary-agent",
                2,
                2,
                DnssecDetails.notChecked(),
                Map.of("secondary-1", true),
                null),
                domain,
                records,
                error);
    }

    private static ChallengeValidationResponse success(String value) {
        return new ChallengeValidationResponse(Optional.of(value), Set.of());
    }

    private static ChallengeValidationResponse failure(DcvError error) {
        return new ChallengeValidationResponse(Optional.empty(), Set.of(error));
    }
}
