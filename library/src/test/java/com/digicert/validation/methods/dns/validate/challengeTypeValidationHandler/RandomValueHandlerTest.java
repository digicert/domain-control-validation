package com.digicert.validation.methods.dns.validate.challengeTypeValidationHandler;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.slf4j.LoggerFactory;
import com.digicert.validation.DcvConfiguration;
import com.digicert.validation.DcvContext;
import com.digicert.validation.challenges.ChallengeValidationResponse;
import com.digicert.validation.challenges.RandomValueValidator;
import com.digicert.validation.common.ValidationState;
import com.digicert.validation.enums.ChallengeType;
import com.digicert.validation.enums.DcvError;
import com.digicert.validation.enums.DcvMethod;
import com.digicert.validation.enums.DnsType;
import com.digicert.validation.exceptions.InputException;
import com.digicert.validation.methods.dns.validate.DnsValidationRequest;
import com.digicert.validation.methods.dns.validate.DnsValidationResponse;
import com.digicert.validation.methods.dns.validate.handlers.RandomValueHandler;
import com.digicert.validation.mpic.MpicDetails;
import com.digicert.validation.mpic.MpicDnsService;
import com.digicert.validation.mpic.api.dns.DnsRecord;
import com.digicert.validation.mpic.api.dns.DnssecDetails;
import com.digicert.validation.mpic.api.dns.MpicDnsDetails;
import com.digicert.validation.random.RandomValueVerifier;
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
class RandomValueHandlerTest {

    @Mock
    private MpicDnsService mpicDnsService;

    @Mock
    private RandomValueValidator randomValueValidator;

    @Mock
    private RandomValueVerifier randomValueVerifier;

    private RandomValueHandler handler;

    private static final String DOMAIN = "example.com";
    private static final String LABEL = "_dnsauth.";
    private static final String RANDOM_VALUE = "some-really-long-random-value";

    @BeforeEach
    void setUp() {
        DcvConfiguration config = new DcvConfiguration.DcvConfigurationBuilder()
                .dnsDomainLabel(LABEL)
                .build();

        DcvContext dcvContext = spy(new DcvContext(config));
        doReturn(mpicDnsService).when(dcvContext).get(MpicDnsService.class);
        doReturn(randomValueValidator).when(dcvContext).get(RandomValueValidator.class);
        doReturn(randomValueVerifier).when(dcvContext).get(RandomValueVerifier.class);
        handler = new RandomValueHandler(dcvContext);
    }

    private RandomValueHandler handlerWithExecutor(ExecutorService executorService) {
        DcvConfiguration config = new DcvConfiguration.DcvConfigurationBuilder()
                .dnsDomainLabel(LABEL)
                .dnsLookupExecutor(executorService)
                .build();

        DcvContext dcvContext = spy(new DcvContext(config));
        doReturn(mpicDnsService).when(dcvContext).get(MpicDnsService.class);
        doReturn(randomValueValidator).when(dcvContext).get(RandomValueValidator.class);
        doReturn(randomValueVerifier).when(dcvContext).get(RandomValueVerifier.class);
        return new RandomValueHandler(dcvContext);
    }

    @Test
    void validate_usesLabelFirst_whenLabelHasMatch() throws Exception {
        DnsValidationRequest request = randomValueRequest("", DcvMethod.BR_3_2_2_4_7);
        String labeledDomain = "_dnsauth." + DOMAIN;

        MpicDnsDetails labeledDetails = mpicDetails(labeledDomain, List.of(dnsRecord(labeledDomain, RANDOM_VALUE)), null);
        when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE)).thenReturn(labeledDetails);
        when(randomValueValidator.validate(RANDOM_VALUE, RANDOM_VALUE)).thenReturn(success(RANDOM_VALUE));

        DnsValidationResponse response = handler.validate(request);

        assertTrue(response.isValid());
        assertEquals(labeledDomain, response.dnsRecordName());
        assertEquals(RANDOM_VALUE, response.validRandomValue());
        verify(mpicDnsService).getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE);
        verify(mpicDnsService, never()).getDnsDetails(DOMAIN, DnsType.TXT, RANDOM_VALUE);
    }

    @Test
    void validate_fallsBackToUnlabeled_whenLabelFails() throws Exception {
        DnsValidationRequest request = randomValueRequest("", DcvMethod.BR_3_2_2_4_7);
        String labeledDomain = "_dnsauth." + DOMAIN;

        when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE))
                .thenReturn(mpicDetails(labeledDomain, List.of(), DcvError.DNS_LOOKUP_RECORD_NOT_FOUND));
        when(mpicDnsService.getDnsDetails(DOMAIN, DnsType.TXT, RANDOM_VALUE))
                .thenReturn(mpicDetails(DOMAIN, List.of(dnsRecord(DOMAIN, RANDOM_VALUE)), null));
        when(randomValueValidator.validate(RANDOM_VALUE, RANDOM_VALUE)).thenReturn(success(RANDOM_VALUE));

        DnsValidationResponse response = handler.validate(request);

        assertTrue(response.isValid());
        assertEquals(DOMAIN, response.dnsRecordName());
        assertEquals(RANDOM_VALUE, response.validRandomValue());
        verify(mpicDnsService).getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE);
        verify(mpicDnsService).getDnsDetails(DOMAIN, DnsType.TXT, RANDOM_VALUE);
    }

    @Test
    void validate_returnsMergedErrors_whenBothLookupsFail() throws Exception {
        DnsValidationRequest request = randomValueRequest("", DcvMethod.BR_3_2_2_4_7);
        String labeledDomain = "_dnsauth." + DOMAIN;

        when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE))
                .thenReturn(mpicDetails(labeledDomain, List.of(dnsRecord(labeledDomain, "not-match")), null));
        when(mpicDnsService.getDnsDetails(DOMAIN, DnsType.TXT, RANDOM_VALUE))
                .thenReturn(mpicDetails(DOMAIN, List.of(), DcvError.DNS_LOOKUP_IO_EXCEPTION));
        when(randomValueValidator.validate(RANDOM_VALUE, "not-match")).thenReturn(failure(DcvError.RANDOM_VALUE_NOT_FOUND));

        DnsValidationResponse response = handler.validate(request);

        assertFalse(response.isValid());
        assertTrue(response.errors().contains(DcvError.RANDOM_VALUE_NOT_FOUND));
        assertTrue(response.errors().contains(DcvError.DNS_LOOKUP_IO_EXCEPTION));
    }

    static Stream<Arguments> validateRandomValueScenarios() {
        return Stream.of(
                Arguments.of(List.of("body-1"), List.of(failure(DcvError.RANDOM_VALUE_NOT_FOUND)), Optional.empty(), Set.of(DcvError.RANDOM_VALUE_NOT_FOUND)),
                Arguments.of(List.of("body-1", "body-2"), List.of(failure(DcvError.RANDOM_VALUE_NOT_FOUND), success(RANDOM_VALUE)), Optional.of(RANDOM_VALUE), Set.of()),
                Arguments.of(List.of(), List.of(), Optional.empty(), Set.of(DcvError.DNS_LOOKUP_RECORD_NOT_FOUND))
        );
    }

    @ParameterizedTest
    @MethodSource("validateRandomValueScenarios")
    void validateRandomValue_behavesAsExpected(List<String> values,
                                               List<ChallengeValidationResponse> validatorResponses,
                                               Optional<String> expectedValue,
                                               Set<DcvError> expectedErrors) {
        DnsValidationRequest request = randomValueRequest("", DcvMethod.BR_3_2_2_4_7);
        for (int i = 0; i < values.size(); i++) {
            when(randomValueValidator.validate(RANDOM_VALUE, values.get(i))).thenReturn(validatorResponses.get(i));
        }

        ChallengeValidationResponse response = handler.validateRandomValue(values, request);

        assertEquals(expectedValue, response.challengeValue());
        assertEquals(expectedErrors, response.errors());
    }

    @Test
    void validate_throwsForInvalidValidationState() {
        DnsValidationRequest request = randomValueRequest("", DcvMethod.BR_3_2_2_4_22);

        InputException exception = assertThrows(InputException.class, () -> handler.validate(request));

        assertTrue(exception.getErrors().contains(DcvError.INVALID_DCV_METHOD));
        verifyNoInteractions(mpicDnsService);
    }

    // --- Concurrent (executor-configured) behavior: true race semantics ---

    @Test
    void validate_withExecutor_returnsFirstCompletedValidResult_evenWhenItIsBaseDomain() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RandomValueHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = randomValueRequest("", DcvMethod.BR_3_2_2_4_7);
            String labeledDomain = "_dnsauth." + DOMAIN;

            // Block the labeled lookup so the base-domain lookup is the one that completes first,
            // proving the race prefers whichever finishes first rather than always the labeled FQDN.
            CountDownLatch releaseLabeledLookup = new CountDownLatch(1);

            lenient().when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE)).thenAnswer(invocation -> {
                releaseLabeledLookup.await(5, TimeUnit.SECONDS);
                return mpicDetails(labeledDomain, List.of(dnsRecord(labeledDomain, RANDOM_VALUE)), null);
            });
            when(mpicDnsService.getDnsDetails(DOMAIN, DnsType.TXT, RANDOM_VALUE))
                    .thenReturn(mpicDetails(DOMAIN, List.of(dnsRecord(DOMAIN, RANDOM_VALUE)), null));
            when(randomValueValidator.validate(RANDOM_VALUE, RANDOM_VALUE)).thenReturn(success(RANDOM_VALUE));

            long start = System.nanoTime();
            DnsValidationResponse response = concurrentHandler.validate(request);
            long elapsedMillis = (System.nanoTime() - start) / 1_000_000;

            assertTrue(response.isValid());
            assertEquals(DOMAIN, response.dnsRecordName());
            assertEquals(RANDOM_VALUE, response.validRandomValue());
            // validate() must not have waited for the (still-blocked) labeled lookup.
            assertTrue(elapsedMillis < 5000, "validate() should not wait on the pre-empted labeled lookup");

            releaseLabeledLookup.countDown();
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void validate_withExecutor_fallsBackToSibling_whenFirstCompletedIsInvalid() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RandomValueHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = randomValueRequest("", DcvMethod.BR_3_2_2_4_7);
            String labeledDomain = "_dnsauth." + DOMAIN;

            // The valid base-domain lookup is held back until the labeled lookup has run, so the labeled
            // lookup is guaranteed to start (and finish invalid) before the race can be decided. Without
            // this, an instant base-domain win could cancel the labeled lookup before it ever started.
            CountDownLatch labeledLookupRan = new CountDownLatch(1);
            when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE)).thenAnswer(invocation -> {
                labeledLookupRan.countDown();
                return mpicDetails(labeledDomain, List.of(), DcvError.DNS_LOOKUP_RECORD_NOT_FOUND);
            });
            when(mpicDnsService.getDnsDetails(DOMAIN, DnsType.TXT, RANDOM_VALUE)).thenAnswer(invocation -> {
                assertTrue(labeledLookupRan.await(5, TimeUnit.SECONDS), "labeled lookup should have run");
                return mpicDetails(DOMAIN, List.of(dnsRecord(DOMAIN, RANDOM_VALUE)), null);
            });
            when(randomValueValidator.validate(RANDOM_VALUE, RANDOM_VALUE)).thenReturn(success(RANDOM_VALUE));

            DnsValidationResponse response = concurrentHandler.validate(request);

            assertTrue(response.isValid());
            assertEquals(RANDOM_VALUE, response.validRandomValue());
            verify(mpicDnsService).getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE);
            verify(mpicDnsService).getDnsDetails(DOMAIN, DnsType.TXT, RANDOM_VALUE);
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void validate_withExecutor_returnsMergedErrors_whenBothLookupsInvalid() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RandomValueHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = randomValueRequest("", DcvMethod.BR_3_2_2_4_7);
            String labeledDomain = "_dnsauth." + DOMAIN;

            when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE))
                    .thenReturn(mpicDetails(labeledDomain, List.of(dnsRecord(labeledDomain, "not-match")), null));
            when(mpicDnsService.getDnsDetails(DOMAIN, DnsType.TXT, RANDOM_VALUE))
                    .thenReturn(mpicDetails(DOMAIN, List.of(), DcvError.DNS_LOOKUP_IO_EXCEPTION));
            when(randomValueValidator.validate(RANDOM_VALUE, "not-match")).thenReturn(failure(DcvError.RANDOM_VALUE_NOT_FOUND));

            DnsValidationResponse response = concurrentHandler.validate(request);

            assertFalse(response.isValid());
            assertTrue(response.errors().contains(DcvError.RANDOM_VALUE_NOT_FOUND));
            assertTrue(response.errors().contains(DcvError.DNS_LOOKUP_IO_EXCEPTION));
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void validate_withExecutor_usesBaseDomainMetadata_whenBothInvalid_evenWhenLabeledFinishesLast() throws Exception {
        // Regression test: the merged-invalid response must always use the base-domain lookup's
        // metadata, matching validateSequentially()'s deterministic behavior - not whichever
        // lookup happened to finish last in the race. Here the base-domain lookup is deliberately
        // made to finish FIRST (so "last completed" would incorrectly be the labeled lookup if
        // this regressed), yet the response must still carry the base domain's metadata.
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RandomValueHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = randomValueRequest("", DcvMethod.BR_3_2_2_4_7);
            String labeledDomain = "_dnsauth." + DOMAIN;

            CountDownLatch releaseLabeledLookup = new CountDownLatch(1);
            lenient().when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE)).thenAnswer(invocation -> {
                releaseLabeledLookup.await(5, TimeUnit.SECONDS);
                return mpicDetails(labeledDomain, List.of(dnsRecord(labeledDomain, "not-match")), null);
            });
            when(mpicDnsService.getDnsDetails(DOMAIN, DnsType.TXT, RANDOM_VALUE))
                    .thenReturn(mpicDetails(DOMAIN, List.of(), DcvError.DNS_LOOKUP_IO_EXCEPTION));
            lenient().when(randomValueValidator.validate(RANDOM_VALUE, "not-match")).thenReturn(failure(DcvError.RANDOM_VALUE_NOT_FOUND));

            // validate() must await both lookups (neither is valid), so release the deliberately
            // slower labeled lookup from a background thread while validate() runs on this one.
            Thread releaser = new Thread(() -> {
                try {
                    Thread.sleep(200);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                releaseLabeledLookup.countDown();
            });
            releaser.start();

            DnsValidationResponse response = concurrentHandler.validate(request);
            releaser.join(5000);

            assertFalse(response.isValid());
            assertEquals(DOMAIN, response.dnsRecordName(), "metadata must come from the base-domain lookup, not whichever finished last");
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void validate_withExecutor_returnsGracefulDegradation_whenOneLookupThrowsAndOtherIsInvalid() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RandomValueHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = randomValueRequest("", DcvMethod.BR_3_2_2_4_7);
            String labeledDomain = "_dnsauth." + DOMAIN;

            when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE))
                    .thenThrow(new RuntimeException("simulated MPIC failure"));
            when(mpicDnsService.getDnsDetails(DOMAIN, DnsType.TXT, RANDOM_VALUE))
                    .thenReturn(mpicDetails(DOMAIN, List.of(), DcvError.DNS_LOOKUP_RECORD_NOT_FOUND));

            DnsValidationResponse response = concurrentHandler.validate(request);

            assertFalse(response.isValid());
            assertTrue(response.errors().contains(DcvError.DNS_LOOKUP_RECORD_NOT_FOUND));
        } finally {
            executorService.shutdownNow();
        }
    }

    @Test
    void validate_withExecutor_propagatesExceptionWithSuppressedSibling_whenBothLookupsThrow() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RandomValueHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = randomValueRequest("", DcvMethod.BR_3_2_2_4_7);
            String labeledDomain = "_dnsauth." + DOMAIN;

            when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE))
                    .thenThrow(new RuntimeException("labeled lookup failed"));
            when(mpicDnsService.getDnsDetails(DOMAIN, DnsType.TXT, RANDOM_VALUE))
                    .thenThrow(new RuntimeException("base-domain lookup failed"));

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
        RandomValueHandler concurrentHandler = handlerWithExecutor(executorService);
        DnsValidationRequest request = randomValueRequest("", DcvMethod.BR_3_2_2_4_7);
        String labeledDomain = "_dnsauth." + DOMAIN;

        when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE))
                .thenReturn(mpicDetails(labeledDomain, List.of(dnsRecord(labeledDomain, RANDOM_VALUE)), null));
        when(randomValueValidator.validate(RANDOM_VALUE, RANDOM_VALUE)).thenReturn(success(RANDOM_VALUE));

        DnsValidationResponse response = concurrentHandler.validate(request);

        assertTrue(response.isValid());
        assertEquals(labeledDomain, response.dnsRecordName());
    }

    @Test
    void validate_withExecutor_propagatesInterruption_insteadOfReturningInvalidResult() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RandomValueHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = randomValueRequest("", DcvMethod.BR_3_2_2_4_7);
            String labeledDomain = "_dnsauth." + DOMAIN;

            // Labeled lookup completes quickly with an invalid result; base-domain lookup stays in flight,
            // so the calling thread is blocked on the second await when it is interrupted.
            CountDownLatch releaseBaseDomainLookup = new CountDownLatch(1);
            when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE))
                    .thenReturn(mpicDetails(labeledDomain, List.of(), DcvError.DNS_LOOKUP_RECORD_NOT_FOUND));
            when(mpicDnsService.getDnsDetails(DOMAIN, DnsType.TXT, RANDOM_VALUE)).thenAnswer(invocation -> {
                releaseBaseDomainLookup.await(5, TimeUnit.SECONDS);
                return mpicDetails(DOMAIN, List.of(), DcvError.DNS_LOOKUP_RECORD_NOT_FOUND);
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
        Logger handlerLogger = (Logger) LoggerFactory.getLogger(RandomValueHandler.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        handlerLogger.addAppender(appender);
        ExecutorService executorService = Executors.newFixedThreadPool(2);
        try {
            RandomValueHandler concurrentHandler = handlerWithExecutor(executorService);
            DnsValidationRequest request = randomValueRequest("", DcvMethod.BR_3_2_2_4_7);
            String labeledDomain = "_dnsauth." + DOMAIN;

            when(mpicDnsService.getDnsDetails(labeledDomain, DnsType.TXT, RANDOM_VALUE))
                    .thenThrow(new RuntimeException("MPIC infrastructure down"));
            when(mpicDnsService.getDnsDetails(DOMAIN, DnsType.TXT, RANDOM_VALUE))
                    .thenReturn(mpicDetails(DOMAIN, List.of(), DcvError.DNS_LOOKUP_RECORD_NOT_FOUND));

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
            assertFalse(warning.getFormattedMessage().contains(RANDOM_VALUE));
        } finally {
            handlerLogger.detachAppender(appender);
            executorService.shutdownNow();
        }
    }

    private static DnsValidationRequest randomValueRequest(String domainLabel, DcvMethod method) {
        return DnsValidationRequest.builder()
                .domain(DOMAIN)
                .dnsType(DnsType.TXT)
                .challengeType(ChallengeType.RANDOM_VALUE)
                .randomValue(RANDOM_VALUE)
                .domainLabel(domainLabel)
                .validationState(new ValidationState(DOMAIN, Instant.now(), method))
                .build();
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
