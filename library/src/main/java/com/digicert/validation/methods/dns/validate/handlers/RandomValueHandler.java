package com.digicert.validation.methods.dns.validate.handlers;

import com.digicert.validation.DcvContext;
import com.digicert.validation.challenges.ChallengeValidationResponse;
import com.digicert.validation.challenges.RandomValueValidator;
import com.digicert.validation.enums.DcvError;
import com.digicert.validation.enums.DcvMethod;
import com.digicert.validation.exceptions.DcvException;
import com.digicert.validation.methods.dns.validate.DnsValidationRequest;
import com.digicert.validation.methods.dns.validate.DnsValidationResponse;
import com.digicert.validation.mpic.MpicDnsService;
import com.digicert.validation.mpic.api.dns.DnsRecord;
import com.digicert.validation.mpic.api.dns.MpicDnsDetails;
import com.digicert.validation.random.RandomValueVerifier;
import com.digicert.validation.enums.LogEvents;
import com.digicert.validation.utils.FutureUtils;
import com.digicert.validation.utils.LookupSubmissionRejectedException;
import com.digicert.validation.utils.StateValidationUtils;

import lombok.extern.slf4j.Slf4j;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutorService;

/**
 * Handles DNS validation requests for random-value challenge values.
 *
 * <p>The handler validates the labeled DNS name first, then retries on the base
 * domain and merges results so callers receive all relevant lookup errors.
 *
 * <p>When a {@link com.digicert.validation.DcvConfiguration#dnsLookupExecutor} is
 * configured, the labeled-FQDN and base-domain lookups are submitted concurrently and raced:
 * whichever completes first is awaited first. If that result validates, it is returned
 * immediately and the sibling lookup's future is cancelled without ever being awaited or used.
 * If it does not validate (whether because the DNS record did not match, or because the lookup
 * itself failed with an exception), the sibling lookup is awaited next and preferred if it
 * validates. If neither validates: two non-exceptional results are merged so callers receive all
 * discovered errors; if exactly one lookup failed with an exception, the other (non-exceptional,
 * invalid) result is returned as a graceful degradation rather than throwing; if both lookups
 * failed with an exception, one exception is propagated with the other attached as a suppressed
 * exception. Every submitted future is always cancelled - including on every exception path - so
 * no lookup is left running unobserved. Cancellation attempts to interrupt the lookup if it is
 * still running, though whether the underlying MPIC client call actually responds to
 * interruption depends on its implementation.
 *
 * If the executor rejects a submission, {@link com.digicert.validation.utils.FutureUtils#race}
 * throws a {@link com.digicert.validation.utils.LookupSubmissionRejectedException}, which the
 * handler catches to fall back to the sequential path. If the calling thread is interrupted while
 * waiting, the interruption is propagated as a
 * {@link com.digicert.validation.utils.LookupInterruptedException} (with the interrupt flag restored)
 * rather than being reported as a validation result; a lookup failure that is tolerated through
 * graceful degradation is logged. When no executor is configured, the handler falls back to the
 * original sequential behavior, unchanged.
 */
@Slf4j
public final class RandomValueHandler {

    private final MpicDnsService mpicDnsService;
    private final String dnsDomainLabel;
    private final RandomValueValidator randomValueValidator;
    private final RandomValueVerifier randomValueVerifier;
    private final ExecutorService dnsLookupExecutor;

    /**
     * Constructs a new {@code RandomValueHandler} with the specified context.
     *
     * @param dcvContext context providing the necessary dependencies and configuration
     */
    public RandomValueHandler(DcvContext dcvContext) {
        mpicDnsService = dcvContext.get(MpicDnsService.class);
        dnsDomainLabel = dcvContext.getDcvConfiguration().getDnsDomainLabel();
        randomValueValidator = dcvContext.get(RandomValueValidator.class);
        randomValueVerifier = dcvContext.get(RandomValueVerifier.class);
        dnsLookupExecutor = dcvContext.getDcvConfiguration().getDnsLookupExecutor();
    }

    /**
     * Validates a random-value challenge against DNS records.
     *
     * @param request DNS validation request
     * @return DNS validation response containing matched random value when present
     * @throws DcvException when state or random value input is invalid
     */
    public DnsValidationResponse validate(DnsValidationRequest request) throws DcvException {
        verifyRequest(request);
        if (dnsLookupExecutor != null) {
            return validateConcurrently(request);
        }
        return validateSequentially(request);
    }

    /**
     * Fully sequential lookup behavior: check the labeled FQDN first, and only
     * if that fails to validate, check the base domain.
     */
    private DnsValidationResponse validateSequentially(DnsValidationRequest request) {
        // First attempt to validate the request using the domain with the DNS domain label.
        MpicDnsDetails mpicDnsDetails = this.mpicDnsService.getDnsDetails(ValidationHandlerHelpers.getDomainWithLabel(request, this.dnsDomainLabel),
                request.getDnsType(),
                request.getRandomValue());

        ChallengeValidationResponse challengeResponseWithLabel = getChallengeResponse(request, mpicDnsDetails);

        if (challengeResponseWithLabel.challengeValue().isPresent()) {
            // If we found a valid random value in the DNS entry with the domain label, return the response.
            return new DnsValidationResponse(true,
                    mpicDnsDetails.mpicDetails(),
                    request.getDomain(),
                    mpicDnsDetails.domain(),
                    request.getDnsType(),
                    challengeResponseWithLabel.challengeValue().orElse(null),
                    null,
                    null,
                    challengeResponseWithLabel.errors());
        }

        // The labeled lookup did not validate, so retry against the base domain name.
        mpicDnsDetails = this.mpicDnsService.getDnsDetails(request.getDomain(), request.getDnsType(), request.getRandomValue());
        ChallengeValidationResponse challengeResponseWithoutLabel = getChallengeResponse(request, mpicDnsDetails);

        // Merge both challenge responses so callers receive all discovered errors.
        ChallengeValidationResponse mergedChallenges = challengeResponseWithLabel.merge(challengeResponseWithoutLabel);

        return new DnsValidationResponse(mergedChallenges.challengeValue().isPresent(),
                mpicDnsDetails.mpicDetails(),
                request.getDomain(),
                mpicDnsDetails.domain(),
                request.getDnsType(),
                mergedChallenges.challengeValue().orElse(null),
                null,
                null,
                mergedChallenges.errors());
    }

    /**
     * Concurrent lookup behavior: race the labeled-FQDN and base-domain lookups against each
     * other via {@link FutureUtils#race}, which owns submission, awaiting in finish order, and
     * cancellation of every future on every exit path - this handler only supplies the two
     * candidate lookups and a validity predicate. If the first-completed lookup validates, it is
     * returned immediately without ever awaiting the sibling. Otherwise the sibling is awaited
     * next and preferred if it validates. If neither validates, the collected outcomes/failures
     * are reconciled in {@link #resolveNeitherValid}. If the executor rejects a submission, this
     * falls back to the sequential path instead.
     */
    private DnsValidationResponse validateConcurrently(DnsValidationRequest request) {
        String domainWithLabel = ValidationHandlerHelpers.getDomainWithLabel(request, this.dnsDomainLabel);

        FutureUtils.RaceResult<LookupOutcome> raceResult;
        try {
            raceResult = FutureUtils.race(dnsLookupExecutor,
                    List.of(() -> lookupOutcome(request, domainWithLabel, false), () -> lookupOutcome(request, request.getDomain(), true)),
                    outcome -> outcome.challengeResponse().challengeValue().isPresent());
        } catch (LookupSubmissionRejectedException e) {
            // The executor (owned by the caller) is shut down or saturated. Degrade to the
            // sequential path rather than failing the validation outright.
            log.warn("event_id={} message=\"DNS lookup executor rejected a task; using sequential lookups\"",
                    LogEvents.DNS_LOOKUP_EXECUTOR_REJECTED, e.getCause());
            return validateSequentially(request);
        }

        return switch (raceResult) {
            case FutureUtils.RaceResult.Valid<LookupOutcome> valid -> buildValidResponse(request, valid.result());
            case FutureUtils.RaceResult.NeitherValid<LookupOutcome> neither ->
                    resolveNeitherValid(request, neither.outcomes(), neither.exceptions());
        };
    }

    /**
     * Records the lookup failure that graceful degradation otherwise discards, so a partial MPIC outage
     * remains visible to operators rather than appearing as an ordinary "not found" validation result.
     * Neither the request (it can carry secrets) nor any caller-supplied value is logged; the exception
     * and its stack trace identify the failing lookup.
     */
    private static void logDegradation(RuntimeException lookupFailure) {
        log.warn("event_id={} message=\"One concurrent DNS lookup failed; returning the other lookup's result\"",
                LogEvents.DNS_LOOKUP_FAILED_DEGRADED, lookupFailure);
    }

    /**
     * Reconciles the case where neither lookup produced a valid challenge response.
     * <ul>
     *     <li>If both lookups completed normally (neither threw), their error responses are merged
     *     so callers receive all discovered errors; the base-domain lookup's metadata is used in
     *     the response, matching the sequential path's deterministic preference (rather than
     *     whichever lookup happened to finish last in the race).</li>
     *     <li>If exactly one lookup threw, the other (non-exceptional, invalid) outcome is returned
     *     as a graceful degradation rather than propagating the exception.</li>
     *     <li>If both lookups threw, one exception is propagated with the other attached as a
     *     suppressed exception.</li>
     * </ul>
     *
     * @param outcomes the non-conclusive outcomes collected while racing (in finish order)
     * @param exceptions the failures collected while racing (in finish order); together with
     *                   {@code outcomes}, always totals exactly two entries
     */
    private DnsValidationResponse resolveNeitherValid(DnsValidationRequest request,
                                                       List<LookupOutcome> outcomes, List<RuntimeException> exceptions) {
        if (exceptions.size() == 2) {
            RuntimeException firstException = exceptions.get(0);
            firstException.addSuppressed(exceptions.get(1));
            throw firstException;
        }
        if (exceptions.size() == 1) {
            logDegradation(exceptions.get(0));
            return buildInvalidResponse(request, outcomes.get(0));
        }

        // Merge both challenge responses so callers receive all discovered errors.
        ChallengeValidationResponse mergedChallenges = outcomes.get(0).challengeResponse().merge(outcomes.get(1).challengeResponse());
        // Use the base-domain lookup's metadata, matching the sequential path's deterministic
        // preference, rather than whichever lookup happened to finish last in the race.
        LookupOutcome responseSource = outcomes.get(0).isBaseDomain() ? outcomes.get(0) : outcomes.get(1);

        return new DnsValidationResponse(false,
                responseSource.mpicDnsDetails().mpicDetails(),
                request.getDomain(),
                responseSource.mpicDnsDetails().domain(),
                request.getDnsType(),
                mergedChallenges.challengeValue().orElse(null),
                null,
                null,
                mergedChallenges.errors());
    }

    private LookupOutcome lookupOutcome(DnsValidationRequest request, String domain, boolean isBaseDomain) {
        MpicDnsDetails mpicDnsDetails = this.mpicDnsService.getDnsDetails(domain, request.getDnsType(), request.getRandomValue());
        ChallengeValidationResponse challengeResponse = getChallengeResponse(request, mpicDnsDetails);
        return new LookupOutcome(mpicDnsDetails, challengeResponse, isBaseDomain);
    }

    private DnsValidationResponse buildValidResponse(DnsValidationRequest request, LookupOutcome outcome) {
        return new DnsValidationResponse(true,
                outcome.mpicDnsDetails().mpicDetails(),
                request.getDomain(),
                outcome.mpicDnsDetails().domain(),
                request.getDnsType(),
                outcome.challengeResponse().challengeValue().orElse(null),
                null,
                null,
                outcome.challengeResponse().errors());
    }

    /**
     * Builds an invalid ({@code isValid=false}) response from a single lookup outcome, used for
     * graceful degradation when the sibling lookup failed with an exception rather than
     * completing normally.
     */
    private DnsValidationResponse buildInvalidResponse(DnsValidationRequest request, LookupOutcome outcome) {
        return new DnsValidationResponse(false,
                outcome.mpicDnsDetails().mpicDetails(),
                request.getDomain(),
                outcome.mpicDnsDetails().domain(),
                request.getDnsType(),
                outcome.challengeResponse().challengeValue().orElse(null),
                null,
                null,
                outcome.challengeResponse().errors());
    }

    /**
     * Holds the result of a single DNS lookup location, prior to deciding whether it validated.
     *
     * @param isBaseDomain whether this outcome is from the base-domain lookup (as opposed to the
     *                      labeled-FQDN lookup) - used to deterministically pick the base-domain
     *                      outcome's metadata when neither lookup validates, matching the
     *                      sequential path's behavior regardless of race-finish order
     */
    private record LookupOutcome(MpicDnsDetails mpicDnsDetails, ChallengeValidationResponse challengeResponse,
                                  boolean isBaseDomain) {
    }

    private void verifyRequest(DnsValidationRequest request) throws DcvException {
        StateValidationUtils.verifyValidationState(request.getValidationState(), DcvMethod.BR_3_2_2_4_7);
        Instant instant = request.getValidationState().prepareTime();
        randomValueVerifier.verifyRandomValue(request.getRandomValue(), instant);
    }


    private ChallengeValidationResponse getChallengeResponse(DnsValidationRequest request, MpicDnsDetails mpicDnsDetails) {
        return ValidationHandlerHelpers.checkForCommonErrors(mpicDnsDetails)
                       .orElseGet(() -> validateRandomValue(mpicDnsDetails.dnsRecords().stream().map(DnsRecord::value).toList(), request));
    }

    /**
     * Validates DNS record values for a matching random value.
     *
     * @param recordValues DNS record values returned by lookup
     * @param request      DNS validation request containing expected random value
     * @return merged validation response containing the first valid value or all errors
     */
    public ChallengeValidationResponse validateRandomValue(List<String> recordValues, DnsValidationRequest request) {
        return recordValues.stream()
                       .map(recordValue -> this.randomValueValidator.validate(request.getRandomValue(), recordValue))
                       .reduce(ChallengeValidationResponse::merge)
                       .orElse(new ChallengeValidationResponse(Optional.empty(), Set.of(DcvError.DNS_LOOKUP_RECORD_NOT_FOUND)));
    }
}
