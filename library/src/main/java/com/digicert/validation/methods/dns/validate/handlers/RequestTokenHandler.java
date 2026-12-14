package com.digicert.validation.methods.dns.validate.handlers;

import com.digicert.validation.DcvContext;
import com.digicert.validation.challenges.ChallengeValidationResponse;
import com.digicert.validation.challenges.RequestTokenValidator;
import com.digicert.validation.enums.DcvError;
import com.digicert.validation.enums.DcvMethod;
import com.digicert.validation.enums.DnsType;
import com.digicert.validation.exceptions.DcvException;
import com.digicert.validation.exceptions.InputException;
import com.digicert.validation.methods.dns.validate.DnsValidationRequest;
import com.digicert.validation.methods.dns.validate.DnsValidationResponse;
import com.digicert.validation.mpic.MpicDnsService;
import com.digicert.validation.mpic.api.MpicStatus;
import com.digicert.validation.mpic.api.dns.DnsRecord;
import com.digicert.validation.mpic.api.dns.MpicDnsDetails;
import com.digicert.validation.mpic.api.dns.PrimaryDnsResponse;
import com.digicert.validation.enums.LogEvents;
import com.digicert.validation.utils.FutureUtils;
import com.digicert.validation.utils.LookupSubmissionRejectedException;
import com.digicert.validation.utils.StateValidationUtils;

import lombok.extern.slf4j.Slf4j;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutorService;

import static com.digicert.validation.methods.dns.validate.handlers.ValidationHandlerHelpers.checkForCommonErrors;

/**
 * Handles DNS validation requests for request-token challenge values.
 *
 * <p>The handler first checks the labeled DNS name, and if no valid token is found,
 * retries on the base domain. When a candidate token is found in primary DNS data,
 * it is validated again using corroborated MPIC responses.
 *
 * <p>When a {@link com.digicert.validation.DcvConfiguration#dnsLookupExecutor} is
 * configured, the labeled-FQDN pair (primary lookup, then corroborated lookup) and the
 * base-domain pair are submitted concurrently as two independent units of work and raced:
 * whichever pair completes first is awaited first, regardless of which pair that is. Within
 * each pair, the corroborated lookup still runs only after that pair's primary lookup
 * completes, since it depends on the candidate value the primary lookup found. If the
 * first-completed pair validates, it is returned immediately and the sibling pair's future is
 * cancelled without ever being awaited or used. If it does not validate (whether because no
 * valid token was found, or because the pair's evaluation failed with an exception), the sibling
 * pair is awaited next and preferred if it validates. If neither validates: two non-exceptional
 * outcomes are merged so callers receive all discovered errors; if exactly one pair failed with
 * an exception, the other (non-exceptional, invalid) outcome is returned as a graceful
 * degradation rather than throwing; if both pairs failed with an exception, one exception is
 * propagated with the other attached as a suppressed exception. Every submitted future is always
 * cancelled - including on every exception path - so no pair is left running unobserved.
 * Cancellation attempts to interrupt the pair's lookup if it is still running, though whether the
 * underlying MPIC client call actually responds to interruption depends on its implementation.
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
public final class RequestTokenHandler {

    private final String dnsDomainLabel;
    private final MpicDnsService mpicDnsService;
    private final RequestTokenValidator requestTokenValidator;
    private final ExecutorService dnsLookupExecutor;

    /**
     * Constructs a new {@code RequestTokenHandler} with the specified context.
     *
     * @param dcvContext context providing the necessary dependencies and configuration
     */
    public RequestTokenHandler(DcvContext dcvContext) {
        this.dnsDomainLabel = dcvContext.getDcvConfiguration().getDnsDomainLabel();
        mpicDnsService = dcvContext.get(MpicDnsService.class);
        requestTokenValidator = dcvContext.get(RequestTokenValidator.class);
        dnsLookupExecutor = dcvContext.getDcvConfiguration().getDnsLookupExecutor();
    }

    /**
     * Validates a request-token challenge against DNS records.
     *
     * @param request the DNS validation request
     * @return DNS validation result with errors from all attempted lookups
     * @throws DcvException when request state or required token input is invalid
     */
    public DnsValidationResponse validate(DnsValidationRequest request) throws DcvException {
        verifyRequest(request);
        if (dnsLookupExecutor != null) {
            return validateConcurrently(request);
        }
        return validateSequentially(request);
    }

    /**
     * Original, fully sequential lookup behavior: check the labeled-FQDN pair
     * (primary, then corroborated) first, and only if that fails to validate,
     * check the base-domain pair.
     */
    private DnsValidationResponse validateSequentially(DnsValidationRequest request) {
        String domainWithLabel = ValidationHandlerHelpers.getDomainWithLabel(request, dnsDomainLabel);
        PairOutcome labeledOutcome = evaluatePair(request, domainWithLabel);
        if (labeledOutcome.isValid()) {
            return buildValidResponse(request, labeledOutcome);
        }

        // If labeled lookup is not valid, repeat the process on the base domain.
        PairOutcome baseDomainOutcome = evaluatePair(request, request.getDomain());
        if (baseDomainOutcome.isValid()) {
            return buildValidResponse(request, baseDomainOutcome);
        }

        // Merge both lookup paths so we keep the complete set of validation errors.
        ChallengeValidationResponse challengeValidationResponse = labeledOutcome.challengeResponse().merge(baseDomainOutcome.challengeResponse());
        return new DnsValidationResponse(challengeValidationResponse.challengeValue().isPresent(),
                null,
                request.getDomain(),
                null,
                request.getDnsType(),
                null,
                challengeValidationResponse.challengeValue().orElse(null),
                null,
                challengeValidationResponse.errors());
    }

    /**
     * Concurrent lookup behavior: race the labeled-FQDN pair and the base-domain pair against
     * each other via {@link FutureUtils#race}, which owns submission, awaiting in finish order,
     * and cancellation of every future on every exit path - this handler only supplies the two
     * candidate pairs and a validity predicate. Within each pair, the corroborated lookup still
     * runs only after that pair's primary lookup completes, since it depends on the candidate
     * value the primary lookup found. If the first-completed pair validates, it is returned
     * immediately without ever awaiting the sibling. Otherwise the sibling is awaited next and
     * preferred if it validates. If neither validates, the collected outcomes/failures are
     * reconciled in {@link #resolveNeitherValid}. If the executor rejects a submission, this
     * falls back to the sequential path instead.
     */
    private DnsValidationResponse validateConcurrently(DnsValidationRequest request) {
        String domainWithLabel = ValidationHandlerHelpers.getDomainWithLabel(request, dnsDomainLabel);

        FutureUtils.RaceResult<PairOutcome> raceResult;
        try {
            raceResult = FutureUtils.race(dnsLookupExecutor,
                    List.of(() -> evaluatePair(request, domainWithLabel), () -> evaluatePair(request, request.getDomain())),
                    PairOutcome::isValid);
        } catch (LookupSubmissionRejectedException e) {
            // The executor (owned by the caller) is shut down or saturated. Degrade to the
            // sequential path rather than failing the validation outright.
            log.warn("event_id={} message=\"DNS lookup executor rejected a task; using sequential lookups\"",
                    LogEvents.DNS_LOOKUP_EXECUTOR_REJECTED, e.getCause());
            return validateSequentially(request);
        }

        return switch (raceResult) {
            case FutureUtils.RaceResult.Valid<PairOutcome> valid -> buildValidResponse(request, valid.result());
            case FutureUtils.RaceResult.NeitherValid<PairOutcome> neither ->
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
     * Reconciles the case where neither pair produced a valid outcome.
     * <ul>
     *     <li>If both pairs completed normally (neither threw), their error responses are merged
     *     so callers receive all discovered errors.</li>
     *     <li>If exactly one pair threw, the other (non-exceptional, invalid) outcome is returned
     *     as a graceful degradation rather than propagating the exception.</li>
     *     <li>If both pairs threw, one exception is propagated with the other attached as a
     *     suppressed exception.</li>
     * </ul>
     *
     * @param outcomes the non-conclusive outcomes collected while racing (in finish order)
     * @param exceptions the failures collected while racing (in finish order); together with
     *                   {@code outcomes}, always totals exactly two entries
     */
    private DnsValidationResponse resolveNeitherValid(DnsValidationRequest request,
                                                       List<PairOutcome> outcomes, List<RuntimeException> exceptions) {
        if (exceptions.size() == 2) {
            RuntimeException firstException = exceptions.get(0);
            firstException.addSuppressed(exceptions.get(1));
            throw firstException;
        }
        if (exceptions.size() == 1) {
            logDegradation(exceptions.get(0));
            return buildInvalidResponse(request, outcomes.get(0));
        }

        // Merge both lookup paths so we keep the complete set of validation errors.
        ChallengeValidationResponse challengeValidationResponse = outcomes.get(0).challengeResponse().merge(outcomes.get(1).challengeResponse());
        return new DnsValidationResponse(challengeValidationResponse.challengeValue().isPresent(),
                null,
                request.getDomain(),
                null,
                request.getDnsType(),
                null,
                challengeValidationResponse.challengeValue().orElse(null),
                null,
                challengeValidationResponse.errors());
    }

    /**
     * Evaluates one full pair (primary lookup, then corroborated lookup) at the given
     * DNS name. The corroborated lookup only runs if the primary lookup found a candidate
     * token, since the corroborated lookup depends on that candidate value.
     *
     * @param request the DNS validation request
     * @param domain the DNS name to check (either the labeled FQDN or the base domain)
     * @return the outcome of this pair, either valid with details to build a response, or
     *         invalid with the accumulated errors to merge with the other pair
     */
    private PairOutcome evaluatePair(DnsValidationRequest request, String domain) {
        ChallengeValidationResponse primaryChallengeResponse = getPrimaryChallengeResponse(request, domain, request.getDnsType());
        if (!valueIsPresentAndNoErrorsWereFound(primaryChallengeResponse)) {
            return PairOutcome.invalid(primaryChallengeResponse);
        }

        // A candidate token was found in primary DNS details; corroborate via MPIC lookup.
        MpicDnsDetails mpicDnsDetails = this.mpicDnsService.getDnsDetails(
                domain,
                request.getDnsType(),
                primaryChallengeResponse.challengeValue().get());
        ChallengeValidationResponse corroboratedChallengeResponse = getChallengeResponse(request, mpicDnsDetails);

        if (valueIsPresentAndNoErrorsWereFound(corroboratedChallengeResponse)) {
            return PairOutcome.valid(corroboratedChallengeResponse, mpicDnsDetails);
        }
        return PairOutcome.invalid(corroboratedChallengeResponse);
    }

    private DnsValidationResponse buildValidResponse(DnsValidationRequest request, PairOutcome outcome) {
        return new DnsValidationResponse(true,
                outcome.mpicDnsDetails().mpicDetails(),
                request.getDomain(),
                outcome.mpicDnsDetails().domain(),
                request.getDnsType(),
                null,
                outcome.challengeResponse().challengeValue().orElse(null),
                null,
                outcome.challengeResponse().errors());
    }

    /**
     * Builds an invalid ({@code isValid=false}) response from a single pair outcome, used for
     * graceful degradation when the sibling pair failed with an exception rather than
     * completing normally. An invalid pair outcome has no corroborated {@code mpicDnsDetails},
     * matching the sequential fallback's handling of this case.
     */
    private DnsValidationResponse buildInvalidResponse(DnsValidationRequest request, PairOutcome outcome) {
        return new DnsValidationResponse(false,
                null,
                request.getDomain(),
                null,
                request.getDnsType(),
                null,
                outcome.challengeResponse().challengeValue().orElse(null),
                null,
                outcome.challengeResponse().errors());
    }

    /** Holds the result of evaluating one full pair (primary + corroborated lookup) at one DNS name. */
    private record PairOutcome(boolean isValid, ChallengeValidationResponse challengeResponse, MpicDnsDetails mpicDnsDetails) {
        static PairOutcome valid(ChallengeValidationResponse challengeResponse, MpicDnsDetails mpicDnsDetails) {
            return new PairOutcome(true, challengeResponse, mpicDnsDetails);
        }

        static PairOutcome invalid(ChallengeValidationResponse challengeResponse) {
            return new PairOutcome(false, challengeResponse, null);
        }
    }

    private static boolean valueIsPresentAndNoErrorsWereFound(ChallengeValidationResponse challengeResponseWithoutLabel) {
        return challengeResponseWithoutLabel.challengeValue().isPresent() && challengeResponseWithoutLabel.errors().isEmpty();
    }

    private void verifyRequest(DnsValidationRequest request) throws DcvException {
        StateValidationUtils.verifyValidationState(request.getValidationState(), DcvMethod.BR_3_2_2_4_7);
        if (request.getRequestTokenData() == null) {
            throw new InputException(DcvError.REQUEST_TOKEN_DATA_REQUIRED);
        }
    }


    /**
     * Reads primary DNS responses and validates all record values as request-token candidates.
     *
     * @param request request containing request-token validation data
     * @param domain DNS name to query
     * @param dnsType record type to query
     * @return merged validation response across all primary DNS record values
     */
    public ChallengeValidationResponse getPrimaryChallengeResponse(DnsValidationRequest request,
                                                                   String domain,
                                                                   DnsType dnsType) {
        PrimaryDnsResponse primaryDnsDetails = this.mpicDnsService.getPrimaryDnsDetails(domain, dnsType);
        if (primaryDnsDetails == null || primaryDnsDetails.dnsRecords() == null || primaryDnsDetails.dnsRecords().isEmpty()) {
            DcvError dcvError = this.mpicDnsService.mapToDcvErrorOrNull(primaryDnsDetails, MpicStatus.VALUE_NOT_FOUND);
            return new ChallengeValidationResponse(Optional.empty(), Set.of(dcvError));
        }
        List<DnsRecord> dnsRecords = primaryDnsDetails.dnsRecords();

        List<String> dnsValues = dnsRecords.stream().map(DnsRecord::value).toList();
        return validateRequestToken(dnsValues, request);
    }

    private ChallengeValidationResponse getChallengeResponse(DnsValidationRequest request, MpicDnsDetails mpicDnsDetails) {
        return checkForCommonErrors(mpicDnsDetails)
                       .orElseGet(() -> validateRequestToken(mpicDnsDetails.dnsRecords().stream().map(DnsRecord::value).toList(), request)
        );
    }

    /**
     * Validates DNS record values until a valid request token is found, or merges all errors.
     *
     * @param recordValues record values from one DNS lookup
     * @param request request containing request-token validation payload
     * @return a merged response containing either a valid token or accumulated errors
     */
    public ChallengeValidationResponse validateRequestToken(List<String> recordValues,
                                                            DnsValidationRequest request) {
        return recordValues.stream()
                       .map(recordValue -> this.requestTokenValidator.validate(request.getRequestTokenData(), recordValue))
                       .reduce(ChallengeValidationResponse::merge)
                       .orElseGet(() -> new ChallengeValidationResponse(Optional.empty(), Set.of(DcvError.DNS_LOOKUP_RECORD_NOT_FOUND)));
    }
}
