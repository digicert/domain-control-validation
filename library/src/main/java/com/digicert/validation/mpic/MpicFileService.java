package com.digicert.validation.mpic;

import com.digicert.validation.DcvContext;
import com.digicert.validation.enums.DcvError;
import com.digicert.validation.enums.LogEvents;
import com.digicert.validation.methods.file.validate.MpicFileDetails;
import com.digicert.validation.mpic.api.AgentStatus;
import com.digicert.validation.mpic.api.MpicStatus;
import com.digicert.validation.mpic.api.dns.DnssecDetails;
import com.digicert.validation.mpic.api.file.MpicFileResponse;
import com.digicert.validation.mpic.api.file.PrimaryFileResponse;
import com.digicert.validation.mpic.api.file.SecondaryFileResponse;
import com.digicert.validation.utils.FutureUtils;
import com.digicert.validation.utils.LookupSubmissionRejectedException;
import lombok.extern.slf4j.Slf4j;

import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.function.Function;

import static com.digicert.validation.mpic.api.AgentStatus.FILE_SUCCESS;

/**
 * Service for retrieving and mapping MPIC (Multi-Perspective Corroboration) file validation responses.
 * Wraps the {@link MpicClientInterface} to provide structured {@link com.digicert.validation.methods.file.validate.MpicFileDetails}
 * objects with error normalization.
 */
@Slf4j
public class MpicFileService {

    private MpicClientInterface mpicClient;

    /**
     * Optional executor used to run independent file validation URL lookups concurrently.
     * <p>
     * When {@code null} (the default), lookups are performed sequentially. When set, candidate
     * URLs are raced via {@link FutureUtils#race}, which owns submission and cancellation of
     * every future on every exit path. If the executor rejects a submission, this falls back to
     * the sequential path.
     * <p>
     * See {@link FutureUtils#race} for the caller contract on not forcibly shutting this executor
     * down while validations are outstanding on it.
     *
     * @see com.digicert.validation.DcvConfiguration#getFileLookupExecutor()
     */
    private final ExecutorService fileLookupExecutor;

    /**
     * Constructs a new MpicService with the specified configuration.
     *
     * @param dcvContext context where we can find the necessary dependencies / configuration
     */
    public MpicFileService(DcvContext dcvContext) {
        this.mpicClient = dcvContext.get(MpicClientInterface.class);
        this.fileLookupExecutor = dcvContext.getDcvConfiguration().getFileLookupExecutor();
    }

    /**
     * Retrieves MPIC file details for a list of file URLs.
     * It will return the first valid and corroborated MPIC response or the first MPIC response with an error.
     * <p>
     * When a {@code fileLookupExecutor} is configured (and more than one URL is given), all candidate
     * URLs are looked up concurrently: a valid result is returned as soon as any lookup finds one,
     * regardless of which URL that is. If none are valid, the result matches the sequential
     * path's choice - the first URL in {@code fileUrls} - regardless of which lookup happened to
     * finish first. When no executor is configured, URLs are looked up sequentially, unchanged
     * from the original behavior.
     *
     * @param fileUrls    List of file URLs to validate
     * @param randomValue A random value that should be included in the file content for validation
     * @return MpicFileDetails containing the MPIC details, file URL, file contents, status code, and any errors encountered
     */
    public MpicFileDetails getMpicFileDetails(List<String> fileUrls, String randomValue) {
        if (fileLookupExecutor != null && fileUrls.size() > 1) {
            return getMpicFileDetailsConcurrently(fileUrls, randomValue);
        }
        return getMpicFileDetailsSequentially(fileUrls, randomValue);
    }

    private MpicFileDetails getMpicFileDetailsSequentially(List<String> fileUrls, String randomValue) {
        MpicFileDetails firstMpicFileDetails = null;
        for (String fileUrl : fileUrls) {
            MpicFileResponse mpicFileResponse = mpicClient.getMpicFileResponse(fileUrl, randomValue);
            MpicFileDetails mpicFileDetails = mapToMpicFileDetailsWithErrorCheck(mpicFileResponse, fileUrl);
            if (mpicFileDetails.dcvError() == null) {
                // We have a valid and corroborated MPIC response
                // we can return it immediately
                return mpicFileDetails;
            } else {
                // Remember the first MPIC details with an dcvError to return later
                firstMpicFileDetails = firstMpicFileDetails == null ? mpicFileDetails : firstMpicFileDetails;
            }
        }

        // If we are here, there is no valid MPIC response for any of the domains
        // return the first MPIC details with an dcvError if available
        return firstMpicFileDetails;
    }

    /**
     * Races a lookup task per candidate URL via {@link FutureUtils#race}, which owns submission,
     * awaiting, and cancellation. The first valid (non-error) result is returned immediately;
     * otherwise {@link #resolveFileRaceNeitherValid} reconciles the outcomes. Falls back to the
     * sequential path if the executor rejects a submission.
     */
    private MpicFileDetails getMpicFileDetailsConcurrently(List<String> fileUrls, String randomValue) {
        FutureUtils.RaceResult<MpicFileDetails> raceResult;
        try {
            raceResult = FutureUtils.race(fileLookupExecutor,
                    fileUrls.stream()
                            .<Callable<MpicFileDetails>>map(fileUrl -> () -> {
                                MpicFileResponse mpicFileResponse = mpicClient.getMpicFileResponse(fileUrl, randomValue);
                                return mapToMpicFileDetailsWithErrorCheck(mpicFileResponse, fileUrl);
                            })
                            .toList(),
                    mpicFileDetails -> mpicFileDetails.dcvError() == null);
        } catch (LookupSubmissionRejectedException e) {
            // The executor (owned by the caller) is shut down or saturated. Degrade to the
            // sequential path rather than failing outright.
            log.warn("event_id={} message=\"File lookup executor rejected a task; using sequential lookups\"",
                    LogEvents.FILE_LOOKUP_EXECUTOR_REJECTED, e.getCause());
            return getMpicFileDetailsSequentially(fileUrls, randomValue);
        }

        return switch (raceResult) {
            case FutureUtils.RaceResult.Valid<MpicFileDetails> valid -> valid.result();
            case FutureUtils.RaceResult.NeitherValid<MpicFileDetails> neither ->
                    resolveFileRaceNeitherValid(fileUrls, neither.outcomes(), neither.exceptions(), MpicFileDetails::fileUrl);
        };
    }

    /**
     * Retrieves MPIC file details for a single file URL.
     * It will return the MPIC response with any associated error.
     *
     * @param fileUrl           The file URL to validate
     * @param randomValue       A random value that should be included in the file content for validation
     * @return MpicFileDetails containing the MPIC details, file URL, file contents, status code, and any errors encountered
     */
    public MpicFileDetails getMpicFileDetails(String fileUrl, String randomValue) {
        MpicFileResponse mpicFileResponse = mpicClient.getMpicFileResponse(fileUrl, randomValue);
        return mapToMpicFileDetailsWithErrorCheck(mpicFileResponse, fileUrl);
    }

    /**
     * Retrieves the primary file response for a list of file URLs.
     * It will return the first valid primary file response or the first response with an error.
     * <p>
     * When a {@code fileLookupExecutor} is configured (and more than one URL is given), all
     * candidate URLs are looked up concurrently: a valid result is returned as soon as any lookup
     * finds one, regardless of which URL that is. If none are valid, the result matches the
     * sequential path's choice - the first URL in {@code fileUrls} - regardless of which lookup
     * happened to finish first. When no executor is configured, URLs are looked up sequentially,
     * unchanged from the original behavior.
     *
     * @param fileUrls List of file URLs to validate
     * @return PrimaryFileResponse containing the primary file response details
     */
    public PrimaryFileResponse getPrimaryOnlyFileResponse(List<String> fileUrls) {
        if (fileLookupExecutor != null && fileUrls.size() > 1) {
            return getPrimaryOnlyFileResponseConcurrently(fileUrls);
        }
        return getPrimaryOnlyFileResponseSequentially(fileUrls);
    }

    private PrimaryFileResponse getPrimaryOnlyFileResponseSequentially(List<String> fileUrls) {
        PrimaryFileResponse firstResponse = null;
        for (String fileUrl : fileUrls) {
            PrimaryFileResponse primaryFileResponse = mpicClient.getPrimaryOnlyFileResponse(fileUrl);
            if (primaryFileResponse.agentStatus() == FILE_SUCCESS) {
                // We have a valid response
                // we can return it immediately
                return primaryFileResponse;
            } else {
                // Remember the first MPIC details with an dcvError to return later
                firstResponse = firstResponse == null ? primaryFileResponse : firstResponse;
            }
        }

        // If we are here, there is no valid MPIC response for any of the domains
        // return the first response with an error if available
        return firstResponse;
    }

    /** Same as {@link #getMpicFileDetailsConcurrently}, racing a primary-only lookup per candidate URL. */
    private PrimaryFileResponse getPrimaryOnlyFileResponseConcurrently(List<String> fileUrls) {
        FutureUtils.RaceResult<PrimaryFileResponse> raceResult;
        try {
            raceResult = FutureUtils.race(fileLookupExecutor,
                    fileUrls.stream()
                            .<Callable<PrimaryFileResponse>>map(fileUrl -> () -> mpicClient.getPrimaryOnlyFileResponse(fileUrl))
                            .toList(),
                    primaryFileResponse -> primaryFileResponse.agentStatus() == FILE_SUCCESS);
        } catch (LookupSubmissionRejectedException e) {
            // The executor (owned by the caller) is shut down or saturated. Degrade to the
            // sequential path rather than failing outright.
            log.warn("event_id={} message=\"File lookup executor rejected a task; using sequential lookups\"",
                    LogEvents.FILE_LOOKUP_EXECUTOR_REJECTED, e.getCause());
            return getPrimaryOnlyFileResponseSequentially(fileUrls);
        }

        return switch (raceResult) {
            case FutureUtils.RaceResult.Valid<PrimaryFileResponse> valid -> valid.result();
            case FutureUtils.RaceResult.NeitherValid<PrimaryFileResponse> neither ->
                    resolveFileRaceNeitherValid(fileUrls, neither.outcomes(), neither.exceptions(), PrimaryFileResponse::fileUrl);
        };
    }

    /**
     * Reconciles a race where no candidate was valid: an inconclusive outcome always wins over a
     * collected exception (graceful degradation, logged at WARN); if every lookup threw, the
     * first exception is propagated with the rest suppressed onto it.
     * <p>
     * When an inconclusive outcome is returned, it is selected by the candidate's position in
     * {@code fileUrls} (matching the sequential path's "first URL in the list" behavior) rather
     * than by race-finish order, so the result does not depend on executor/timing and cannot
     * differ from the sequential path's choice for the same input.
     *
     * @param fileUrls the original candidate URLs, in caller-supplied order
     * @param outcomes non-conclusive outcomes collected while racing (unordered with respect to
     *                  {@code fileUrls})
     * @param exceptions failures collected while racing, in finish order
     * @param fileUrl extracts the candidate URL an outcome came from, to locate its position in
     *                 {@code fileUrls}
     */
    private <T> T resolveFileRaceNeitherValid(List<String> fileUrls, List<T> outcomes,
                                               List<RuntimeException> exceptions, Function<T, String> fileUrl) {
        if (!outcomes.isEmpty()) {
            if (!exceptions.isEmpty()) {
                log.warn("event_id={} message=\"One concurrent file lookup failed; returning another lookup's result\"",
                        LogEvents.FILE_LOOKUP_FAILED_DEGRADED, combineAsSuppressed(exceptions));
            }
            return outcomes.stream()
                    .min(Comparator.comparingInt(outcome -> fileUrls.indexOf(fileUrl.apply(outcome))))
                    .orElseThrow();
        }
        if (!exceptions.isEmpty()) {
            throw combineAsSuppressed(exceptions);
        }
        return null;
    }

    /** Combines a list of failures into the first one, with every other one attached as suppressed. */
    private static RuntimeException combineAsSuppressed(List<RuntimeException> exceptions) {
        RuntimeException firstException = exceptions.get(0);
        for (int i = 1; i < exceptions.size(); i++) {
            firstException.addSuppressed(exceptions.get(i));
        }
        return firstException;
    }

    private MpicFileDetails mapToMpicFileDetailsWithErrorCheck(MpicFileResponse mpicFileResponse, String fileUrl) {

        if (mpicFileResponse == null ||
                mpicFileResponse.primaryFileResponse() == null ||
                mpicFileResponse.mpicStatus() == MpicStatus.ERROR) {
            MpicDetails mpicDetails = new MpicDetails(false,
                    null,
                    0,
                    0,
                    DnssecDetails.notChecked(),
                    Collections.emptyMap(),
                    null);
            log.info("event_id={} mpic_file_response={}", LogEvents.MPIC_INVALID_RESPONSE, mpicFileResponse);
            return new MpicFileDetails(mpicDetails,
                    fileUrl,
                    null,
                    500,
                    DcvError.MPIC_INVALID_RESPONSE);
        }

        DcvError dcvError = findDcvErrorOrNull(mpicFileResponse);
        log.info("event_id={} agent_status={} file_url={} mpic_status={} dcv_error={}",
                LogEvents.FILE_VALIDATION_RESPONSE,
                mpicFileResponse.primaryFileResponse().agentStatus(),
                fileUrl,
                mpicFileResponse.mpicStatus(),
                dcvError);
        return mapToMpicFileDetails(mpicFileResponse, fileUrl, dcvError);
    }

    private DcvError findDcvErrorOrNull(MpicFileResponse mpicFileResponse) {
        DcvError dcvError = null;
        if (!FILE_SUCCESS.equals(mpicFileResponse.primaryFileResponse().agentStatus())) {
            dcvError = mapAgentStatusToDcvError(mpicFileResponse.primaryFileResponse().agentStatus());
        }
        else if (mpicFileResponse.primaryFileResponse().fileContents() == null || mpicFileResponse.primaryFileResponse().fileContents().isEmpty()) {
            dcvError = DcvError.FILE_VALIDATION_EMPTY_RESPONSE;
        }
        else if (mpicFileResponse.mpicStatus() == MpicStatus.VALUE_NOT_FOUND || mpicFileResponse.mpicStatus() == MpicStatus.PRIMARY_AGENT_FAILURE) {
            dcvError = DcvError.FILE_VALIDATION_NOT_FOUND;
        }
        else if (mpicFileResponse.mpicStatus() == MpicStatus.NON_CORROBORATED) {
            dcvError = DcvError.MPIC_CORROBORATION_ERROR;
        }
        return dcvError;
    }

    /**
     * Maps an {@link AgentStatus} from a file validation agent response to the corresponding {@link DcvError}.
     *
     * @param agentStatus the agent status to map
     * @return the corresponding {@link DcvError}, or {@link DcvError#MPIC_INVALID_RESPONSE} for unrecognized statuses
     */
    public static DcvError mapAgentStatusToDcvError(AgentStatus agentStatus) {
        if (agentStatus == null) {
            return DcvError.MPIC_INVALID_RESPONSE;
        }
        return switch (agentStatus) {
            case FILE_BAD_REQUEST -> DcvError.FILE_VALIDATION_BAD_REQUEST;
            case FILE_CLIENT_ERROR -> DcvError.FILE_VALIDATION_CLIENT_ERROR;
            case FILE_REQUEST_TIMEOUT -> DcvError.FILE_VALIDATION_TIMEOUT;
            case FILE_BAD_RESPONSE -> DcvError.FILE_VALIDATION_BAD_RESPONSE;
            case FILE_NOT_FOUND -> DcvError.FILE_VALIDATION_NOT_FOUND;
            case FILE_TOO_LARGE -> DcvError.FILE_VALIDATION_INVALID_CONTENT;
            case FILE_SERVER_ERROR -> DcvError.FILE_VALIDATION_INVALID_STATUS_CODE;
            default -> DcvError.MPIC_INVALID_RESPONSE;
        };
    }

    private MpicFileDetails mapToMpicFileDetails(MpicFileResponse mpicFileResponse, String fileUrl, DcvError dcvError) {
        boolean corroborated = MpicStatus.CORROBORATED.equals(mpicFileResponse.mpicStatus());
        String primaryAgentId = mpicFileResponse.primaryFileResponse().agentId();
        int numSecondariesChecked = mpicFileResponse.secondaryFileResponses().size();
        long numCorroborated = mpicFileResponse.secondaryFileResponses().stream()
                .filter(SecondaryFileResponse::corroborates)
                .count();
        Map<String, Boolean> agentIdToCorroboration = mpicFileResponse.secondaryFileResponses().stream()
                .collect(HashMap::new,
                        (map, response) -> map.put(response.agentId(), response.corroborates()),
                        HashMap::putAll);

        MpicDetails mpicDetails = new MpicDetails(corroborated,
                primaryAgentId,
                numSecondariesChecked,
                numCorroborated,
                DnssecDetails.notChecked(),
                agentIdToCorroboration,
                null);

        return new MpicFileDetails(mpicDetails,
                fileUrl,
                mpicFileResponse.primaryFileResponse().fileContents(),
                mpicFileResponse.primaryFileResponse().statusCode(),
                dcvError);
    }

}
