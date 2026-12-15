package com.digicert.validation;

import com.digicert.validation.challenges.BasicRequestTokenData;
import com.digicert.validation.challenges.BasicRequestTokenUtils;
import com.digicert.validation.client.ExampleAppClient;
import com.digicert.validation.client.PdnsClient;
import com.digicert.validation.config.ConcurrentFileLookupDcvConfiguration;
import com.digicert.validation.controller.resource.request.DcvRequest;
import com.digicert.validation.controller.resource.request.DcvRequestType;
import com.digicert.validation.controller.resource.request.ValidateRequest;
import com.digicert.validation.controller.resource.response.DcvRequestStatus;
import com.digicert.validation.controller.resource.response.DomainResource;
import com.digicert.validation.utils.CSRGenerator;
import com.digicert.validation.utils.DomainUtils;
import com.digicert.validation.utils.FileUtils;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.AutoConfigureWebTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;

import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/**
 * End-to-end integration tests exercising the concurrent (await-leader/cancel-follower)
 * file validation URL lookup path for both random-value ({@code FILE_VALIDATION}) and
 * request-token ({@code FILE_VALIDATION_TOKEN}) challenge types, with a
 * {@code fileLookupExecutor} configured via {@link ConcurrentFileLookupDcvConfiguration}.
 * <p>
 * These mirror the equivalent happy-path scenarios in {@link FileMethodIT} and
 * {@link FileTokenMethodIT} (which exercise the default, sequential/no-executor path), so
 * that both code paths are verified against the same real HTTP/Docker infrastructure.
 * <p>
 * <strong>Note:</strong> unlike the DNS concurrency tests (which can distinguish a
 * labeled-FQDN lookup from a base-domain lookup by placing different DNS records at each
 * location), the HTTP and HTTPS candidate URLs here both resolve to the same backing file
 * served by the shared nginx test fixture. There is therefore no "only the non-preferred
 * protocol serves the content" scenario to exercise at this layer; that URL-preference/
 * fallback-ordering behavior is instead covered by the unit tests in
 * {@code MpicFileServiceTest} (which mock each candidate URL's lookup independently).
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureWebTestClient
@Import(ConcurrentFileLookupDcvConfiguration.class)
class ConcurrentFileLookupMethodIT {

    @Autowired
    private ExampleAppClient exampleAppClient;
    private final PdnsClient pdnsClient = new PdnsClient();
    private final Long defaultAccountId = 1234L;
    private final CSRGenerator csrGenerator = new CSRGenerator();

    // --- Random-value file validation (FILE_VALIDATION) via the concurrent path ---

    @Test
    void verifyFileValidation_HappyPath_withConcurrentExecutor() throws Exception {
        DcvRequest dcvRequest = new DcvRequest(DomainUtils.getRandomDomainName(2, "com"), defaultAccountId, DcvRequestType.FILE_VALIDATION);
        DomainResource createdDomain = exampleAppClient.submitDnsDomain(dcvRequest);
        assertCreatedDomain(dcvRequest, createdDomain);

        pdnsClient.createLocalhostARecord(dcvRequest.domain());
        FileUtils.writeFileAuthFileWithContent("fileauth.txt", createdDomain.getRandomValueDetails().getFirst().getRandomValue());

        ValidateRequest validateRequest = ValidateRequest.builder()
                .dcvRequestType(DcvRequestType.FILE_VALIDATION)
                .randomValue(createdDomain.getRandomValueDetails().getFirst().getRandomValue())
                .domain(createdDomain.getDomainName())
                .filename("fileauth.txt")
                .build();
        exampleAppClient.validateDomain(validateRequest, createdDomain.getId());

        DomainResource verifiedDomain = exampleAppClient.getDomainResource(createdDomain.getId());
        assertEquals(DcvRequestStatus.VALID, verifiedDomain.getStatus());
    }

    // --- Request-token file validation (FILE_VALIDATION_TOKEN) via the concurrent (pair-parallel) path ---

    @Test
    void verifyFileTokenValidation_HappyPath_withConcurrentExecutor() throws Exception {
        String domainName = DomainUtils.getRandomDomainName(2, "com");

        String hashingKey = "token-key";
        exampleAppClient.submitAccountTokenKey(defaultAccountId, hashingKey);

        String hashingValue = csrGenerator.generateCSR(domainName);
        ZonedDateTime zonedDateTime = Instant.now().atZone(ZoneId.of("UTC"));
        DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyyMMddHHmmss");
        String formattedDate = zonedDateTime.format(formatter);

        BasicRequestTokenUtils basicRequestTokenUtils = new BasicRequestTokenUtils();
        String fileTokenValue = basicRequestTokenUtils.generateRequestToken(new BasicRequestTokenData(hashingKey, hashingValue), formattedDate).orElseThrow();

        pdnsClient.createLocalhostARecord(domainName);
        FileUtils.writeFileAuthFileWithContent("fileauth.txt", fileTokenValue);

        DcvRequest dcvRequest = new DcvRequest(domainName, defaultAccountId, DcvRequestType.FILE_VALIDATION_TOKEN);
        DomainResource createdDomain = exampleAppClient.submitDnsDomain(dcvRequest);
        assertCreatedDomain(dcvRequest, createdDomain);

        ValidateRequest validateRequest = ValidateRequest.builder()
                .dcvRequestType(DcvRequestType.FILE_VALIDATION_TOKEN)
                .domain(dcvRequest.domain())
                .tokenValue(hashingValue)
                .filename("fileauth.txt")
                .build();
        exampleAppClient.validateDomain(validateRequest, createdDomain.getId());

        DomainResource verifiedDomain = exampleAppClient.getDomainResource(createdDomain.getId());
        assertEquals(DcvRequestStatus.VALID, verifiedDomain.getStatus());
    }

    private void assertCreatedDomain(DcvRequest dcvRequest, DomainResource createdDomain) {
        assertNotNull(createdDomain);
        assertNotEquals(0, createdDomain.getId());
        assertEquals(dcvRequest.domain(), createdDomain.getDomainName());
        assertEquals(dcvRequest.accountId(), createdDomain.getAccountId());
        assertEquals(dcvRequest.dcvRequestType(), createdDomain.getDcvType());
        assertEquals(DcvRequestStatus.PENDING, createdDomain.getStatus());
    }
}
