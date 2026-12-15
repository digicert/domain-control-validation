package com.digicert.validation;

import com.digicert.validation.challenges.BasicRequestTokenData;
import com.digicert.validation.challenges.BasicRequestTokenUtils;
import com.digicert.validation.client.ExampleAppClient;
import com.digicert.validation.client.PdnsClient;
import com.digicert.validation.config.ConcurrentDnsLookupDcvConfiguration;
import com.digicert.validation.controller.resource.request.DcvRequest;
import com.digicert.validation.controller.resource.request.DcvRequestType;
import com.digicert.validation.controller.resource.request.ValidateRequest;
import com.digicert.validation.controller.resource.response.DcvRequestStatus;
import com.digicert.validation.controller.resource.response.DomainResource;
import com.digicert.validation.utils.CSRGenerator;
import com.digicert.validation.utils.DomainUtils;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.AutoConfigureWebTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;

import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end integration tests exercising the concurrent (true-race: whichever lookup completes
 * first is awaited first) DNS lookup path for both {@code RandomValueHandler} (DNS_TXT) and {@code RequestTokenHandler}
 * (DNS_TXT_TOKEN), with a {@code dnsLookupExecutor} configured via
 * {@link ConcurrentDnsLookupDcvConfiguration}.
 * <p>
 * These mirror the equivalent scenarios in {@link DnsRandomValueMethodIT} and
 * {@link DnsTokenValueMethodIT} (which exercise the default, sequential/no-executor path), so
 * that both code paths are verified against the same real DNS infrastructure.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureWebTestClient
@Import(ConcurrentDnsLookupDcvConfiguration.class)
class ConcurrentDnsLookupMethodIT {

    @Autowired
    private ExampleAppClient exampleAppClient;
    private final PdnsClient pdnsClient = new PdnsClient();
    private final Long defaultAccountId = 1234L;
    private final CSRGenerator csrGenerator = new CSRGenerator();

    // --- RandomValueHandler (DNS_TXT) via the concurrent path ---

    @Test
    void verifyDnsTxtSubmitFlow_HappyPath_withConcurrentExecutor() {
        DcvRequest dcvRequest = new DcvRequest(DomainUtils.getRandomDomainName(2, "com"), defaultAccountId, DcvRequestType.DNS_TXT);

        DomainResource createdDomain = exampleAppClient.submitDnsDomain(dcvRequest);
        assertCreatedDomain(dcvRequest, createdDomain);

        // Create PDNS DNS Text Entry at the labeled FQDN with the random value. Only the labeled FQDN
        // holds a record (the base domain is unset), so the race can only be won by the labeled lookup.
        // This test therefore does not (and cannot) assert which lookup wins when both are valid.
        String randomValue = createdDomain.getRandomValueDetails().getFirst().getRandomValue();
        pdnsClient.addValueToRecord(dcvRequest.domain(), randomValue, PdnsClient.PdnsRecordType.TXT);

        ValidateRequest validateRequest = ValidateRequest.builder()
                .dcvRequestType(DcvRequestType.DNS_TXT)
                .randomValue(randomValue)
                .domain(createdDomain.getDomainName())
                .build();
        exampleAppClient.validateDomain(validateRequest, createdDomain.getId());

        DomainResource verifiedDomain = exampleAppClient.getDomainResource(createdDomain.getId());
        assertEquals(DcvRequestStatus.VALID, verifiedDomain.getStatus());
    }

    @Test
    void verifyDnsTxtSubmitFlow_fallsBackToBaseDomain_withConcurrentExecutor() {
        DcvRequest dcvRequest = new DcvRequest(DomainUtils.getRandomDomainName(2, "com"), defaultAccountId, DcvRequestType.DNS_TXT);

        DomainResource createdDomain = exampleAppClient.submitDnsDomain(dcvRequest);
        assertCreatedDomain(dcvRequest, createdDomain);

        // Only the base domain (no label) has the matching record; the concurrent path's
        // labeled-FQDN lookup should fail to validate, so the base-domain lookup is the one whose
        // result validates (whichever of the two completes first, the base domain is the only valid one).
        String randomValue = createdDomain.getRandomValueDetails().getFirst().getRandomValue();
        pdnsClient.addValueToRecord(dcvRequest.domain(), List.of(randomValue), PdnsClient.PdnsRecordType.TXT, "");

        ValidateRequest validateRequest = ValidateRequest.builder()
                .dcvRequestType(DcvRequestType.DNS_TXT)
                .randomValue(randomValue)
                .domain(createdDomain.getDomainName())
                .build();
        exampleAppClient.validateDomain(validateRequest, createdDomain.getId());

        DomainResource verifiedDomain = exampleAppClient.getDomainResource(createdDomain.getId());
        assertEquals(DcvRequestStatus.VALID, verifiedDomain.getStatus());
    }

    // --- RequestTokenHandler (DNS_TXT_TOKEN) via the concurrent (pair-parallel) path ---

    @Test
    void verifyDnsTokenTxt_HappyPath_withConcurrentExecutor() throws Exception {
        String domainName = DomainUtils.getRandomDomainName(2, "com");

        String hashingKey = "token-key";
        exampleAppClient.submitAccountTokenKey(defaultAccountId, hashingKey);

        String hashingValue = csrGenerator.generateCSR(domainName);
        ZonedDateTime zonedDateTime = Instant.now().atZone(ZoneId.of("UTC"));
        DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyyMMddHHmmss");
        String formattedDate = zonedDateTime.format(formatter);

        BasicRequestTokenUtils basicRequestTokenUtils = new BasicRequestTokenUtils();
        String dnsTxtTokenValue = basicRequestTokenUtils.generateRequestToken(new BasicRequestTokenData(hashingKey, hashingValue), formattedDate).orElseThrow();

        DcvRequest dcvRequest = new DcvRequest(domainName, defaultAccountId, DcvRequestType.DNS_TXT_TOKEN);
        DomainResource createdDomain = exampleAppClient.submitDnsDomain(dcvRequest);
        assertCreatedDomain(dcvRequest, createdDomain);

        // Create PDNS DNS Text Entry at the labeled FQDN with the request token value.
        pdnsClient.addValueToRecord(domainName, dnsTxtTokenValue, PdnsClient.PdnsRecordType.TXT);

        ValidateRequest validateRequest = ValidateRequest.builder()
                .dcvRequestType(DcvRequestType.DNS_TXT_TOKEN)
                .domain(dcvRequest.domain())
                .tokenValue(hashingValue)
                .build();
        exampleAppClient.validateDomain(validateRequest, createdDomain.getId());

        DomainResource verifiedDomain = exampleAppClient.getDomainResource(createdDomain.getId());
        assertEquals(DcvRequestStatus.VALID, verifiedDomain.getStatus());
    }

    @Test
    void verifyDnsTokenTxt_fallsBackToBaseDomainPair_withConcurrentExecutor() throws Exception {
        String domainName = DomainUtils.getRandomDomainName(2, "com");

        String hashingKey = "token-key";
        exampleAppClient.submitAccountTokenKey(defaultAccountId, hashingKey);

        String hashingValue = csrGenerator.generateCSR(domainName);
        ZonedDateTime zonedDateTime = Instant.now().atZone(ZoneId.of("UTC"));
        DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyyMMddHHmmss");
        String formattedDate = zonedDateTime.format(formatter);

        BasicRequestTokenUtils basicRequestTokenUtils = new BasicRequestTokenUtils();
        String dnsTxtTokenValue = basicRequestTokenUtils.generateRequestToken(new BasicRequestTokenData(hashingKey, hashingValue), formattedDate).orElseThrow();

        DcvRequest dcvRequest = new DcvRequest(domainName, defaultAccountId, DcvRequestType.DNS_TXT_TOKEN);
        DomainResource createdDomain = exampleAppClient.submitDnsDomain(dcvRequest);
        assertCreatedDomain(dcvRequest, createdDomain);

        // Only the base domain (no label) has the matching request token; the labeled-FQDN
        // pair should fail to validate, and the handler should fall back to awaiting the
        // base-domain pair's result.
        pdnsClient.addValueToRecord(domainName, List.of(dnsTxtTokenValue), PdnsClient.PdnsRecordType.TXT, "");

        ValidateRequest validateRequest = ValidateRequest.builder()
                .dcvRequestType(DcvRequestType.DNS_TXT_TOKEN)
                .domain(dcvRequest.domain())
                .tokenValue(hashingValue)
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
