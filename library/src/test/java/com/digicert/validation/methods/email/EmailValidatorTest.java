package com.digicert.validation.methods.email;

import com.digicert.validation.DcvConfiguration;
import com.digicert.validation.DcvContext;
import com.digicert.validation.common.DomainValidationEvidence;
import com.digicert.validation.common.ValidationState;
import com.digicert.validation.enums.DcvError;
import com.digicert.validation.enums.DcvMethod;
import com.digicert.validation.exceptions.DcvException;
import com.digicert.validation.exceptions.InputException;
import com.digicert.validation.exceptions.PreparationException;
import com.digicert.validation.methods.email.prepare.*;
import com.digicert.validation.methods.email.prepare.provider.DnsCaaEmailProvider;
import com.digicert.validation.methods.email.prepare.provider.DnsTxtEmailProvider;
import com.digicert.validation.methods.email.prepare.provider.EmailProvider;
import com.digicert.validation.methods.email.validate.EmailValidationRequest;
import com.digicert.validation.mpic.MpicDetails;
import com.digicert.validation.mpic.api.dns.DnssecDetails;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class EmailValidatorTest {

    private EmailProvider emailDnsTxtProvider;
    private EmailProvider emailDnsCaaProvider;
    private EmailProvider emailConstructedProvider;

    EmailValidator emailValidator;

    @BeforeEach
    void setUp() {
        emailDnsTxtProvider = mock(EmailProvider.class);
        emailDnsCaaProvider = mock(EmailProvider.class);
        emailConstructedProvider = mock(EmailProvider.class);

        emailValidator = new EmailValidator(emailDnsTxtProvider, emailDnsCaaProvider, emailConstructedProvider);
    }

    private EmailValidator strictEmailValidator() {
        DcvContext strictContext = spy(new DcvContext(new DcvConfiguration.DcvConfigurationBuilder()
                .rejectWildcardDomains(true)
                .build()));
        doCallRealMethod().when(strictContext).get(any());
        doReturn(emailDnsTxtProvider).when(strictContext).get(DnsTxtEmailProvider.class);
        doReturn(emailDnsCaaProvider).when(strictContext).get(DnsCaaEmailProvider.class);
        return new EmailValidator(strictContext);
    }

    @Test
    void testPrepare_dnsTxtEmailSource() throws DcvException {
        EmailPreparation emailPreparation = getEmailPreparation(EmailSource.DNS_TXT, emailDnsTxtProvider);

        EmailPreparationResponse response = emailValidator.prepare(emailPreparation);

        assertEmailPreparationResponse(response, EmailSource.DNS_TXT, emailDnsTxtProvider);
    }

    @Test
    void testPrepare_dnsCaaEmailSource() throws DcvException {
        EmailPreparation emailPreparation = getEmailPreparation(EmailSource.DNS_CAA, emailDnsCaaProvider);

        EmailPreparationResponse response = emailValidator.prepare(emailPreparation);

        assertEmailPreparationResponse(response, EmailSource.DNS_CAA, emailDnsCaaProvider);
    }

    @Test
    void testPrepare_constructedEmailSource() throws DcvException {
        EmailPreparation emailPreparation = getEmailPreparation(EmailSource.CONSTRUCTED, emailConstructedProvider);

        EmailPreparationResponse response = emailValidator.prepare(emailPreparation);

        assertEmailPreparationResponse(response, EmailSource.CONSTRUCTED, emailConstructedProvider);
    }

    static Stream<Arguments> provideInvalidEmailPreparation() {
        return Stream.of(
                Arguments.of("domain1.com", EmailSource.DNS_TXT),
                Arguments.of("domain2.com", EmailSource.DNS_TXT)
        );
    }

    @ParameterizedTest
    @MethodSource("provideInvalidEmailPreparation")
    void testPrepare_invalidPreparation(String domain, EmailSource emailSource)
            throws PreparationException {

        EmailPreparation  emailPreparation = new EmailPreparation(domain, emailSource);

        doThrow(new PreparationException(Set.of(DcvError.DNS_LOOKUP_RECORD_NOT_FOUND)))
                .when(emailDnsTxtProvider).findEmailsForDomain(domain);

        PreparationException exception = assertThrows(PreparationException.class, () ->
                emailValidator.prepare(emailPreparation));
        assertTrue(exception.getErrors().contains(DcvError.DNS_LOOKUP_RECORD_NOT_FOUND));
    }

    @Test
    void testValidate_happyPath() throws DcvException {
        String domain = "example.com";
        String emailAddress = "test@example.com";
        String randomValue = "some-really-long-random-value";
        EmailSource emailSource = EmailSource.CONSTRUCTED;

        EmailValidationRequest emailValidationRequest = EmailValidationRequest.builder()
                .domain(domain)
                .emailSource(emailSource)
                .randomValue(randomValue)
                .emailAddress(emailAddress)
                .validationState(new ValidationState(domain, Instant.now(), DcvMethod.BR_3_2_2_4_4))
                .build();

        DomainValidationEvidence evidence = emailValidator.validate(emailValidationRequest);

        assertEquals(domain, evidence.getDomain());
        assertEquals("v2.2.6", DomainValidationEvidence.BR_VERSION);
        assertEquals(emailAddress, evidence.getEmailAddress());
        assertEquals(randomValue, evidence.getRandomValue());
        assertEquals(emailSource.getDcvMethod(), evidence.getDcvMethod());
        assertEquals(Instant.now().getEpochSecond(), evidence.getValidationDate().getEpochSecond(), 1);
    }

    /** Wildcard default mode: email keeps its pre-change behavior for wildcard names. */
    @Test
    void testPrepare_leadingWildcard_defaultModeAccepted() throws DcvException {
        Set<EmailDnsDetails> emails = Set.of(new EmailDnsDetails("test@example.com", "example.com"));
        MpicDetails mpicDetails = new MpicDetails(true, "primary-agent-id", 2, 2, DnssecDetails.notChecked(), Map.of(), null);
        when(emailConstructedProvider.findEmailsForDomain("*.example.com"))
                .thenReturn(new EmailDetails(emails, mpicDetails));

        EmailPreparationResponse response = emailValidator.prepare(
                new EmailPreparation("*.example.com", EmailSource.CONSTRUCTED));
        assertEquals("*.example.com", response.domain());
    }

    /** Wildcard strict mode: a leading wildcard is rejected before any email provider is consulted. */
    @Test
    void testPrepare_leadingWildcard_rejectedInStrictMode() {
        EmailPreparation emailPreparation = new EmailPreparation("*.example.com", EmailSource.CONSTRUCTED);

        InputException exception = assertThrows(InputException.class, () -> strictEmailValidator().prepare(emailPreparation));
        assertTrue(exception.getErrors().contains(DcvError.DOMAIN_INVALID_WILDCARD_NOT_ALLOWED));
        verifyNoInteractions(emailDnsTxtProvider, emailDnsCaaProvider, emailConstructedProvider);
    }

    @Test
    void testValidate_leadingWildcard_rejectedInStrictMode() {
        EmailValidationRequest emailValidationRequest = EmailValidationRequest.builder()
                .domain("*.example.com")
                .emailSource(EmailSource.CONSTRUCTED)
                .randomValue("some-really-long-random-value")
                .emailAddress("test@example.com")
                .validationState(new ValidationState("*.example.com", Instant.now(), DcvMethod.BR_3_2_2_4_4))
                .build();

        InputException exception = assertThrows(InputException.class, () -> strictEmailValidator().validate(emailValidationRequest));
        assertTrue(exception.getErrors().contains(DcvError.DOMAIN_INVALID_WILDCARD_NOT_ALLOWED));
    }

    @Test
    void testValidate_leadingWildcard_defaultModePreservesBehavior() throws DcvException {
        EmailValidationRequest request = EmailValidationRequest.builder()
                .domain("*.example.com")
                .emailSource(EmailSource.CONSTRUCTED)
                .randomValue("some-really-long-random-value")
                .emailAddress("test@example.com")
                .validationState(new ValidationState("*.example.com", Instant.now(), DcvMethod.BR_3_2_2_4_4))
                .build();

        DomainValidationEvidence evidence = emailValidator.validate(request);

        assertEquals("*.example.com", evidence.getDomain());
    }

    @Test
    void testDefaultDcvConfiguration() {
        DcvContext dcvContext = new DcvContext();

        emailValidator = new EmailValidator(dcvContext);

        assertNotNull(emailValidator);
        assertNotNull(emailValidator.getEmailConstructedProvider());
        assertNotNull(emailValidator.getEmailDnsTxtProvider());
    }

    private EmailPreparation getEmailPreparation(EmailSource emailSource, EmailProvider emailProvider) throws PreparationException{
        EmailPreparation emailPreparation = new EmailPreparation("example.com", emailSource);
        Set<EmailDnsDetails> emails = Set.of(new EmailDnsDetails("test@example.com", "example.com"));
        MpicDetails mpicDetails = new MpicDetails(true, "primary-agent-id", 2, 2, DnssecDetails.notChecked(), Map.of(), null);
        when(emailProvider.findEmailsForDomain("example.com")).thenReturn(new EmailDetails(emails, mpicDetails));
        return emailPreparation;
    }

    private void assertEmailPreparationResponse(EmailPreparationResponse response,
                                                EmailSource emailSource,
                                                EmailProvider emailProvider) throws PreparationException{
        assertEquals("example.com", response.domain());
        assertEquals(emailSource, response.emailSource());
        assertEquals(1, response.emailResults().size());
        assertEquals("test@example.com", response.emailResults().getFirst().email());
        assertEquals("example.com", response.emailResults().getFirst().dnsRecordName());
        assertFalse(response.emailResults().getFirst().randomValue().isEmpty());
        verify(emailProvider).findEmailsForDomain("example.com");
    }
}
