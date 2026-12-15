package com.digicert.validation.utils;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.digicert.validation.DcvConfiguration;
import com.digicert.validation.DcvContext;
import com.digicert.validation.enums.DcvError;
import com.digicert.validation.enums.LogEvents;
import com.digicert.validation.exceptions.InputException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class DomainNameUtilsTest {

    private static DomainNameUtils domainNameUtils;
    private static DomainNameUtils strictDomainNameUtils;
    private static PslOverrideSupplier supplierWithOverrides;

    public record OverrideData(String domain, String tld) { }

    @BeforeAll
    static void beforeAll() {
        NoopPslOverrideSupplier pslOverrideSupplier = new NoopPslOverrideSupplier();
        DcvConfiguration dcvConfiguration = new DcvConfiguration.DcvConfigurationBuilder()
                .pslOverrideSupplier(pslOverrideSupplier)
                .build();
        DcvContext dcvContext = new DcvContext(dcvConfiguration);
        domainNameUtils = new DomainNameUtils(dcvContext);

        DcvConfiguration strictConfiguration = new DcvConfiguration.DcvConfigurationBuilder()
                .pslOverrideSupplier(pslOverrideSupplier)
                .rejectWildcardDomains(true)
                .build();
        strictDomainNameUtils = new DomainNameUtils(new DcvContext(strictConfiguration));

        // domain, what to use as tld
        List<OverrideData> overrideData = List.of(
                new OverrideData("blogspot.com", "com"), // Allow blogspot.com to be a valid domain
                new OverrideData("foo.example.com", "foo.example.com"), // Treat foo.example.com as a TLD
                new OverrideData("invalid", "invalid"), // Treat "invalid" as a legit TLD
                new OverrideData("google", null)); // Treat ".google" as an invalid TLD
        supplierWithOverrides = domain -> {
            Optional<OverrideData> overrideOpt = overrideData.stream()
                    .filter(override -> domain.endsWith(override.domain()))
                    .findFirst();
            if (overrideOpt.isPresent() && overrideOpt.get().tld() == null) {
                throw new InputException(DcvError.DOMAIN_INVALID_NOT_UNDER_PUBLIC_SUFFIX);
            }
            return overrideOpt.map(OverrideData::tld);
        };
    }

    static Stream<Arguments> validateDomainNameTestData_goodDomains() {
        return Stream.of(
                Arguments.of("example.com"),
                Arguments.of("a.b.c.d.e.co.uk"),
                Arguments.of("xn--tda.example.com"),
                Arguments.of("stuff.zapto.org"),
                Arguments.of("zapto.org"),
                Arguments.of("stuff.code.run"),
                Arguments.of("blogspot.com"),
                Arguments.of("foo.blogspot.com")
        );
    }
    @ParameterizedTest
    @MethodSource("validateDomainNameTestData_goodDomains")
    void validateDomainName_goodDomain(String domain) throws InputException {
        domainNameUtils.validateDomainName(domain);
    }

    static Stream<Arguments> validateDomainNameTestData_badDomains() {
        return Stream.of(
                Arguments.of("a".repeat(64) + ".example.com", DcvError.DOMAIN_INVALID_INCORRECT_NAME_PATTERN), // label too long
                Arguments.of("aaa.".repeat(64) + "example.com", DcvError.DOMAIN_INVALID_TOO_LONG), // domain too long
                Arguments.of("foo.bd", DcvError.DOMAIN_INVALID_NOT_UNDER_PUBLIC_SUFFIX), // *.bd is in the PSL
                Arguments.of("example.invalid", DcvError.DOMAIN_INVALID_NOT_UNDER_PUBLIC_SUFFIX), // invalid TLD
                Arguments.of("invalid", DcvError.DOMAIN_INVALID_INCORRECT_NAME_PATTERN) // invalid TLD
        );
    }

    @ParameterizedTest
    @MethodSource("validateDomainNameTestData_badDomains")
    void validateDomainName_badDomain(String domain, DcvError expectedError) {
        try {
            domainNameUtils.validateDomainName(domain);
            fail();
        } catch (InputException e) {
            assertEquals(1, e.getErrors().size());
            assertTrue(e.getErrors().contains(expectedError), "expected error: " + expectedError + ", got: " + e.getErrors());
        }
    }


    static Stream<Arguments> provideDomainRegexTestData() {
        return Stream.of(
                Arguments.of("example.com", true),
                Arguments.of("sub.example.com", true),
                Arguments.of("sub.sub.sub.example.com", true),
                Arguments.of("h-y-p-h-e-n-s.ex-ample.com", true),
                Arguments.of("invalid.", false),
                Arguments.of("chars?.invalid.com", false),
                Arguments.of("-hyphens.invalid.com", false),
                Arguments.of("hyphens-.invalid.com", false)
        );
    }

    @ParameterizedTest
    @MethodSource("provideDomainRegexTestData")
    void domainMatchesRegex(String domain, boolean expected) {
        assertEquals(expected, DomainNameUtils.domainMatchesRegex(domain));
    }

    static Stream<Arguments> provideWildcardDomainTestData() {
        return Stream.of(
                Arguments.of("example.com", "example.com"),
                Arguments.of("*.example.com", "example.com"),
                Arguments.of("sub.example.com", "sub.example.com"),
                Arguments.of("*.sub.example.com", "sub.example.com")
        );
    }

    @ParameterizedTest
    @MethodSource("provideWildcardDomainTestData")
    void removeWildCard(String domain, String expected) {
        assertEquals(expected, DomainNameUtils.removeWildCard(domain));
    }

    // -----------------------------------------------------------------------
    // Leading wildcard — precedence and syntax characterization
    // -----------------------------------------------------------------------

    @Test
    void validateDomainName_emptyDomain_requiredError() {
        InputException exception = assertThrows(InputException.class, () -> domainNameUtils.validateDomainName(""));
        assertTrue(exception.getErrors().contains(DcvError.DOMAIN_REQUIRED));
    }

    @Test
    void validateDomainName_wildcardOverLength_tooLongErrorWins() {
        String domain = "*." + "aaa.".repeat(64) + "example.com";
        InputException exception = assertThrows(InputException.class, () -> domainNameUtils.validateDomainName(domain));
        assertTrue(exception.getErrors().contains(DcvError.DOMAIN_INVALID_TOO_LONG));
    }

    static Stream<Arguments> provideNonLeadingWildcardTestData() {
        return Stream.of(
                Arguments.of("foo.*.example.com"),
                Arguments.of("\uFF0A.example.com") // fullwidth asterisk, not an ASCII wildcard
        );
    }

    @ParameterizedTest
    @MethodSource("provideNonLeadingWildcardTestData")
    void validateDomainName_nonLeadingWildcard_patternError(String domain) {
        InputException exception = assertThrows(InputException.class, () -> domainNameUtils.validateDomainName(domain));
        assertTrue(exception.getErrors().contains(DcvError.DOMAIN_INVALID_INCORRECT_NAME_PATTERN));
    }

    /** strict mode rejects a leading wildcard at the shared boundary. */
    @Test
    void validateDomainName_leadingWildcard_rejectedInStrictMode() {
        InputException exception = assertThrows(InputException.class, () -> strictDomainNameUtils.validateDomainName("*.example.com"));
        assertTrue(exception.getErrors().contains(DcvError.DOMAIN_INVALID_WILDCARD_NOT_ALLOWED));
    }

    static Stream<Arguments> provideLeadingWildcardVariants() {
        return Stream.of(
                Arguments.of("*.example.com"),
                Arguments.of("*.EXAMPLE.com"),       // case variant of the name
                Arguments.of("*.*.example.com"),     // second asterisk: still a leading wildcard
                Arguments.of("*.foo.*.example.com"),
                Arguments.of("*.")                   // bare prefix, nothing after it
        );
    }

    @ParameterizedTest
    @MethodSource("provideLeadingWildcardVariants")
    void validateDomainName_leadingWildcardVariants_rejectedInStrictMode(String domain) {
        InputException exception = assertThrows(InputException.class, () -> strictDomainNameUtils.validateDomainName(domain));
        assertEquals(java.util.Set.of(DcvError.DOMAIN_INVALID_WILDCARD_NOT_ALLOWED), exception.getErrors());
    }

    @Test
    void validateDomainName_leadingWildcard_logsInvalidDomainNameEventInStrictMode() {
        Logger logger = (Logger) LoggerFactory.getLogger(DomainNameUtils.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            assertThrows(InputException.class, () -> strictDomainNameUtils.validateDomainName("*.example.com"));

            boolean logged = appender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .anyMatch(message -> message.contains("event_id=" + LogEvents.INVALID_DOMAIN_NAME)
                            && message.contains("domain=*.example.com"));
            assertTrue(logged, "expected INVALID_DOMAIN_NAME log event for the rejected wildcard");
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    void validateDomainName_leadingWildcard_defaultModeAccepted() {
        assertDoesNotThrow(() -> domainNameUtils.validateDomainName("*.example.com"));
    }

    @Test
    void validateDomainName_leadingWildcard_controlCharactersSanitisedInLog() {
        Logger logger = (Logger) LoggerFactory.getLogger(DomainNameUtils.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            assertThrows(InputException.class, () -> strictDomainNameUtils.validateDomainName("*.example.com\ninjected_event"));

            List<String> messages = appender.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
            assertTrue(messages.stream().noneMatch(message -> message.contains("\n")),
                    "no raw newline may reach the log");
            assertTrue(messages.stream().anyMatch(message -> message.contains("domain=*.example.cominjected_event")),
                    "control characters must be stripped from the logged domain");
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    void validateDomainName_tooLong_controlCharactersSanitisedInLog() {
        String domain = "a\r\ninjected_event." + "b".repeat(300) + ".com";
        List<String> messages = captureLogsFor(() ->
                assertThrows(InputException.class, () -> domainNameUtils.validateDomainName(domain)));

        assertTrue(messages.stream().anyMatch(m -> m.contains("event_id=" + LogEvents.INVALID_DOMAIN_LENGTH)),
                "expected INVALID_DOMAIN_LENGTH log event");
        assertTrue(messages.stream().noneMatch(m -> m.contains("\r") || m.contains("\n")),
                "no raw CR/LF may reach the over-length log");
    }

    @Test
    void validateDomainName_tooLong_logValueIsBoundedAndSanitisedForHugeInput() {
        // Control characters just inside and just outside the truncation window; the rest is far beyond it.
        String domain = "a".repeat(260) + "\r\n" + "b".repeat(1_000_000);
        List<String> messages = captureLogsFor(() ->
                assertThrows(InputException.class, () -> domainNameUtils.validateDomainName(domain)));

        String logged = messages.stream().filter(m -> m.contains("event_id=" + LogEvents.INVALID_DOMAIN_LENGTH))
                .findFirst().orElseThrow();
        assertTrue(logged.length() < 400, "the logged value must be bounded, was " + logged.length());
        assertTrue(logged.chars().noneMatch(c -> c == '\r' || c == '\n'), "no raw CR/LF may reach the log");
    }

    @Test
    void validateDomainName_unicodeLineSeparatorsSanitisedInLog() {
        List<String> messages = captureLogsFor(() ->
                assertThrows(InputException.class, () -> strictDomainNameUtils.validateDomainName("*.example.com\u2028injected\u0085event\u2029x")));

        assertTrue(messages.stream().noneMatch(m -> m.contains("\u2028") || m.contains("\u0085") || m.contains("\u2029")),
                "Unicode line separators must be stripped from the log");
        assertTrue(messages.stream().anyMatch(m -> m.contains("domain=*.example.cominjectedeventx")));
    }

    private List<String> captureLogsFor(Runnable action) {
        Logger logger = (Logger) LoggerFactory.getLogger(DomainNameUtils.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            action.run();
            return appender.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
        } finally {
            logger.detachAppender(appender);
        }
    }

    static Stream<Arguments> provideLDHLabelTestData() {
        return Stream.of(
                Arguments.of("example.com", false),
                Arguments.of("a.b.c.d.example.com", false),
                Arguments.of("xn--tda.example.com", false),
                Arguments.of("a.xn--tda.com", false),
                Arguments.of("a.example.xn--tda", false),
                Arguments.of("ex--example.example.com", true),
                Arguments.of("a.ex--example.com", true),
                Arguments.of("a.example.ex--example", true),
                Arguments.of("xn--abcd.example.com", true),
                Arguments.of("a.example.xn--abcd", true)
        );
    }

    @ParameterizedTest
    @MethodSource("provideLDHLabelTestData")
    void domainContainsInvalidReservedLDHLabel(String domain, boolean expected) {
        assertEquals(expected, DomainNameUtils.domainContainsInvalidReservedLDHLabel(domain));
    }

    static Stream<Arguments> provideGetDomainAndParentsTestData() {
        return Stream.of(
                Arguments.of("foo.blogspot.com", List.of("foo.blogspot.com", "blogspot.com")),
                Arguments.of("sub.example.com", List.of("sub.example.com", "example.com")),
                Arguments.of("a.b.c.d.e.co.uk", List.of("a.b.c.d.e.co.uk", "b.c.d.e.co.uk", "c.d.e.co.uk", "d.e.co.uk", "e.co.uk"))
        );
    }

    @ParameterizedTest
    @MethodSource("provideGetDomainAndParentsTestData")
    void getDomainAndParents_happyDay(String domain, List<String> expected) throws InputException {
        List<String> actual = domainNameUtils.getDomainAndParents(domain);
        assertEquals(expected, actual);
    }

    static Stream<Arguments> provideGetDomainAndParentsInvalidTestData() {
        return Stream.of(
                Arguments.of("sub.example.invalid"),
                Arguments.of("sub.example.other.invalid"),
                Arguments.of("example.invalid"),
                // This is an invalid domain because it is in the PSL
                Arguments.of("schools.nsw.edu.au")
        );
    }

    @ParameterizedTest
    @MethodSource("provideGetDomainAndParentsInvalidTestData")
    void getDomainAndParents_invalidDomains(String domain) {
        assertThrows(InputException.class, () -> domainNameUtils.getDomainAndParents(domain));
    }

    static Stream<Arguments> provideGetBaseDomainTestData() {
        return Stream.of(
                Arguments.of("foo.blogspot.com", "blogspot.com"),
                Arguments.of("example.com", "example.com"),
                Arguments.of("www.google.co.uk", "google.co.uk"),
                Arguments.of("a.b.c.d.e.example.com", "example.com")
        );
    }

    @ParameterizedTest
    @MethodSource("provideGetBaseDomainTestData")
    void getBaseDomain_happyDay(String domain, String expected) throws InputException {
        assertEquals(expected, domainNameUtils.getBaseDomain(domain));
    }

    static Stream<Arguments> providePslOverridesTestData() {
        /*
            From above, the test PSL overrides are:
            List<OverrideData> overrideData = List.of(
                    new OverrideData("blogspot.com", "com"), // Allow blogspot.com to be a valid domain
                    new OverrideData("foo.example.com", "foo.example.com"), // Treat foo.example.com as a TLD
                    new OverrideData("invalid", "invalid"), // Treat "invalid" as a legit TLD
                    new OverrideData("google", null)); // Treat ".google" as an invalid TLD
         */
        // domain, expected base domain
        return Stream.of(
                Arguments.of("blogspot.com", "blogspot.com"),
                Arguments.of("foo.blogspot.com", "blogspot.com"),
                Arguments.of("test.foo.example.com", "test.foo.example.com"),
                Arguments.of("bar.example.com", "example.com"),
                Arguments.of("example.com", "example.com"),
                Arguments.of("valid.invalid", "valid.invalid"),
                Arguments.of("test.valid.invalid", "valid.invalid")
        );
    }

    @ParameterizedTest
    @MethodSource("providePslOverridesTestData")
    void getBaseDomainWithPslOverrides(String domain, String expectedBaseDomain) throws InputException {
        DcvContext dcvContext = mock(DcvContext.class);
        doReturn(supplierWithOverrides).when(dcvContext).get(PslOverrideSupplier.class);
        doReturn(new DcvConfiguration.DcvConfigurationBuilder().build()).when(dcvContext).getDcvConfiguration();
        DomainNameUtils overriddenUtils = new DomainNameUtils(dcvContext);
        assertEquals(expectedBaseDomain, overriddenUtils.getBaseDomain(domain));
    }

    static Stream<Arguments> providePslOverridesInvalidTestData() {
        /*
            From above, the test PSL overrides are:
            List<OverrideData> overrideData = List.of(
                    new OverrideData("blogspot.com", "com"), // Allow blogspot.com to be a valid domain
                    new OverrideData("foo.example.com", "foo.example.com"), // Treat foo.example.com as a TLD
                    new OverrideData("invalid", "invalid"), // Treat "invalid" as a legit TLD
                    new OverrideData("google", null)); // Treat ".google" as an invalid TLD
         */
        // domain, expected base domain
        return Stream.of(
                Arguments.of("foo.example.com"),
                Arguments.of("invalid"),
                Arguments.of("example.google")
        );
    }

    @ParameterizedTest
    @MethodSource("providePslOverridesInvalidTestData")
    void getBaseDomainWithPslOverrides_invalid(String domain) {
        DcvContext dcvContext = mock(DcvContext.class);
        doReturn(supplierWithOverrides).when(dcvContext).get(PslOverrideSupplier.class);
        doReturn(new DcvConfiguration.DcvConfigurationBuilder().build()).when(dcvContext).getDcvConfiguration();
        DomainNameUtils overriddenUtils = new DomainNameUtils(dcvContext);
        assertThrows(InputException.class, () -> overriddenUtils.getBaseDomain(domain));
    }

    static Stream<Arguments> provideBaseDomainInvalidTestData() {
        /*
         * Below values contains both Valid IPv4/IPv6 and invalid IP addresses.
         * The test is to ensure that IP addresses are rejected as invalid domain names.
         * IPv6 -> hex digits only (0–9, a–f, A–F),  contains 8 groups separated by colons, with optional shorthand notation (::) for consecutive zeros,
         * and may include embedded IPv4 addresses.
         * IPv4 -> decimal numbers only (0-255), contains 4 octets separated by dots.
         */
        return Stream.of(
                Arguments.of("192.0.0.1"), // Valid IPv4
                Arguments.of("a12.0.0.1"), // Invalid IPv4 (with letter)
                Arguments.of("256.0.0.1"), // Invalid IPv4 (out of range)
                Arguments.of("123.456.78.90"), // Invalid IPv4 (out of range)
                Arguments.of("2001:0db8:85a3:0000:0000:8a2e:0370:7334"), // Valid IPv6
                Arguments.of("2001:db8:1:2:3:4:5:6:7"), // Invalid IPv6 (Too many groups -> 9 groups)
                Arguments.of("::ffff:300.1.2.3"), // Invalid IPv6 (Embedded IPv4 out of range)
                Arguments.of("2001::85a3::7334"), // Invalid IPv6 (Multiple shorthand notations)
                Arguments.of("2001:db8:1:2:3:4:5:6/64") // Invalid IPv6 (/64 is CIDR, not address)
        );
    }

    @ParameterizedTest
    @MethodSource("provideBaseDomainInvalidTestData")
    void getBaseDomain_invalid(String domain) {
        DcvContext dcvContext = mock(DcvContext.class);
        doReturn(supplierWithOverrides).when(dcvContext).get(PslOverrideSupplier.class);
        doReturn(new DcvConfiguration.DcvConfigurationBuilder().build()).when(dcvContext).getDcvConfiguration();
        DomainNameUtils overriddenUtils = new DomainNameUtils(dcvContext);
        InputException inputException = assertThrows(InputException.class, () -> overriddenUtils.getBaseDomain(domain));
        assertTrue(inputException.getErrors().contains(DcvError.DOMAIN_INVALID_INCORRECT_NAME_PATTERN));
        assertTrue(inputException.getCause().getMessage().contains(domain));
    }

    static Stream<Arguments> provideEmailAddressTestData() {
        return Stream.of(
                Arguments.of("a@example.com", true),
                Arguments.of("person@example.com", true),
                Arguments.of("a.real.person@example.com", true),
                Arguments.of("mailhost!user-name@example.com", true),
                Arguments.of("invalid.com", false),
                Arguments.of("person..example@invalid.com", false),
                Arguments.of("person@example.com@invalid.com", false),
                Arguments.of("spe(cial)@example.com", false),
                Arguments.of("spe<cial>@example.com", false),
                Arguments.of("spe[cial]@example.com", false),
                Arguments.of("spe:cial@example.com", false),
                Arguments.of("spe;cial@example.com", false),
                Arguments.of("spe@cial@example.com", false),
                Arguments.of("spe,cial@example.com", false),
                Arguments.of("spe\\cial@example.com", false),
                Arguments.of("spe/cial@example.com", true),
                Arguments.of("spe!cial@example.com", true),
                Arguments.of("spe#cial@example.com", true),
                Arguments.of("spe$cial@example.com", true),
                Arguments.of("spe%cial@example.com", true),
                Arguments.of("spe^cial@example.com", true),
                Arguments.of("spe&cial@example.com", true),
                Arguments.of("spe*cial@example.com", true),
                Arguments.of("spe+cial@exmaple.com", true),
                Arguments.of("spe`cial@example.com", true),
                Arguments.of("spe|cial@example.com", true),
                Arguments.of("spe{cial}@example.com", true),
                Arguments.of("spe_cial@example.com", true),
                Arguments.of("spe-cial@example.com", true),
                Arguments.of("spe~cial@example.com", true),
                Arguments.of("spe=cial@example.com", true),
                Arguments.of("spe'cial@example.com", true)
        );
    }

    @ParameterizedTest
    @MethodSource("provideEmailAddressTestData")
    void isValidEmailAddress(String email, boolean isValid) {
        assertEquals(isValid, DomainNameUtils.isValidEmailAddress(email));
    }

    private Stream<Arguments> emailProvider() {
        return Stream.of(
                Arguments.of("dnstxt@email.com", true),
                Arguments.of("dns.txt1@email.com", true),
                Arguments.of("dnstxt@email.com,", false),
                Arguments.of(" dnstxt@email.com", false),
                Arguments.of("dnstxt@email.com  ", false),
                Arguments.of("dnstxt@email.com@", false),
                Arguments.of("d@e.", false),
                Arguments.of("d@e", false),
                Arguments.of("@email.com", false),
                Arguments.of("dnstxt@-email.com", false),
                Arguments.of(" ", false),
                Arguments.of("", false)
        );
    }

    @DisplayName("Test validateEmailAddress with various inputs")
    @ParameterizedTest(name = "{index} => email={0}, isValid={1}")
    @MethodSource("emailProvider")
    void testValidateEmailAddress(String email, boolean isValid) {
        if (isValid) {
            assertTrue(DomainNameUtils.isValidEmailAddress(email));
        } else {
            assertFalse(DomainNameUtils.isValidEmailAddress(email));
        }
    }

    // -----------------------------------------------------------------------
    // isIpAddress
    // -----------------------------------------------------------------------

    static Stream<Arguments> provideIsIpAddressTestData() {
        return Stream.of(
                // IPv4 — should be recognised as IP
                Arguments.of("1.2.3.4",               true),
                Arguments.of("192.168.1.1",            true),
                Arguments.of("0.0.0.0",                true),
                Arguments.of("255.255.255.255",        true),
                // IPv6 — should be recognised as IP (contains ":")
                Arguments.of("2001:db8::1",            true),
                Arguments.of("2001:0db8:85a3:0000:0000:8a2e:0370:7334", true),
                Arguments.of("::1",                    true),
                Arguments.of("::ffff:1.2.3.4",         true),
                // Domain names — should NOT be recognised as IP
                Arguments.of("example.com",            false),
                Arguments.of("sub.example.com",        false),
                // Strings that have letters mixed with IPv4-like dots
                Arguments.of("a12.0.0.1",              false),
                // Out-of-range IPv4 — BouncyCastle rejects these as invalid
                Arguments.of("256.0.0.1",              false),
                // Empty / null
                Arguments.of("",                       false),
                Arguments.of(null,                     false),
                // already-bracketed IPv6 — rejected by BouncyCastle IPAddress.isValid()
                Arguments.of("[2001:db8::1]",          false),
                // host:port format — rejected by BouncyCastle IPAddress.isValid()
                Arguments.of("example.com:8080",       false)
        );
    }

    @ParameterizedTest
    @MethodSource("provideIsIpAddressTestData")
    void isIpAddress(String value, boolean expected) {
        assertEquals(expected, DomainNameUtils.isIpAddress(value));
    }

    // -----------------------------------------------------------------------
    // validateDomainOrIpAddress — valid inputs (should not throw)
    // -----------------------------------------------------------------------

    static Stream<Arguments> provideValidateDomainOrIpAddress_valid() {
        return Stream.of(
                // Valid domain names
                Arguments.of("example.com"),
                Arguments.of("sub.example.com"),
                // Valid public IPv4
                Arguments.of("1.2.3.4"),
                Arguments.of("203.0.114.42"),    // outside the RFC 5737 doc range
                Arguments.of("8.8.8.8"),
                // Valid public IPv6 (Global Unicast 2000::/3, outside IANA special-purpose sub-ranges)
                Arguments.of("2600::1"),          // ARIN allocation — genuinely public
                Arguments.of("2607:f8b0::1"),     // Google — genuinely public
                Arguments.of("2400::1")           // APNIC allocation — genuinely public
        );
    }

    @ParameterizedTest
    @MethodSource("provideValidateDomainOrIpAddress_valid")
    void validateDomainOrIpAddress_valid(String value) {
        assertDoesNotThrow(() -> domainNameUtils.validateDomainOrIpAddress(value));
    }

    // -----------------------------------------------------------------------
    // validateDomainOrIpAddress — invalid inputs (should throw)
    // -----------------------------------------------------------------------

    @Test
    void validateDomainOrIpAddress_leadingWildcard_rejectedInStrictMode() {
        InputException exception = assertThrows(InputException.class,
                () -> strictDomainNameUtils.validateDomainOrIpAddress("*.example.com"));
        assertTrue(exception.getErrors().contains(DcvError.DOMAIN_INVALID_WILDCARD_NOT_ALLOWED));
    }

    static Stream<Arguments> provideValidateDomainOrIpAddress_invalid() {
        return Stream.of(
                // Missing input
                Arguments.of(null,              DcvError.DOMAIN_REQUIRED),
                Arguments.of("",               DcvError.DOMAIN_REQUIRED),
                // Invalid IPv4 (out of range) — IPAddress.isValid() returns false, falls through to domain validation
                Arguments.of("256.0.0.1",      DcvError.DOMAIN_INVALID_INCORRECT_NAME_PATTERN),
                // Invalid IPv6 — falls through to domain validation
                Arguments.of("2001::85a3::7334", DcvError.DOMAIN_INVALID_INCORRECT_NAME_PATTERN),
                // Invalid domain
                Arguments.of("example.invalid", DcvError.DOMAIN_INVALID_NOT_UNDER_PUBLIC_SUFFIX),
                // Private IPv4 — RFC 1918
                Arguments.of("10.0.0.1",        DcvError.IP_ADDRESS_RESERVED),
                Arguments.of("172.16.0.1",      DcvError.IP_ADDRESS_RESERVED),
                Arguments.of("192.168.1.1",     DcvError.IP_ADDRESS_RESERVED),
                // Loopback
                Arguments.of("127.0.0.1",       DcvError.IP_ADDRESS_RESERVED),
                // Link-local
                Arguments.of("169.254.1.1",     DcvError.IP_ADDRESS_RESERVED),
                // Multicast
                Arguments.of("224.0.0.1",       DcvError.IP_ADDRESS_RESERVED),
                // Reserved
                Arguments.of("198.51.100.1",    DcvError.IP_ADDRESS_RESERVED),
                Arguments.of("203.0.113.1",     DcvError.IP_ADDRESS_RESERVED),
                // IPv6 loopback
                Arguments.of("::1",             DcvError.IP_ADDRESS_RESERVED),
                // IPv6 link-local
                Arguments.of("fe80::1",         DcvError.IP_ADDRESS_RESERVED),
                // IPv6 ULA (fc00::/7)
                Arguments.of("fc00::1",         DcvError.IP_ADDRESS_RESERVED),
                // IPv6 documentation prefix 2001:db8::/32 (RFC 3849) — must be rejected like IPv4 TEST-NET
                Arguments.of("2001:db8::1",              DcvError.IP_ADDRESS_RESERVED),
                Arguments.of("2001:0db8:85a3:0000:0000:8a2e:0370:7334", DcvError.IP_ADDRESS_RESERVED),
                // IPv6 IETF Protocol Assignments 2001::/23 — Teredo, benchmarking, ORCHID
                Arguments.of("2001::1",          DcvError.IP_ADDRESS_RESERVED),  // Teredo 2001::/32
                Arguments.of("2001:2::1",        DcvError.IP_ADDRESS_RESERVED),  // benchmarking 2001:2::/48
                Arguments.of("2001:10::1",       DcvError.IP_ADDRESS_RESERVED),  // ORCHID 2001:10::/28
                Arguments.of("2001:20::1",       DcvError.IP_ADDRESS_RESERVED)   // ORCHID v2 2001:20::/28
        );
    }

    @ParameterizedTest
    @MethodSource("provideValidateDomainOrIpAddress_invalid")
    void validateDomainOrIpAddress_invalid(String value, DcvError expectedError) {
        InputException exception = assertThrows(InputException.class,
                () -> domainNameUtils.validateDomainOrIpAddress(value));
        assertTrue(exception.getErrors().contains(expectedError),
                "expected error: " + expectedError + ", got: " + exception.getErrors());
    }

    // -----------------------------------------------------------------------
    // validateDomainOrIpAddress — allowReservedIpAddresses bypass (test-only)
    // -----------------------------------------------------------------------

    static Stream<Arguments> provideReservedIpAddresses() {
        return Stream.of(
                Arguments.of("10.0.0.1"),
                Arguments.of("172.16.0.1"),
                Arguments.of("192.168.1.1"),
                Arguments.of("127.0.0.1"),
                Arguments.of("169.254.1.1"),
                Arguments.of("224.0.0.1"),
                Arguments.of("::1"),
                Arguments.of("fe80::1")
        );
    }

    @ParameterizedTest
    @MethodSource("provideReservedIpAddresses")
    void validateDomainOrIpAddress_allowReservedIpAddresses_bypassesReservedCheck(String reservedIp) {
        DcvConfiguration config = new DcvConfiguration.DcvConfigurationBuilder()
                .allowReservedIpAddresses(true)
                .build();
        DomainNameUtils utils = new DomainNameUtils(new DcvContext(config));
        assertDoesNotThrow(() -> utils.validateDomainOrIpAddress(reservedIp));
    }
}