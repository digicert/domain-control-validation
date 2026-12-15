package com.digicert.validation;

import com.digicert.validation.challenges.BasicRandomValueValidator;
import com.digicert.validation.challenges.RandomValueValidator;
import com.digicert.validation.challenges.RequestTokenValidator;
import com.digicert.validation.enums.LogEvents;
import com.digicert.validation.mpic.MpicClientInterface;
import com.digicert.validation.mpic.NoopMpicClientImpl;
import com.digicert.validation.psl.PslDataProvider;
import com.digicert.validation.random.BasicRandomValueGenerator;
import com.digicert.validation.random.RandomValueGenerator;
import com.digicert.validation.utils.DomainNameUtils;
import com.digicert.validation.utils.FilenameUtils;
import com.digicert.validation.utils.NoopPslOverrideSupplier;
import com.digicert.validation.utils.PslOverrideSupplier;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.Setter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.event.Level;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.stream.Collectors;

/**
 * Configuration class for Domain Control Validation (DCV).
 * <p>
 * This class contains the configuration settings necessary for performing Domain Control Validation (DCV).
 * These settings include parameters for DNS lookups, random value generation, and other aspects of the DCV process.
 */
@Setter(AccessLevel.PRIVATE)
@Getter
public class DcvConfiguration {

    /** The DNS timeout in milliseconds. */
    private int dnsTimeout = 2000;

    /** The number of times a DNS query will be retried before giving up. */
    private int dnsRetries = 3;

    /**
     * The list of DNS servers to use for DNS lookups. These are the IP Addresses that will be queried for DNS records.
     * <p>
     * Each server on the list can optionally include a port number, separated by a colon. For example, "10.1.2.3:53".
     * Each server beyond the first will only be queried if the previous server fails or does not return any records.
     */
    private List<String> dnsServers = List.of();

    /**
     * The prefix domain label to use with DNS Change validation.
     * <p>
     * The baseline requirements for the 3.2.2.4.7 DNS Change method allows for the domain to be "prefixed with a
     * Domain Label that begins with an underscore character."
     */
    private String dnsDomainLabel = "_dnsauth.";

    /**
     *issuer-domain-name values that are allowed for BR 3.2.2.4.22 persistent DNS TXT validation.
     * <p>
     * This setting is only required when the {@code PERSISTENT_VALUE} challenge type is used.
     * ACME dns-persist-01 specifies that this list must not contain more than 10 values.
     *
     */
    private Set<String> allowedIssuerDomains = Set.of();

    /**
     * The CA's {@code accountHashPrefix} values used when computing/matching hashed {@code accounturi} values for
     * the ACME {@code acme-dns-persist-01} persistent-value DNS challenge
     * ({@code AcmeValidator#validatePersistentDns}).
     * <p>
     * Per {@code draft-ietf-acme-dns-persist-02} Section 4.1, the hashed URI is formed by concatenating a prefix,
     * a hash-algorithm identifier, a "/" separator, and a base64url hash value: {@code <accountHashPrefix><hash-alg>/<base64url hash value>}.
     * Each prefix must be chosen such that appending the remaining components yields a valid URI
     * (for example, {@code https://ca.example/account-hash/}).
     * <p>
     * More than one prefix may be configured (e.g. during a prefix rotation, or when multiple directory
     * endpoints/brands advertise different prefixes): the library computes and checks a candidate hash for
     * every configured prefix, in addition to every supplied account-key thumbprint and both domain forms.
     * <p>
     * Only required when calling {@code AcmeValidator#validatePersistentDns}.
     */
    private Set<String> accountHashPrefixes = Set.of();

    /**
     * The validity period in days for random values generated during the DCV process.
     * <p>
     * The baseline requirements specify that random values cannot be valid after 30 days. For purposes of this
     * library, the default validity period is 29 days to safeguard against corner cases that could be encountered
     * when checking against the limit.
     */
    private int randomValueValidityPeriod = 29;

    /** The timeout in milliseconds for connecting to a server while performing file validation. */
    private int fileValidationConnectTimeout = 2000;

    /** The timeout in milliseconds for reading data from a server while performing file validation. */
    private int fileValidationReadTimeout = 5000;

    /** The maximum length of the body for file validation responses. */
    private int fileValidationMaxBodyLength = 5000;

    /** The socket timeout in milliseconds for connecting to a server while performing file validation. */
    private int fileValidationSocketTimeout = 2000;

    /** The maximum number of redirects allowed while performing file validation. */
    private int fileValidationMaxRedirects = 5;

    /**
     * This flag indicates that the library will try both HTTP and HTTPS
     * when performing file validation requests.
     */
    private Boolean fileValidationCheckHttps = true;

    /**
     * This flag indicates that the library will try HTTPS first
     * when performing file validation requests.
     */
    private Boolean fileValidationCheckHttpsFirst = true;

    /**
     * The default file validation filename.
     * <p>
     * This value represents the default file name used for "Agreed-Upon Change to Website v2" validation.
     */
    private String fileValidationFilename = "fileauth.txt";

    /** The user agent to be used for file validation requests. */
    private String fileValidationUserAgent = "DCV-Library/1.0";

    /**
     * The random value validator used to determine if a given response contains the random value.
     * <p>
     * The default implementation does a simple check for the random value being contained anywhere in
     * the response. It can be overridden if desired (for example, if all random values should contain
     * a CA-specific prefix).
     */
    private RandomValueValidator randomValueValidator = new BasicRandomValueValidator();

    /**
     * The request token validator used to determine if a given response contains a valid request token.
     * <p>
     * The default implementation handles DigiCert's request token format, which is a timestamp followed by
     * a hash of the CSR using the hashing key as the key for the hash and the timestamp as a salt.
     * It can be overridden to handle a different request token format.
     * <p>
     * The default implementation has the side effect of adding a BouncyCastleProvider as a security provider, so
     * this validator is lazily loaded by the {@link DcvContext} to avoid adding the provider if it is not needed.
     */
    private RequestTokenValidator requestTokenValidator;

    /** The generator used to create random values for use in the DCV process. */
    private RandomValueGenerator randomValueGenerator = new BasicRandomValueGenerator();

    /**
     * The PSL override supplier.
     * <p>
     * This supplier provides Public Suffix List (PSL) overrides for handling special cases in domain validation.
     * <p>
     * This allows for supporting cases described in the BRs such as Wildcard Domain Validation (BR 3.2.2.6).
     * These are cases where the default PSL data may not be sufficient for accurate domain validation (such as when
     * governments that own a public suffix want to obtain a certificate at the level of the suffix).
     */
    private PslOverrideSupplier pslOverrideSupplier = new NoopPslOverrideSupplier();

    /**
     * The MPIC client implementation used for DCV.
     * <p>
     * This is the client that will be used to communicate with the MPIC service for DCV purposes.
     * If not set, the library will be unable to perform MPIC-related validations.
     *
     * <p>
     * The default implementation is a no-op and will throw an exception
     * if any MPIC-related validation is attempted.
     */
    private MpicClientInterface mpicClientImplementation = new NoopMpicClientImpl();

    /**
     * The log level for DCV errors.
     * <p>
     * Some implementations expect to retry the validation asynchronously until it succeeds.
     * This means that some errors are actually expected and not considered true errors.
     * <p>
     * This logging configuration allows for these errors to be logged at a lower level.
     */
    private Level logLevelForDcvErrors = Level.WARN;

    /**
     * Flag to allow reserved/private IP addresses to pass validation without being rejected.
     * <p>
     * By default, validation rejects private (RFC 1918) and reserved IP addresses with
     * {@link com.digicert.validation.enums.DcvError#IP_ADDRESS_RESERVED}. When this flag is
     * {@code true}, that check is skipped and reserved IPs are treated as valid.
     * <p>
     * <strong>WARNING: This flag must never be set to {@code true} in production environments.</strong>
     * It exists solely to support non-production test environments where validation targets
     * (e.g., local Docker containers) use private IP address space.
     * <p>
     * The bypass takes effect inside
     * {@link com.digicert.validation.utils.DomainNameUtils#validateDomainOrIpAddress(String)}:
     * when {@code true}, {@code DomainNameUtils.isPrivateOrReservedIpAddress} returns {@code false}
     * even for reserved IPs, allowing them through validation instead of raising
     * {@link com.digicert.validation.enums.DcvError#IP_ADDRESS_RESERVED}.
     */
    private boolean allowReservedIpAddresses = false;

    /**
     * Optional executor used to run independent DNS lookups concurrently.
     * <p>
     * When {@code null} (the default), DNS validation falls back to its original sequential
     * behavior. When set, supported methods race their candidate lookups on this executor instead
     * and use the result of whichever completes first; the caller retains ownership of the
     * executor's lifecycle and this library never shuts it down.
     * <p>
     * This library imposes no additional timeout on lookups submitted here; it relies on the
     * configured {@link com.digicert.validation.mpic.MpicClientInterface}/downstream MPIC service
     * to bound each lookup's latency. A virtual-thread-per-task executor is a reasonable choice,
     * since these lookups are I/O-bound.
     * <p>
     * <strong>The executor must run or visibly reject (throw {@code RejectedExecutionException} for)
     * every task submitted to it.</strong> A silently dropped lookup blocks the validation call
     * indefinitely. In particular, do not forcibly shut it down (e.g. {@code shutdownNow()}) while
     * validations are outstanding (prefer a graceful {@code shutdown()}), and do not use a bounded
     * {@code ThreadPoolExecutor} with {@code DiscardPolicy} or {@code DiscardOldestPolicy}. The default
     * {@code AbortPolicy} is safe: a rejection falls back to sequential lookups.
     */
    private ExecutorService dnsLookupExecutor = null;

    /**
     * Optional executor used to run independent file validation URL lookups concurrently.
     * <p>
     * When {@code null} (the default), file validation falls back to its original sequential
     * behavior. When set, supported methods race their candidate lookups on this executor instead
     * and use the result of whichever completes first; the caller retains ownership of the
     * executor's lifecycle and this library never shuts it down.
     * <p>
     * This library imposes no additional timeout on lookups submitted here; it relies on the
     * configured {@link com.digicert.validation.mpic.MpicClientInterface}/downstream MPIC service
     * to bound each lookup's latency. A virtual-thread-per-task executor is a reasonable choice,
     * since these lookups are I/O-bound.
     * <p>
     * See {@link com.digicert.validation.utils.FutureUtils#race} for the caller contract on not
     * forcibly shutting this executor down while validations are outstanding on it.
     */
    private ExecutorService fileLookupExecutor = null;

    /** Private constructor to prevent instantiation. */
    private DcvConfiguration() {
        // Private constructor to prevent instantiation
    }

    /** Builder class for Domain Control Validation (DCV) configuration. */
    public static class DcvConfigurationBuilder {

        private static final Logger log = LoggerFactory.getLogger(DcvConfigurationBuilder.class);

        /** The DcvConfiguration instance to be built. */
        private final DcvConfiguration dcvConfiguration = new DcvConfiguration();

        /** Constructs a new DcvConfigurationBuilder. */
        public DcvConfigurationBuilder() {
            // Default constructor
        }

        /**
         * Set the DNS timeout (in milliseconds). Note that this is the timeout for each individual DNS query,
         * so the total time spent on DNS queries could be significantly longer due to retries and redirects.
         *
         * @param dnsTimeout the DNS timeout in milliseconds
         * @return the builder instance
         * @throws IllegalArgumentException if dnsTimeout is negative
         */
        public DcvConfigurationBuilder dnsTimeout(int dnsTimeout) {
            if (dnsTimeout < 0) {
                throw new IllegalArgumentException("dnsTimeout cannot be negative");
            }
            dcvConfiguration.setDnsTimeout(dnsTimeout);
            return this;
        }

        /**
         * Set the number of times to retry a DNS query before giving up.
         *
         * @param dnsRetries the number of DNS retries
         * @return the builder instance
         * @throws IllegalArgumentException if dnsRetries is negative
         */
        public DcvConfigurationBuilder dnsRetries(int dnsRetries) {
            if (dnsRetries < 0) {
                throw new IllegalArgumentException("dnsRetries cannot be negative");
            }
            dcvConfiguration.setDnsRetries(dnsRetries);
            return this;
        }

        /**
         * Set the list of DNS servers to use for DNS lookups. These are the IP Addresses that will be queried for DNS records.
         * <p>
         * Each server on the list can optionally include a port number, separated by a colon. For example, "10.1.2.3:53".
         * Each server beyond the first will only be queried if the previous server fails or does not return any records.
         *
         * @param dnsServers The list of DNS servers to use.
         * @return The builder instance.
         * @throws IllegalArgumentException if the dnsServers list is null or empty.
         */
        public DcvConfigurationBuilder dnsServers(List<String> dnsServers) {
            if (dnsServers == null || dnsServers.isEmpty()) {
                throw new IllegalArgumentException("dnsServers cannot be empty");
            }
            dcvConfiguration.setDnsServers(dnsServers);
            return this;
        }

        /**
         * Set the prefix domain label to use with DNS Change validation.
         * <p>
         * The baseline requirements for the 3.2.2.4.7 DNS Change method allows for the domain to be "prefixed with a
         * Domain Label that begins with an underscore character." With the default value of "_dnsauth.", the library
         * would look for DNS records at "example.com" and "_dnsauth.example.com".
         *
         * @param dnsDomainLabel the DNS domain label
         * @return the builder instance
         * @throws IllegalArgumentException if dnsDomainLabel is null, empty, or does not start with an underscore
         */
        public DcvConfigurationBuilder dnsDomainLabel(String dnsDomainLabel) {
            if (dnsDomainLabel == null || dnsDomainLabel.isEmpty()) {
                throw new IllegalArgumentException("dnsDomainLabel cannot be null or empty");
            }
            if (!dnsDomainLabel.startsWith("_")) {
                throw new IllegalArgumentException("dnsDomainLabel must start with an underscore");
            }
            if (!dnsDomainLabel.endsWith(".")) {
                dnsDomainLabel = dnsDomainLabel + ".";
            }
            if (!DomainNameUtils.isValidDomainLabel(dnsDomainLabel.substring(1, dnsDomainLabel.length() - 1))) {
                throw new IllegalArgumentException("dnsDomainLabel is not a valid domain label");
            }

            dcvConfiguration.setDnsDomainLabel(dnsDomainLabel);
            return this;
        }

        /**
         * Set the allowed issuer domains for persistent DNS TXT validation (BR 3.2.2.4.22).
         * <p>
         * This value is required when validating {@code ChallengeType.PERSISTENT_VALUE} requests or when
         * calling {@code AcmeValidator#validatePersistentDns}. It is not required otherwise.
         *
         * @param allowedIssuerDomains list of issuer domains allowed for persistent DNS validation
         * @return the builder instance
         * @throws IllegalArgumentException if the list contains null/blank entries or contains more than 10 values
         */
        public DcvConfigurationBuilder allowedIssuerDomains(List<String> allowedIssuerDomains) {
            if (allowedIssuerDomains == null) {
                throw new IllegalArgumentException("allowedIssuerDomains cannot be null");
            }

            if (allowedIssuerDomains.isEmpty()) {
                throw new IllegalArgumentException("allowedIssuerDomains cannot be empty");
            }
            if (allowedIssuerDomains.size() > 10) {
                throw new IllegalArgumentException("allowedIssuerDomains cannot contain more than 10 values");
            }

            Set<String> normalizedAllowedIssuerDomains = allowedIssuerDomains.stream()
                    .map(this::validateAndNormalizeIssuerDomain)
                                                                 .collect(Collectors.toSet());

            dcvConfiguration.setAllowedIssuerDomains(normalizedAllowedIssuerDomains);
            return this;
        }

        /**
         * Set the CA's {@code accountHashPrefix} values used for ACME persistent DNS TXT validation
         * (see {@link DcvConfiguration#accountHashPrefixes}). Accepts one or more prefixes; the library
         * will try every configured prefix (combined with every supplied thumbprint and domain form) when
         * matching a record.
         *
         * @param accountHashPrefixes list of one or more account-hash URI prefixes
         * @return the builder instance
         * @throws IllegalArgumentException if the list is null, empty, or contains null/blank entries
         */
        public DcvConfigurationBuilder accountHashPrefixes(List<String> accountHashPrefixes) {
            if (accountHashPrefixes == null) {
                throw new IllegalArgumentException("accountHashPrefixes cannot be null");
            }
            if (accountHashPrefixes.isEmpty()) {
                throw new IllegalArgumentException("accountHashPrefixes cannot be empty");
            }
            Set<String> validatedPrefixes = accountHashPrefixes.stream()
                    .map(this::validateAccountHashPrefix)
                    .collect(Collectors.toSet());
            dcvConfiguration.setAccountHashPrefixes(validatedPrefixes);
            return this;
        }

        private String validateAccountHashPrefix(String accountHashPrefix) {
            if (accountHashPrefix == null || accountHashPrefix.isBlank()) {
                throw new IllegalArgumentException("accountHashPrefixes cannot contain null or blank values");
            }
            return accountHashPrefix;
        }

        private String validateAndNormalizeIssuerDomain(String issuerDomain) {
            if (issuerDomain == null || issuerDomain.isBlank()) {
                throw new IllegalArgumentException("allowedIssuerDomains cannot contain null or blank values");
            }
            return removeTrailingDot(issuerDomain);
        }

        private static String removeTrailingDot(String domain) {
            if (domain == null) {
                return null;
            }

            String normalized = domain.trim().toLowerCase(Locale.ROOT);
            if (normalized.endsWith(".")) {
                return normalized.substring(0, normalized.length() - 1);
            }
            return normalized;
        }

        /**
         * Set the timeout in milliseconds for connecting to a server while performing file validation.
         * <p>
         * Default value is 2000 milliseconds.
         *
         * @param fileValidationConnectTimeout the file validation connect timeout in milliseconds
         * @return the builder instance
         * @throws IllegalArgumentException if fileValidationConnectTimeout is negative
         */
        public DcvConfigurationBuilder fileValidationConnectTimeout(int fileValidationConnectTimeout) {
            if (fileValidationConnectTimeout < 0) {
                throw new IllegalArgumentException("fileValidationConnectTimeout cannot be negative");
            }
            dcvConfiguration.setFileValidationConnectTimeout(fileValidationConnectTimeout);
            return this;
        }

        /**
         * Set the timeout in milliseconds for reading data from a server while performing file validation.
         * <p>
         * Default value is 5000 milliseconds.
         *
         * @param fileValidationReadTimeout the file validation read timeout in milliseconds
         * @return the builder instance
         * @throws IllegalArgumentException if fileValidationReadTimeout is negative
         */
        public DcvConfigurationBuilder fileValidationReadTimeout(int fileValidationReadTimeout) {
            if (fileValidationReadTimeout < 0) {
                throw new IllegalArgumentException("fileValidationReadTimeout cannot be negative");
            }
            dcvConfiguration.setFileValidationReadTimeout(fileValidationReadTimeout);
            return this;
        }

        /**
         * Set the maximum length of the body for file validation responses.
         * <p>
         * Default value is 5000 bytes.
         *
         * @param fileValidationMaxBodyLength the file validation max body length
         * @return the builder instance
         * @throws IllegalArgumentException if fileValidationMaxBodyLength is not greater than 0
         */
        public DcvConfigurationBuilder fileValidationMaxBodyLength(int fileValidationMaxBodyLength) {
            if (fileValidationMaxBodyLength <= 0) {
                throw new IllegalArgumentException("fileValidationMaxBodyLength must be greater than 0");
            }
            dcvConfiguration.setFileValidationMaxBodyLength(fileValidationMaxBodyLength);
            return this;
        }

        /**
         * Set the socket timeout in milliseconds for connecting to a server while performing file validation.
         * <p>
         * Default value is 2000 milliseconds.
         *
         * @param fileValidationSocketTimeout the file validation socket timeout in milliseconds
         * @return the builder instance
         * @throws IllegalArgumentException if fileValidationSocketTimeout is negative
         */
        public DcvConfigurationBuilder fileValidationSocketTimeout(int fileValidationSocketTimeout) {
            if (fileValidationSocketTimeout < 0) {
                throw new IllegalArgumentException("fileValidationSocketTimeout cannot be negative");
            }
            dcvConfiguration.setFileValidationSocketTimeout(fileValidationSocketTimeout);
            return this;
        }

        /**
         * Set the maximum number of redirects allowed while performing file validation.
         * <p>
         * Default value is 5.
         *
         * @param fileValidationMaxRedirects the file validation max redirects
         * @return the builder instance
         * @throws IllegalArgumentException if fileValidationMaxRedirects is negative
         */
        public DcvConfigurationBuilder fileValidationMaxRedirects(int fileValidationMaxRedirects) {
            if (fileValidationMaxRedirects < 0) {
                throw new IllegalArgumentException("fileValidationMaxRedirects cannot be negative");
            }
            dcvConfiguration.setFileValidationMaxRedirects(fileValidationMaxRedirects);
            return this;
        }

        /**
         * Set the flag to indicate that the library will try both HTTP and HTTPS when performing file validation requests.
         * <p>
         * The Default value is true.
         *
         * @param fileValidationCheckHttps indicates if the file validation check should also use HTTPS
         * @return the builder instance
         */
        public DcvConfigurationBuilder fileValidationCheckHttps(Boolean fileValidationCheckHttps) {
            dcvConfiguration.setFileValidationCheckHttps(fileValidationCheckHttps);
            return this;
        }

        /**
         * Set the flag to indicate that the library will try HTTPS first when performing file validation requests.
         * <p>
         * The Default value is true.
         *
         * @param fileValidationCheckHttpsFirst indicates if the file validation check should use HTTPS first
         * @return the builder instance
         */
        public DcvConfigurationBuilder fileValidationCheckHttpsFirst(Boolean fileValidationCheckHttpsFirst) {
            dcvConfiguration.setFileValidationCheckHttpsFirst(fileValidationCheckHttpsFirst);
            return this;
        }

        /**
         * Set the default file name to use for "Agreed-Upon Change to Website v2".
         * <p>
         * This method allows the user to specify a custom default file name for the "Agreed-Upon Change to Website v2"
         * validation method. If validation requests do not specify a file name, this is the file name that will be
         * used.
         *
         * @param fileValidationFileName the file validation file name
         * @return the builder instance
         * @throws IllegalArgumentException if fileValidationFileName is null, empty, contains invalid characters, or exceeds the maximum length
         */
        public DcvConfigurationBuilder fileValidationFileName(String fileValidationFileName) throws IllegalArgumentException {
            FilenameUtils.validateFilename(fileValidationFileName);
            dcvConfiguration.setFileValidationFilename(fileValidationFileName);
            return this;
        }

        /**
         * Set the user agent to be used for file validation requests.
         * <p>
         * The user agent header of a request identifies the type of client making the request. Servers can be
         * configured to reject requests from certain user agents, so customers can be instructed to make sure that
         * requests from this user agent are not blocked.
         * <p>
         * Default value is "DCV-Library/1.0".
         *
         * @param fileValidationUserAgent the file validation user agent
         * @return the builder instance
         * @throws IllegalArgumentException if fileValidationUserAgent is null or empty
         */
        public DcvConfigurationBuilder fileValidationUserAgent(String fileValidationUserAgent) {
            if (fileValidationUserAgent == null || fileValidationUserAgent.isEmpty()) {
                throw new IllegalArgumentException("fileValidationUserAgent cannot be null or empty");
            }
            dcvConfiguration.setFileValidationUserAgent(fileValidationUserAgent);
            return this;
        }

        /**
         * Set the validity period in days for random values generated during the DCV process.
         * <p>
         * The baseline requirements specify that random value cannot be valid after 30 days (starting from the
         * creation of the random value). The default validity period is 29 days to safeguard against corner cases
         * that could be encountered when checking against the limit.
         *
         * @param randomValueValidityPeriod the random value validity period in days
         * @return the builder instance
         * @throws IllegalArgumentException if randomValueValidityPeriod is less than or equal to 0 or greater than 30
         */
        public DcvConfigurationBuilder randomValueValidityPeriod(int randomValueValidityPeriod) {
            if (randomValueValidityPeriod <= 0) {
                throw new IllegalArgumentException("randomValueValidityPeriod must be greater than 0");
            } else if (randomValueValidityPeriod > 30) {
                throw new IllegalArgumentException("Random values cannot be used after 30 days");
            }
            dcvConfiguration.setRandomValueValidityPeriod(randomValueValidityPeriod);
            return this;
        }

        /**
         * Configure the library to use a custom random value validator.
         * <p>
         * The random value validator is used to determine if a given response contains the random value. The default
         * implementation does a simple check for the random value being contained anywhere in the response. A custom
         * validator can be used to ensure random values meet other desired criteria.
         *
         * @param randomValueValidator the custom random value validator
         * @return the builder instance
         * @throws IllegalArgumentException if randomValueValidator is null
         */
        public DcvConfigurationBuilder randomValueValidator(RandomValueValidator randomValueValidator) {
            if (randomValueValidator == null) {
                throw new IllegalArgumentException("randomValueValidator cannot be null");
            }
            dcvConfiguration.setRandomValueValidator(randomValueValidator);
            return this;
        }

        /**
         * Configure the library to use a custom request token validator.
         * <p>
         * The request token validator is used to determine if a given response contains a valid request token. The
         * default implementation handles DigiCert's request token format, which is a timestamp followed by a hash of
         * the CSR using the hashing key as the key for the hash and the timestamp as a salt.
         *
         * @param requestTokenValidator the custom request token validator
         * @return the builder instance
         * @throws IllegalArgumentException if requestTokenValidator is null
         */
        public DcvConfigurationBuilder requestTokenValidator(RequestTokenValidator requestTokenValidator) {
            if (requestTokenValidator == null) {
                throw new IllegalArgumentException("requestTokenValidator cannot be null");
            }
            dcvConfiguration.setRequestTokenValidator(requestTokenValidator);
            return this;
        }

        /**
         * Configure the library to use a custom random value generator.
         * <p>
         * The baseline requirements specify that random values must have at least 112 bits of entropy.
         *
         * @param randomValueGenerator the custom random value generator
         * @return the builder instance
         * @throws IllegalArgumentException if randomValueGenerator is null
         */
        public DcvConfigurationBuilder randomValueGenerator(RandomValueGenerator randomValueGenerator) {
            if (randomValueGenerator == null) {
                throw new IllegalArgumentException("randomValueGenerator cannot be null");
            }
            dcvConfiguration.setRandomValueGenerator(randomValueGenerator);
            return this;
        }

        /**
         * Configure the library to use a custom PSL override supplier.
         * <p>
         * The supplier provides Public Suffix List (PSL) overrides for handling special cases in domain validation.
         * There are cases where the default PSL data may not be sufficient for accurate domain validation (such as
         * when governments that own a public suffix want to obtain a certificate at the level of the suffix).
         *
         * @param pslOverrideSupplier the custom PSL override supplier
         * @return the builder instance
         * @throws IllegalArgumentException if pslOverrideSupplier is null
         */
        public DcvConfigurationBuilder pslOverrideSupplier(PslOverrideSupplier pslOverrideSupplier) {
            if (pslOverrideSupplier == null) {
                throw new IllegalArgumentException("pslOverrideSupplier cannot be null");
            }
            dcvConfiguration.setPslOverrideSupplier(pslOverrideSupplier);
            return this;
        }

        /**
         * Configure the library to use a custom MPIC client implementation.
         * <p>
         * The MPIC client is used for DCV purposes. If not set, the library will be unable to perform MPIC-related validations.
         *
         * @param mpicClientInterface the custom MPIC client implementation
         * @return the builder instance
         * @throws IllegalArgumentException if mpicClientInterface is null
         */
        public DcvConfigurationBuilder mpicClientInterface(MpicClientInterface mpicClientInterface) {
            if (mpicClientInterface == null) {
                throw new IllegalArgumentException("mpicClientInterface cannot be null");
            }
            dcvConfiguration.setMpicClientImplementation(mpicClientInterface);
            return this;
        }

        /**
         * Configure the library to use a specific log level for DCV errors.
         *
         * @param logLevelForDcvErrors the log level for DCV errors
         * @return the builder instance
         */
        public DcvConfigurationBuilder logLevelForDcvErrors(Level logLevelForDcvErrors) {
            dcvConfiguration.setLogLevelForDcvErrors(logLevelForDcvErrors);
            return this;
        }

        /**
         * Allow reserved and private IP addresses to bypass the reserved IP check during validation.
         * <p>
         * <strong>WARNING: This method is intended for use in non-production test environments only.</strong>
         * Enabling this in production would allow validation against private/reserved IP space, which
         * violates CA/Browser Forum Baseline Requirements.
         * <p>
         * Use this only in acceptance or integration test configurations where validation targets
         * reside on private IP addresses (e.g., local Docker infrastructure).
         *
         * <p><strong>Note:</strong> This method exists solely for test environment support. Do not call it in production code.
         * @param allowReservedIpAddresses {@code true} to skip the reserved IP check; {@code false} (default) to enforce it
         * @return the builder instance
         */
        public DcvConfigurationBuilder allowReservedIpAddresses(boolean allowReservedIpAddresses) {
            dcvConfiguration.setAllowReservedIpAddresses(allowReservedIpAddresses);
            return this;
        }

        /**
         * Configure the library to run independent DNS lookups concurrently using the given executor.
         * <p>
         * If this is never called (or called with {@code null}, which is rejected), DNS validation
         * falls back to its original, fully sequential lookup behavior, unchanged. When configured,
         * supported methods race their candidate lookups on this executor instead and use the result
         * of whichever completes first.
         * <p>
         * No additional timeout is imposed on lookups submitted to this executor; the configured MPIC
         * client implementation (and downstream MPIC service) are relied upon to bound the latency of
         * each individual lookup.
         * <p>
         * The caller retains ownership of the executor's lifecycle; this library never shuts it down.
         *
         * @param dnsLookupExecutor the executor to use for concurrent DNS lookups
         * @return the builder instance
         * @throws IllegalArgumentException if dnsLookupExecutor is null
         */
        public DcvConfigurationBuilder dnsLookupExecutor(ExecutorService dnsLookupExecutor) {
            if (dnsLookupExecutor == null) {
                throw new IllegalArgumentException("dnsLookupExecutor cannot be null");
            }
            dcvConfiguration.setDnsLookupExecutor(dnsLookupExecutor);
            return this;
        }

        /**
         * Configure the library to run independent file validation URL lookups concurrently using the
         * given executor.
         * <p>
         * If this is never called (or called with {@code null}, which is rejected), file validation
         * falls back to its original, fully sequential lookup behavior, unchanged. When configured,
         * supported methods race their candidate lookups on this executor instead and use the result
         * of whichever completes first.
         * <p>
         * No additional timeout is imposed on lookups submitted to this executor; the configured MPIC
         * client implementation (and downstream MPIC service) are relied upon to bound the latency of
         * each individual lookup.
         * <p>
         * The caller retains ownership of the executor's lifecycle; this library never shuts it down.
         *
         * @param fileLookupExecutor the executor to use for concurrent file validation URL lookups
         * @return the builder instance
         * @throws IllegalArgumentException if fileLookupExecutor is null
         */
        public DcvConfigurationBuilder fileLookupExecutor(ExecutorService fileLookupExecutor) {
            if (fileLookupExecutor == null) {
                throw new IllegalArgumentException("fileLookupExecutor cannot be null");
            }
            dcvConfiguration.setFileLookupExecutor(fileLookupExecutor);
            return this;
        }

        /**
         * Build the DcvConfiguration instance.
         * <p>
         * This method constructs a `DcvConfiguration` instance using the parameters set in the builder and ensures
         * that the PslDataProvider has had data loaded.
         *
         * @return the DcvConfiguration instance
         */
        public DcvConfiguration build() {
            PslDataProvider.getInstance().loadDefaultData();
            if (dcvConfiguration.isAllowReservedIpAddresses()) {
                log.error("event_id={} message=\"allowReservedIpAddresses=true is BR-prohibited in production; " +
                        "enable only in non-production test environments\"",
                        LogEvents.RESERVED_IP_CHECK_BYPASSED);
            }
            return dcvConfiguration;
        }
    }
}
