package com.digicert.validation.config;

import com.digicert.validation.DcvConfiguration;
import com.digicert.validation.DcvManager;
import com.digicert.validation.mpic.MpicClientImpl;
import com.digicert.validation.psl.CustomPslOverrideSupplier;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Test-only Spring configuration that overrides the production {@link com.digicert.validation.ExampleDCVConfiguration}
 * DcvManager bean with one that has a {@code dnsLookupExecutor} configured.
 * <p>
 * This is used by integration tests that exercise the concurrent (true-race) DNS lookup
 * path in {@code RandomValueHandler} and {@code RequestTokenHandler}, end to end,
 * against the local Docker PowerDNS infrastructure.
 */
@TestConfiguration
public class ConcurrentDnsLookupDcvConfiguration {

    @Bean
    @Primary
    DcvManager concurrentDnsLookupDcvManager(CustomPslOverrideSupplier customPslOverrideSupplier,
                                              MpicClientImpl mpicClientImpl) {
        ExecutorService dnsLookupExecutor = Executors.newVirtualThreadPerTaskExecutor();

        DcvConfiguration dcvConfiguration = new DcvConfiguration.DcvConfigurationBuilder()
                .dnsServers(List.of("localhost:10000"))
                .allowedIssuerDomains(List.of("authority.example"))
                .pslOverrideSupplier(customPslOverrideSupplier)
                .mpicClientInterface(mpicClientImpl)
                .dnsLookupExecutor(dnsLookupExecutor)
                .build();

        return new DcvManager.Builder()
                .withDcvConfiguration(dcvConfiguration)
                .build();
    }
}
