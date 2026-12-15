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
 * DcvManager bean with one that has a {@code fileLookupExecutor} configured.
 * <p>
 * This is used by integration tests that exercise the concurrent (await-leader/cancel-follower)
 * file validation URL lookup path in {@code FileValidationHandler} (via {@code MpicFileService}),
 * end to end, against the local Docker HTTP file-serving infrastructure.
 */
@TestConfiguration
public class ConcurrentFileLookupDcvConfiguration {

    @Bean
    @Primary
    DcvManager concurrentFileLookupDcvManager(CustomPslOverrideSupplier customPslOverrideSupplier,
                                               MpicClientImpl mpicClientImpl) {
        ExecutorService fileLookupExecutor = Executors.newVirtualThreadPerTaskExecutor();

        DcvConfiguration dcvConfiguration = new DcvConfiguration.DcvConfigurationBuilder()
                .dnsServers(List.of("localhost:10000"))
                .allowedIssuerDomains(List.of("authority.example"))
                .pslOverrideSupplier(customPslOverrideSupplier)
                .mpicClientInterface(mpicClientImpl)
                .fileLookupExecutor(fileLookupExecutor)
                .build();

        return new DcvManager.Builder()
                .withDcvConfiguration(dcvConfiguration)
                .build();
    }
}
