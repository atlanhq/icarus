package com.instaclustr.icarus.rest.auth;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Optional;

/**
 * Where the REST API token comes from.
 *
 * <p>Token authentication is on only when a token file is configured, through the {@value #FILE_PROPERTY}
 * system property or the {@value #FILE_ENV} environment variable. With neither set, Icarus behaves as before.
 *
 * <p>The file is read on every call, so a rotated Kubernetes Secret takes effect without a restart.
 */
public final class ApiToken {

    public static final String FILE_PROPERTY = "icarus.api.token.file";
    public static final String FILE_ENV = "ICARUS_API_TOKEN_FILE";

    private ApiToken() {
    }

    /** The configured token file, or empty when token authentication is off. */
    public static Optional<Path> configuredFile() {
        String value = System.getProperty(FILE_PROPERTY);
        if (isBlank(value)) {
            value = System.getenv(FILE_ENV);
        }
        return isBlank(value) ? Optional.empty() : Optional.of(Paths.get(value.trim()));
    }

    /** The token in {@code file}, trimmed, or empty when the file is missing, unreadable or blank. */
    public static Optional<byte[]> read(final Path file) {
        try {
            final String token = new String(Files.readAllBytes(file), StandardCharsets.UTF_8).trim();
            return token.isEmpty() ? Optional.empty() : Optional.of(token.getBytes(StandardCharsets.UTF_8));
        } catch (final IOException | RuntimeException e) {
            return Optional.empty();
        }
    }

    private static boolean isBlank(final String value) {
        return value == null || value.trim().isEmpty();
    }
}
