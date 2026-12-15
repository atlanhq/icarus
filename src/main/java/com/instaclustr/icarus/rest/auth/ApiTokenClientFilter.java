package com.instaclustr.icarus.rest.auth;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Optional;

import jakarta.ws.rs.client.ClientRequestContext;
import jakarta.ws.rs.client.ClientRequestFilter;
import jakarta.ws.rs.core.HttpHeaders;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Adds this node's API token to requests {@code IcarusClient} sends, such as a coordinator forwarding a
 * cluster-wide backup or restore to the other nodes. Every node in a cluster reads the same Secret, so the
 * token matches. Does nothing when token authentication is off.
 *
 * <p>Not annotated with {@code @Provider}: the server's package scan must not pick up a client filter.
 */
public class ApiTokenClientFilter implements ClientRequestFilter {

    private static final Logger logger = LoggerFactory.getLogger(ApiTokenClientFilter.class);

    @Override
    public void filter(final ClientRequestContext request) {
        final Optional<Path> file = ApiToken.configuredFile();
        if (!file.isPresent()) {
            return;
        }
        final Optional<byte[]> token = ApiToken.read(file.get());
        if (token.isPresent()) {
            request.getHeaders().putSingle(HttpHeaders.AUTHORIZATION,
                                           ApiTokenFilter.BEARER + new String(token.get(), StandardCharsets.UTF_8));
        } else {
            logger.warn("Sending {} {} without an API token: token file {} is missing, unreadable or empty",
                        request.getMethod(), request.getUri(), file.get());
        }
    }
}
