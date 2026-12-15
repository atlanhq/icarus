package com.instaclustr.icarus.rest.auth;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Optional;

import jakarta.annotation.Priority;
import jakarta.ws.rs.HttpMethod;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.PreMatching;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Requires {@code Authorization: Bearer <token>} on every REST request once a token file is configured
 * (see {@link ApiToken}). Without one, every request passes, as before.
 *
 * <p>{@code GET /version} stays open: kubelet probes call it from the node without credentials, and it returns
 * only the Icarus version.
 *
 * <p>Fails closed: if the token file is configured but missing, unreadable or empty, every other request is
 * rejected.
 *
 * <p>Registered by the {@code com.instaclustr} package scan in sidecar-common's {@code JerseyHttpServerModule}.
 * {@link PreMatching} makes it run for every path, including unknown ones.
 */
@Provider
@PreMatching
@Priority(Priorities.AUTHENTICATION)
public class ApiTokenFilter implements ContainerRequestFilter {

    private static final Logger logger = LoggerFactory.getLogger(ApiTokenFilter.class);

    static final String BEARER = "Bearer ";
    private static final String UNAUTHENTICATED_PATH = "version";

    public ApiTokenFilter() {
        final Optional<Path> file = ApiToken.configuredFile();
        if (file.isPresent()) {
            logger.info("REST API token authentication is on, token file {}", file.get());
        } else {
            logger.info("REST API token authentication is off: neither {} nor -D{} is set",
                        ApiToken.FILE_ENV, ApiToken.FILE_PROPERTY);
        }
    }

    @Override
    public void filter(final ContainerRequestContext request) {
        final Optional<Path> file = ApiToken.configuredFile();
        if (!file.isPresent()) {
            return;
        }

        final String path = normalise(request.getUriInfo().getPath());
        if (HttpMethod.GET.equals(request.getMethod()) && UNAUTHENTICATED_PATH.equals(path)) {
            return;
        }

        final Optional<byte[]> expected = ApiToken.read(file.get());
        if (!expected.isPresent()) {
            logger.error("Rejecting {} /{}: token file {} is missing, unreadable or empty",
                         request.getMethod(), path, file.get());
            request.abortWith(unauthorized());
            return;
        }

        if (!matches(request.getHeaderString(HttpHeaders.AUTHORIZATION), expected.get())) {
            logger.warn("Rejecting {} /{}: missing or wrong API token", request.getMethod(), path);
            request.abortWith(unauthorized());
        }
    }

    static boolean matches(final String authorization, final byte[] expected) {
        if (authorization == null || !authorization.regionMatches(true, 0, BEARER, 0, BEARER.length())) {
            return false;
        }
        final byte[] presented = authorization.substring(BEARER.length()).trim().getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(expected, presented);
    }

    private static String normalise(final String path) {
        String p = path == null ? "" : path;
        while (p.startsWith("/")) {
            p = p.substring(1);
        }
        while (p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        return p;
    }

    private static Response unauthorized() {
        return Response.status(Response.Status.UNAUTHORIZED)
                       .header(HttpHeaders.WWW_AUTHENTICATE, "Bearer")
                       .type(MediaType.TEXT_PLAIN_TYPE)
                       .entity("Unauthorized")
                       .build();
    }
}
