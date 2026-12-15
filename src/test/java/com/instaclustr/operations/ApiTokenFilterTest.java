package com.instaclustr.operations;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNotEquals;
import static org.testng.Assert.assertNotNull;

import java.io.IOException;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import com.instaclustr.icarus.rest.auth.ApiToken;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.Test;

/**
 * The REST API token check, against the real Jersey server that {@link AbstractIcarusTest} starts with JMX
 * mocked out. The filter is found by the same package scan production uses.
 *
 * <p>This harness cannot build {@code VersionResource} (no {@code Version} binding), so {@code GET /version}
 * answers 500 here; for that path the test only checks the filter let it through (not 401).
 */
public class ApiTokenFilterTest extends AbstractIcarusTest {

    private static final String TOKEN = "test-token-not-a-secret";

    private Path tokenFile;

    @AfterMethod(alwaysRun = true)
    public void clearToken() throws IOException {
        System.clearProperty(ApiToken.FILE_PROPERTY);
        if (tokenFile != null) {
            Files.deleteIfExists(tokenFile);
            tokenFile = null;
        }
    }

    @Test
    public void tokenOffLeavesEveryRequestOpen() throws Exception {
        start();
        assertEquals(get("operations", null), 200);
        assertEquals(post("operations", "{\"type\":\"failing\"}", null), 201);
    }

    @Test
    public void tokenOnRequiresTheTokenExceptForGetVersion() throws Exception {
        configureToken(TOKEN);
        start();

        // kubelet probes: open
        assertNotEquals(get("version", null), 401);

        // everything else needs the token
        assertEquals(get("version/sidecar", null), 401);
        assertEquals(get("operations", null), 401);
        assertEquals(get("status", null), 401);
        assertEquals(get("does-not-exist", null), 401);
        assertEquals(post("operations", "{\"type\":\"failing\"}", null), 401);
        assertEquals(get("operations", "Bearer wrong-token"), 401);
        assertEquals(get("operations", TOKEN), 401);                      // no scheme
        assertEquals(get("operations", "Basic " + TOKEN), 401);           // wrong scheme

        assertEquals(get("operations", "Bearer " + TOKEN), 200);
        assertEquals(get("operations", "bearer " + TOKEN), 200);          // scheme is case-insensitive
        assertEquals(post("operations", "{\"type\":\"failing\"}", "Bearer " + TOKEN), 201);
    }

    @Test
    public void icarusClientSendsTheToken() throws Exception {
        configureToken(TOKEN);
        start();
        // getOperations() swallows errors and returns null, so a 401 shows up as null here
        assertNotNull(icarusClient.getOperations());
        // the submission path a coordinator uses to forward cluster-wide requests
        assertEquals(icarusClient.performOperationSubmission(new FailingOperationRequest()).response.getStatus(), 201);
    }

    @Test
    public void rotatedTokenTakesEffectWithoutRestart() throws Exception {
        configureToken(TOKEN);
        start();
        assertEquals(get("operations", "Bearer " + TOKEN), 200);

        Files.write(tokenFile, "rotated-token\n".getBytes(StandardCharsets.UTF_8));
        assertEquals(get("operations", "Bearer " + TOKEN), 401);
        assertEquals(get("operations", "Bearer rotated-token"), 200);
    }

    @Test
    public void missingOrEmptyTokenFileFailsClosed() throws Exception {
        configureToken(TOKEN);
        start();

        Files.write(tokenFile, "  \n".getBytes(StandardCharsets.UTF_8));
        assertEquals(get("operations", "Bearer " + TOKEN), 401);

        Files.delete(tokenFile);
        assertEquals(get("operations", "Bearer " + TOKEN), 401);
        assertNotEquals(get("version", null), 401);                   // probes still pass
    }

    private void configureToken(final String token) throws IOException {
        tokenFile = Files.createTempFile("icarus-api-token", null);
        Files.write(tokenFile, (token + "\n").getBytes(StandardCharsets.UTF_8));
        System.setProperty(ApiToken.FILE_PROPERTY, tokenFile.toString());
    }

    private void start() {
        serverService.startAsync().awaitRunning();
    }

    private int get(final String path, final String authorization) throws IOException {
        return request("GET", path, null, authorization);
    }

    private int post(final String path, final String json, final String authorization) throws IOException {
        return request("POST", path, json, authorization);
    }

    private int request(final String method, final String path, final String json, final String authorization) throws IOException {
        final InetSocketAddress address = serverService.getServerInetAddress();
        final URL url = new URL("http://" + address.getHostString() + ":" + address.getPort() + "/" + path);
        final HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        try {
            connection.setRequestMethod(method);
            if (authorization != null) {
                connection.setRequestProperty("Authorization", authorization);
            }
            if (json != null) {
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", "application/json");
                try (OutputStream out = connection.getOutputStream()) {
                    out.write(json.getBytes(StandardCharsets.UTF_8));
                }
            }
            return connection.getResponseCode();
        } finally {
            connection.disconnect();
        }
    }
}
