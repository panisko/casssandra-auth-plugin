package com.example.cassandra.auth;

import org.apache.cassandra.auth.AuthenticatedUser;
import org.apache.cassandra.auth.IAuthenticator;
import org.apache.cassandra.auth.DataResource;
import org.apache.cassandra.exceptions.AuthenticationException;
import org.apache.cassandra.exceptions.ConfigurationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;
import java.util.Set;

public class RestAuthenticator implements IAuthenticator {
    private static final Logger logger = LoggerFactory.getLogger(RestAuthenticator.class);
    private final RestAuthClient authClient = new RestAuthClient();

    @Override
    public boolean requireAuthentication() {
        return true;
    }

    @Override
    public Set<DataResource> protectedResources() {
        return Collections.emptySet();
    }

    @Override
    public void validateConfiguration() throws ConfigurationException {
        // Configuration validation
    }

    @Override
    public void setup() {
        logger.info("RestAuthenticator setup complete.");
    }

    @Override
    public AuthenticatedUser legacyAuthenticate(Map<String, String> credentials) throws AuthenticationException {
        String username = credentials != null ? credentials.get("USERNAME") : null;
        String password = credentials != null ? credentials.get("PASSWORD") : null;
        if (username == null || password == null) {
            throw new AuthenticationException("Missing username or password in legacy authentication");
        }
        if (!authClient.authenticate(username, password)) {
            throw new AuthenticationException("Authentication failed: invalid credentials");
        }
        return new AuthenticatedUser(username);
    }

    @Override
    public SaslNegotiator newSaslNegotiator(InetAddress clientAddress) {
        return new PlainSaslNegotiator();
    }

    private class PlainSaslNegotiator implements SaslNegotiator {
        private String username;
        private String password;
        private boolean complete = false;

        @Override
        public byte[] evaluateResponse(byte[] clientResponse) throws AuthenticationException {
            if (clientResponse == null) {
                return new byte[0];
            }
            String responseStr = new String(clientResponse, StandardCharsets.UTF_8);
            String[] parts = responseStr.split("\0");
            if (parts.length >= 3) {
                username = parts[1];
                password = parts[2];
            } else if (parts.length == 2) {
                username = parts[0];
                password = parts[1];
            } else {
                throw new AuthenticationException("Invalid SASL PLAIN credentials format");
            }

            boolean authenticated = authClient.authenticate(username, password);
            if (!authenticated) {
                logger.warn("Authentication failed via REST API for user: {}", username);
                throw new AuthenticationException("Authentication failed: invalid credentials");
            }
            logger.info("Successfully authenticated user via REST API: {}", username);
            complete = true;
            return null;
        }

        @Override
        public boolean isComplete() {
            return complete;
        }

        @Override
        public AuthenticatedUser getAuthenticatedUser() throws AuthenticationException {
            if (!complete) {
                throw new AuthenticationException("Authentication not complete");
            }
            return new AuthenticatedUser(username);
        }
    }
}
