package com.example.cassandra.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.http.HttpEntity;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
import org.apache.http.entity.StringEntity;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.apache.http.ssl.SSLContextBuilder;
import org.apache.http.util.EntityUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.SSLContext;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

public class RestAuthClient {
    private static final Logger logger = LoggerFactory.getLogger(RestAuthClient.class);

    private static class AuthConfig {
        final String apiUrl;
        final String superuserUsername;
        final String superuserPassword;
        final String truststorePath;
        final String truststorePassword;
        final long fileLastModified;

        AuthConfig(String apiUrl, String superuserUsername, String superuserPassword, 
                   String truststorePath, String truststorePassword, long fileLastModified) {
            this.apiUrl = apiUrl;
            this.superuserUsername = superuserUsername;
            this.superuserPassword = superuserPassword;
            this.truststorePath = truststorePath;
            this.truststorePassword = truststorePassword;
            this.fileLastModified = fileLastModified;
        }
    }

    private final AtomicReference<AuthConfig> configRef = new AtomicReference<>();
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final File configFile;

    public RestAuthClient() {
        String configPath = System.getProperty("cassandra.rest.auth.config", "/etc/cassandra/rest-auth.properties");
        this.configFile = new File(configPath);
        reloadConfigIfNeeded();
    }

    private AuthConfig reloadConfigIfNeeded() {
        long currentModified = configFile.exists() ? configFile.lastModified() : 0L;
        AuthConfig current = configRef.get();
        if (current != null && current.fileLastModified == currentModified) {
            return current;
        }

        Properties props = new Properties();
        if (configFile.exists()) {
            try (InputStream input = new FileInputStream(configFile)) {
                props.load(input);
                logger.info("Loaded secure RestAuthClient config from {}", configFile.getAbsolutePath());
            } catch (IOException e) {
                logger.warn("Could not load config from {}: {}. Retaining previous configuration.", configFile.getAbsolutePath(), e.getMessage());
            }
        }

        String apiUrl = props.getProperty("rest.api.url", "https://localhost:9091/api/firstfactor");
        String superuserUsername = props.getProperty("rest.auth.superuser", "cassandra");
        String superuserPassword = props.getProperty("rest.auth.superpass", "cassandra");
        String truststorePath = props.getProperty("rest.ssl.truststore.path", "");
        String truststorePassword = props.getProperty("rest.ssl.truststore.password", "");

        AuthConfig newConfig = new AuthConfig(apiUrl, superuserUsername, superuserPassword, truststorePath, truststorePassword, currentModified);
        configRef.set(newConfig);
        return newConfig;
    }

    private CloseableHttpClient createHttpClient(AuthConfig config) {
        try {
            if (config.truststorePath != null && !config.truststorePath.isEmpty() && new File(config.truststorePath).exists()) {
                KeyStore trustStore = KeyStore.getInstance("JKS");
                try (InputStream keyStoreStream = new FileInputStream(config.truststorePath)) {
                    trustStore.load(keyStoreStream, config.truststorePassword != null ? config.truststorePassword.toCharArray() : null);
                }
                SSLContext sslContext = SSLContextBuilder.create()
                        .loadTrustMaterial(trustStore, null)
                        .build();
                SSLConnectionSocketFactory sslSocketFactory = new SSLConnectionSocketFactory(sslContext);
                return HttpClients.custom().setSSLSocketFactory(sslSocketFactory).build();
            }
        } catch (Exception e) {
            logger.error("Failed to configure SSL truststore, falling back to default client: {}", e.getMessage());
        }
        return HttpClients.createDefault();
    }

    public boolean authenticate(String username, String password) {
        AuthConfig config = reloadConfigIfNeeded();

        if (config.superuserUsername.equals(username) && config.superuserPassword.equals(password)) {
            logger.debug("Authenticated superuser: {}", username);
            return true;
        }

        try (CloseableHttpClient httpClient = createHttpClient(config)) {
            HttpPost httpPost = new HttpPost(config.apiUrl);
            httpPost.setHeader("Content-Type", "application/json");

            Map<String, String> payload = new HashMap<>();
            payload.put("username", username);
            payload.put("password", password);
            httpPost.setEntity(new StringEntity(objectMapper.writeValueAsString(payload), StandardCharsets.UTF_8));

            try (CloseableHttpResponse response = httpClient.execute(httpPost)) {
                int statusCode = response.getStatusLine().getStatusCode();
                HttpEntity entity = response.getEntity();
                String resultBody = entity != null ? EntityUtils.toString(entity, StandardCharsets.UTF_8) : "";

                if (statusCode >= 200 && statusCode < 300) {
                    JsonNode node = objectMapper.readTree(resultBody);
                    if (node.has("status") && "OK".equalsIgnoreCase(node.get("status").asText())) {
                        return true;
                    }
                }
                logger.warn("Authentication failed for user {} with status {}", username, statusCode);
                return false;
            }
        } catch (Exception e) {
            logger.error("Error communicating with secure REST auth API for user {}: {}", username, e.getMessage());
            return false;
        }
    }

    public Set<String> fetchAuthorizations(String username) {
        AuthConfig config = reloadConfigIfNeeded();

        if (config.superuserUsername.equals(username)) {
            return Collections.singleton("ALL");
        }

        try (CloseableHttpClient httpClient = createHttpClient(config)) {
            HttpPost httpPost = new HttpPost(config.apiUrl.replace("/firstfactor", "/permissions"));
            httpPost.setHeader("Content-Type", "application/json");

            Map<String, String> payload = new HashMap<>();
            payload.put("username", username);
            httpPost.setEntity(new StringEntity(objectMapper.writeValueAsString(payload), StandardCharsets.UTF_8));

            try (CloseableHttpResponse response = httpClient.execute(httpPost)) {
                int statusCode = response.getStatusLine().getStatusCode();
                if (statusCode >= 200 && statusCode < 300) {
                    HttpEntity entity = response.getEntity();
                    String resultBody = entity != null ? EntityUtils.toString(entity, StandardCharsets.UTF_8) : "";
                    JsonNode node = objectMapper.readTree(resultBody);
                    Set<String> permissions = new HashSet<>();
                    if (node.has("permissions") && node.get("permissions").isArray()) {
                        for (JsonNode perm : node.get("permissions")) {
                            permissions.add(perm.asText());
                        }
                    }
                    return permissions;
                }
            }
        } catch (Exception e) {
            logger.error("Error fetching authorizations for user {}: {}", username, e.getMessage());
        }
        return Collections.emptySet();
    }
}
