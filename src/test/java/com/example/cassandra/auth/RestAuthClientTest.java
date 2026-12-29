package com.example.cassandra.auth;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class RestAuthClientTest {

    @Test
    void testClientConfigDefault() {
        RestAuthClient client = new RestAuthClient();
        assertNotNull(client);
    }
}
