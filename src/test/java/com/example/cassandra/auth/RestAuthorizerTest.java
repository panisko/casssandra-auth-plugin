package com.example.cassandra.auth;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class RestAuthorizerTest {

    @Test
    void testAuthorizerInstantiation() {
        RestAuthorizer authorizer = new RestAuthorizer();
        authorizer.setup();
        assertNotNull(authorizer);
    }

    @Test
    void testProtectedResources() {
        RestAuthorizer authorizer = new RestAuthorizer();
        assertTrue(authorizer.protectedResources().isEmpty());
    }
}
