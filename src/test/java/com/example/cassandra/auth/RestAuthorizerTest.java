package com.example.cassandra.auth;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class RestAuthorizerTest {

    @Test
    void testAuthorizerInstantiation() {
        RestAuthorizer authorizer = new RestAuthorizer();
        assertNotNull(authorizer);
    }
}
