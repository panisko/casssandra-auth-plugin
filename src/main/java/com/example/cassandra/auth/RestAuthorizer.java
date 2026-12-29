package com.example.cassandra.auth;

import org.apache.cassandra.auth.*;
import org.apache.cassandra.config.DatabaseDescriptor;
import org.apache.cassandra.exceptions.ConfigurationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

public class RestAuthorizer implements IAuthorizer {
    private static final Logger logger = LoggerFactory.getLogger(RestAuthorizer.class);
    private final RestAuthClient authClient = new RestAuthClient();
    private AuthCache<RoleResource, Set<Permission>> permissionCache;

    @Override
    public void setup() {
        logger.info("RestAuthorizer setup initializing AuthCache...");
        this.permissionCache = new AuthCache<>(
                "RestPermissionCache",
                r -> fetchPermissionsForRole(r.getRoleName()),
                () -> true,
                1000,
                10000,
                DatabaseDescriptor.getPermissionsValidity(),
                DatabaseDescriptor.getPermissionsUpdateInterval()
        );
    }

    private Set<Permission> fetchPermissionsForRole(String roleName) {
        Set<String> rawPerms = authClient.fetchAuthorizations(roleName);
        if (rawPerms.contains("ALL")) {
            return Permission.ALL;
        }
        Set<Permission> permissions = new HashSet<>();
        for (String p : rawPerms) {
            try {
                permissions.add(Permission.valueOf(p.toUpperCase()));
            } catch (IllegalArgumentException e) {
                logger.warn("Unknown permission string: {}", p);
            }
        }
        return permissions;
    }

    @Override
    public Set<Permission> authorize(AuthenticatedUser user, IResource resource) {
        if (user.isSuper()) {
            return Permission.ALL;
        }
        try {
            RoleResource roleResource = RoleResource.role(user.getName());
            return permissionCache.get(roleResource);
        } catch (Exception e) {
            logger.error("Error authorizing user {}: {}", user.getName(), e.getMessage());
            return Collections.emptySet();
        }
    }

    @Override
    public void grant(AuthenticatedUser performer, Set<Permission> permissions, IResource resource, RoleResource grantee) {
        throw new UnsupportedOperationException("Grants are managed externally via REST IDP (Keycloak/Authelia)");
    }

    @Override
    public void revoke(AuthenticatedUser performer, Set<Permission> permissions, IResource resource, RoleResource grantee) {
        throw new UnsupportedOperationException("Revocations are managed externally via REST IDP (Keycloak/Authelia)");
    }

    @Override
    public Set<PermissionDetails> list(AuthenticatedUser performer, Set<Permission> permissions, IResource resource, RoleResource grantee) {
        return Collections.emptySet();
    }

    @Override
    public void revokeAll(IResource resource) {}

    @Override
    public void revokeAll(RoleResource grantee) {}

    @Override
    public Set<? extends IResource> protectedResources() {
        return Collections.emptySet();
    }

    @Override
    public void validateConfiguration() throws ConfigurationException {}
}
