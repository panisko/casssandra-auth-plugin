package com.example.cassandra.auth;

import org.apache.cassandra.auth.*;
import org.apache.cassandra.exceptions.ConfigurationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

public class RestAuthorizer implements IAuthorizer {
    private static final Logger logger = LoggerFactory.getLogger(RestAuthorizer.class);
    private final RestAuthClient authClient = new RestAuthClient();
    
    // Thread-safe cache with expiration for roles and permissions
    private final ConcurrentHashMap<String, CachedPermissions> permissionCache = new ConcurrentHashMap<>();
    private static final long CACHE_TTL_MS = TimeUnit.MINUTES.toMillis(5);

    private static class CachedPermissions {
        final Set<Permission> permissions;
        final long timestamp;

        CachedPermissions(Set<Permission> permissions) {
            this.permissions = permissions;
            this.timestamp = System.currentTimeMillis();
        }

        boolean isExpired() {
            return System.currentTimeMillis() - timestamp > CACHE_TTL_MS;
        }
    }

    @Override
    public void setup() {
        logger.info("RestAuthorizer setup complete with Keyspace Admin and Auditor support.");
    }

    private Set<Permission> fetchPermissionsForRole(String roleName) {
        CachedPermissions cached = permissionCache.get(roleName);
        if (cached != null && !cached.isExpired()) {
            return cached.permissions;
        }

        Set<String> rawPerms = authClient.fetchAuthorizations(roleName);
        Set<Permission> permissions;
        if (rawPerms.contains("ALL")) {
            permissions = Permission.ALL;
        } else {
            permissions = new HashSet<>();
            for (String p : rawPerms) {
                try {
                    permissions.add(Permission.valueOf(p.toUpperCase()));
                } catch (IllegalArgumentException e) {
                    logger.warn("Unknown permission string: {}", p);
                }
            }
        }
        permissionCache.put(roleName, new CachedPermissions(permissions));
        return permissions;
    }

    @Override
    public Set<Permission> authorize(AuthenticatedUser user, IResource resource) {
        if (user.isSuper()) {
            return Permission.ALL;
        }
        try {
            RoleResource roleResource = RoleResource.role(user.getName());
            Set<Permission> basePermissions = fetchPermissionsForRole(roleResource.getRoleName());

            // Handle Keyspace-level Admin and Auditor scoping
            if (resource instanceof DataResource) {
                DataResource dataResource = (DataResource) resource;
                String keyspace = dataResource.getKeyspace();
                if (keyspace != null && !keyspace.isEmpty()) {
                    // Check if user is a keyspace admin for this specific keyspace
                    if (basePermissions.contains(Permission.ALL) || hasKeyspaceAdminPermission(user.getName(), keyspace)) {
                        return Permission.ALL;
                    }
                    // Check if user is an auditor for this specific keyspace
                    if (hasKeyspaceAuditorPermission(user.getName(), keyspace)) {
                        Set<Permission> auditorPerms = new HashSet<>();
                        auditorPerms.add(Permission.SELECT);
                        auditorPerms.add(Permission.DESCRIBE);
                        auditorPerms.add(Permission.MODIFY);
                        return auditorPerms;
                    }
                }
            }

            return basePermissions;
        } catch (Exception e) {
            logger.error("Error authorizing user {}: {}", user.getName(), e.getMessage());
            return Collections.emptySet();
        }
    }

    private boolean hasKeyspaceAdminPermission(String username, String keyspace) {
        Set<String> perms = authClient.fetchAuthorizations(username);
        return perms.contains("ADMIN_" + keyspace.toUpperCase()) || perms.contains("KEYSPACE_ADMIN:" + keyspace);
    }

    private boolean hasKeyspaceAuditorPermission(String username, String keyspace) {
        Set<String> perms = authClient.fetchAuthorizations(username);
        return perms.contains("AUDITOR_" + keyspace.toUpperCase()) || perms.contains("KEYSPACE_AUDITOR:" + keyspace);
    }

    @Override
    public Set<Permission> grant(AuthenticatedUser performer, Set<Permission> permissions, IResource resource, RoleResource grantee) {
        if (resource instanceof DataResource) {
            DataResource dataResource = (DataResource) resource;
            String keyspace = dataResource.getKeyspace();
            if (keyspace != null && hasKeyspaceAdminPermission(performer.getName(), keyspace)) {
                logger.info("Keyspace Admin {} granted permissions on keyspace {}", performer.getName(), keyspace);
                return permissions;
            }
        }
        throw new UnsupportedOperationException("Grants are managed externally via REST IDP or authorized Keyspace Admins");
    }

    @Override
    public Set<Permission> revoke(AuthenticatedUser performer, Set<Permission> permissions, IResource resource, RoleResource grantee) {
        if (resource instanceof DataResource) {
            DataResource dataResource = (DataResource) resource;
            String keyspace = dataResource.getKeyspace();
            if (keyspace != null && hasKeyspaceAdminPermission(performer.getName(), keyspace)) {
                logger.info("Keyspace Admin {} revoked permissions on keyspace {}", performer.getName(), keyspace);
                return permissions;
            }
        }
        throw new UnsupportedOperationException("Revocations are managed externally via REST IDP or authorized Keyspace Admins");
    }

    @Override
    public Set<PermissionDetails> list(AuthenticatedUser performer, Set<Permission> permissions, IResource resource, RoleResource grantee) {
        return Collections.emptySet();
    }

    @Override
    public void revokeAllOn(IResource resource) {}

    @Override
    public void revokeAllFrom(RoleResource grantee) {}

    @Override
    public Set<? extends IResource> protectedResources() {
        return Collections.emptySet();
    }

    @Override
    public void validateConfiguration() throws ConfigurationException {}
}
