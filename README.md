# Cassandra REST Authentication Plugin

## 1. Description

This software provides custom authentication and authorization for Apache Cassandra.
The plugin connects to a remote REST API service to verify user passwords and retrieve user permissions.
The system stores only the superuser credentials inside Apache Cassandra.

---

## 2. Architecture & Request Flow Diagram

```text
+-------------+      CQL (TLS)      +--------------------+      HTTPS (TLS)      +-------------------+
|  Client App | ------------------> |  Cassandra Node    | --------------------> |  Mock IDP / Auth  |
|             |   (User & Password) | (RestAuthenticator)|   (/api/firstfactor)  |  (Authelia/Keycloak)
+-------------+                     +--------------------+                       +-------------------+
                                              |
                                              | (Cache Hit / Miss)
                                              v
                                    +--------------------+
                                    | RestPermissionCache|
                                    | (Local AuthCache)  |
                                    +--------------------+
```

---

## 3. Data at Rest Security (Transparent Data Encryption)

- **Transparent Data Encryption (TDE)**: Cassandra 5.0 natively encrypts SSTables, CommitLogs, Hints, and Saved Caches on disk using cryptographic cipher providers (`FileKeyProvider` with AES).
- **OS-Level Encryption**: Production nodes utilize Linux LUKS / `dm-crypt` volume encryption for `/var/lib/cassandra`.

---

## 4. Node Lifecycle: Addition & Removal

- **Adding a Node (Bootstrap)**: New nodes require zero manual user provisioning. They load the plugin, connect to the centralized IDP, and build their local permission cache (`AuthCache`) on demand.
- **Removing a Node (Decommission)**: Decommissioning a node leaves no orphaned credentials or auth database sync debt behind.

## 5. Compatibility & Edge Cases

- **Apache Cassandra**: Fully compatible with Apache Cassandra 5.0+.
- **ScyllaDB**: **Not compatible** (ScyllaDB is C++ based and does not load Java authentication plugins).
- **Secret Rotation**: Secrets and config files (`rest-auth.properties`) are dynamically hot-reloaded using atomic references (`AtomicReference`) and file modification tracking.
- **Concurrency**: High concurrency is handled via lock-free atomic references and thread-safe Cassandra `AuthCache`.

## 6. Configuration

Configure the plugin in `/etc/cassandra/rest-auth.properties`:

```properties
rest.api.url=https://mock-idp:9091/api/firstfactor
rest.api.timeout.ms=5000
rest.auth.superuser=cassandra
rest.auth.superpass=cassandra
rest.ssl.truststore.path=/etc/cassandra/certs/truststore.jks
rest.ssl.truststore.password=secret
```

## 7. Build and Test

Build the shaded JAR file:

```bash
mvn clean package
```

Run unit tests:

```bash
mvn test
```

## 8. How-To Guide

### Step 1: Build the Plugin JAR
Run Maven to build the shaded JAR file:
```bash
mvn clean package
```

### Step 2: Deploy to Cassandra
Copy the shaded jar file into the Cassandra classpath (`lib/` directory).

### Step 3: Configure Cassandra
Update `cassandra.yaml` to use the custom authenticator and authorizer classes.

## 9. Containerization & Multi-Platform Build (Podman)

This repository includes support for containerizing Apache Cassandra with the REST auth plugin using Podman across multiple architectures (`linux/amd64`, `linux/arm64`).

### Build Multi-Platform Image
```bash
make build
```

### Build Local Image
```bash
make build-local
```

### Run with Podman Compose
```bash
make run
```
