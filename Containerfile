# Stage 1: Build shaded jar and run unit tests
FROM --platform=$BUILDPLATFORM maven:3.9-eclipse-temurin-17 AS builder
WORKDIR /build

COPY pom.xml .
COPY src ./src

RUN mvn clean test package

# Stage 2: Cassandra runtime with plugin
FROM cassandra:5.0.9
WORKDIR /opt/cassandra

# Copy compiled plugin JAR into Cassandra lib directory
COPY --from=builder /build/target/cassandra-rest-auth-plugin-1.0.0-SNAPSHOT.jar /opt/cassandra/lib/

# Default environment configuration for REST Auth & Authorizer
ENV CASSANDRA_AUTHENTICATOR=com.example.cassandra.auth.RestAuthenticator
ENV CASSANDRA_AUTHORIZER=com.example.cassandra.auth.RestAuthorizer
