# syntax=docker/dockerfile:1

FROM eclipse-temurin:21-jdk AS build
WORKDIR /src
COPY . .
# Cache the local Maven repository across builds.
RUN --mount=type=cache,target=/root/.m2 sh ./mvnw -B -q -DskipTests package

FROM eclipse-temurin:21-jre
WORKDIR /app
RUN useradd --system --uid 10001 airlock
COPY --from=build /src/airlock-proxy/target/airlock-proxy.jar airlock-proxy.jar
# Same relative layout as the repository, so examples/airlock.yaml works unchanged.
COPY --from=build /src/airlock-mock-brokerage/target/airlock-mock-brokerage.jar airlock-mock-brokerage/target/
COPY examples/ examples/
# Approvals: airlock writes held calls to requests/ and only reads decisions/. decisions/ stays
# owned by root, so nothing running as airlock (an upstream tool included) can approve a call.
# Decide from outside the container as root: docker exec -it -u root <container> java -jar
# /app/airlock-proxy.jar approve --config examples/airlock.yaml <ref> (see the README).
RUN mkdir -p examples/airlock.approvals/requests examples/airlock.approvals/decisions \
    && chown airlock examples/airlock.approvals/requests
USER airlock
# stdio transport: run with `docker run -i` so the client can write to stdin.
ENTRYPOINT ["java", "-jar", "/app/airlock-proxy.jar"]
CMD ["serve", "--config", "examples/airlock.yaml"]
