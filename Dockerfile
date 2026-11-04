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
USER airlock
# stdio transport: run with `docker run -i` so the client can write to stdin.
ENTRYPOINT ["java", "-jar", "/app/airlock-proxy.jar"]
CMD ["serve", "--config", "examples/airlock.yaml"]
