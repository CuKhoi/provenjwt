# Build context: research/one-reading. Network is used only here, at build time.
FROM maven:3-eclipse-temurin-21 AS build
ARG JJWT
ARG NIMBUS
WORKDIR /src
COPY java/pom.xml /src/pom.xml.in
COPY java/Read.java /src/Read.java
RUN sed -e "s/@JJWT@/${JJWT}/" -e "s/@NIMBUS@/${NIMBUS}/" pom.xml.in > pom.xml \
 && mvn -q -B dependency:copy-dependencies -DoutputDirectory=/src/lib \
 && ls lib && javac -cp 'lib/*' -d classes Read.java

FROM eclipse-temurin:21-jre
COPY --from=build /src/lib /app/lib
COPY --from=build /src/classes /app/classes
ENV TZ=UTC
USER 10001:10001
ENTRYPOINT ["java", "-XX:-UsePerfData", "-cp", "/app/classes:/app/lib/*", "Read"]
