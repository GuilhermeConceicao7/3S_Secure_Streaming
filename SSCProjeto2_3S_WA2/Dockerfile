FROM eclipse-temurin:21-jdk AS build
WORKDIR /app
COPY common ./common
COPY streamserver ./streamserver
COPY streamproxy ./streamproxy
RUN mkdir out && javac -d out common/*.java streamserver/*.java streamproxy/*.java

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /app/out ./out
ENTRYPOINT ["java", "-cp", "out"]
CMD ["StreamServer", "8081", "/media", "/config/sservercrypto.config"]
