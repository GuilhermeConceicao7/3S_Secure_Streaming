FROM eclipse-temurin:21-jdk AS build
WORKDIR /app
COPY lib ./lib
COPY common ./common
COPY streamserver ./streamserver
COPY streamproxy ./streamproxy
RUN mkdir out && javac -cp "lib/*" -d out common/*.java streamserver/*.java streamproxy/*.java

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /app/out ./out
COPY lib ./lib
ENTRYPOINT ["java", "-cp", "out:lib/*"]
CMD ["StreamServer", "8081", "/media", "/config/sservercrypto.config"]
