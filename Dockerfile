FROM openjdk:21
LABEL authors="egorm"

WORKDIR /app
ADD maven/authorization-server-0.0.1-SNAPSHOT.jar /app/authorization-server.jar
EXPOSE 9000
ENTRYPOINT ["java", "-jar", "authorization-server.jar"]