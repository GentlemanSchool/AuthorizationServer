package ru.gentleman.authorization;

import org.springframework.boot.SpringApplication;

public class TestGentlemanAuthorizationServerApplication {

    public static void main(String[] args) {
        SpringApplication.from(GentlemanAuthorizationServerApplication::main).with(TestcontainersConfiguration.class).run(args);
    }

}
