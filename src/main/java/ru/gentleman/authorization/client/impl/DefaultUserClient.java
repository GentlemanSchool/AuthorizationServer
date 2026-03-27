package ru.gentleman.authorization.client.impl;

import io.github.resilience4j.circuitbreaker.annotation.CircuitBreaker;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatusCode;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.stereotype.Component;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import ru.gentleman.authorization.client.UserClient;
import ru.gentleman.authorization.dto.UserDto;
import ru.gentleman.common.exception.ServiceUnavailableException;
import ru.gentleman.common.util.ValidationErrorUtils;

@Slf4j
@Component
@CircuitBreaker(name = "userClient")
public class DefaultUserClient implements UserClient {

    private final RestClient restClient;

    private final OAuth2AuthorizedClientManager authorizedClientManager;

    public DefaultUserClient(OAuth2AuthorizedClientManager authorizedClientManager) {
        this.authorizedClientManager = authorizedClientManager;

        this.restClient = RestClient.builder()
                .baseUrl("http://localhost:8080/api/v1/users")
                .build();
    }

    @Override
    public void create(UserDto dto) {
        log.info("create {}", dto.getEmail());

        try {
             this.restClient.post()
                    .body(dto)
                     .header("Authorization", "Bearer " + getAccessToken())
                    .retrieve()
                    .onStatus(HttpStatusCode::isError,(request, response) -> {
                        ValidationErrorUtils.validateStatus(response);
                    })
                    .body(String.class);
        } catch (ResourceAccessException e) {
            log.error("getByEmail error", e);
            throw new ServiceUnavailableException();
        }
    }

    @Override
    public UserDto getByEmail(String email) {
        log.info("getByEmail {}", email);

        try {
            return this.restClient.get()
                    .uri("?email={email}", email)
                    .header("Authorization", "Bearer " + getAccessToken())
                    .retrieve()
                    .onStatus(HttpStatusCode::isError,(request, response) -> {
                        ValidationErrorUtils.validateStatus(response);
                    })
                    .body(UserDto.class);
        } catch (ResourceAccessException e) {
            log.error("getByEmail error", e);
            throw new ServiceUnavailableException();
        }
    }

    private String getAccessToken() {
        OAuth2AuthorizeRequest authRequest = OAuth2AuthorizeRequest
                .withClientRegistrationId("authorization-server")
                .principal(OidcScopes.OPENID)
                .build();

        OAuth2AuthorizedClient client =
                authorizedClientManager.authorize(authRequest);

        if(client == null) {
            throw new RuntimeException("accessToken is null");
        }

        return client.getAccessToken().getTokenValue();
    }
}
