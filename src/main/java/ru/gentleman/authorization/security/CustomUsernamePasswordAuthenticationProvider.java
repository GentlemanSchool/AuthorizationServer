package ru.gentleman.authorization.security;

import lombok.RequiredArgsConstructor;
import org.springframework.context.MessageSource;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.Locale;

@Component
@RequiredArgsConstructor
public class CustomUsernamePasswordAuthenticationProvider implements AuthenticationProvider {

    private final CustomUserDetailsService customUserDetailsService;

    private final CustomUserDetailsChecker customUserDetailsChecker;

    private final PasswordEncoder passwordEncoder;

    private final MessageSource messageSource;

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        String username = authentication.getName();
        String password = authentication.getCredentials().toString();

        CustomUserDetails customUserDetails =
                (CustomUserDetails) this.customUserDetailsService.loadUserByUsername(username);

        this.customUserDetailsChecker.check(customUserDetails);

        if(!this.passwordEncoder.matches(password, customUserDetails.getPassword())) {
            throw new BadCredentialsException(
                    this.messageSource.getMessage(
                            "error.authentication.bad_credentials",
                            null,
                            Locale.getDefault()
                    )
            );
        }

        return UsernamePasswordAuthenticationToken.authenticated(
                customUserDetails,
                null, //стираем пароль
                customUserDetails.getAuthorities()
        );
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return (UsernamePasswordAuthenticationToken.class.isAssignableFrom(authentication));
    }
}
