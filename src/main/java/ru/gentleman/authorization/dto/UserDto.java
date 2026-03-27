
package ru.gentleman.authorization.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.hibernate.validator.constraints.Length;
import ru.gentleman.common.dto.Role;

import java.io.Serializable;
import java.util.UUID;

@Data
@Builder
@AllArgsConstructor
@NoArgsConstructor
public class UserDto implements Serializable {

    private final static Long SerialVersionUID= 1L;

    private UUID id;

    @NotBlank(message = "{validation.userdto.first_name.not_blank}")
    @Length(min = 2, max = 30, message = "{validation.userdto.first_name.length}")
    private String firstName;

    @NotBlank(message = "{validation.userdto.last_name.not_blank}")
    @Length(min = 2, max = 30, message = "{validation.userdto.last_name.length}")
    private String lastName;

    @NotBlank(message = "{validation.userdto.email.not_blank}")
    @Email(message = "{validation.userdto.email.valid}")
    @Length(min = 8, max = 50, message = "{validation.userdto.email.length}")
    private String email;

    @NotBlank(message = "{validation.userdto.password.not_blank}")
    private String password;

    @NotNull(message = "{validation.userdto.role.not_null}")
    private Role role;

    private Boolean isEnabled;

    private Boolean isEmailVerified;
}
