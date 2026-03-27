package ru.gentleman.authorization.client;

import ru.gentleman.authorization.dto.UserDto;

public interface UserClient {

    void create(UserDto dto);

    UserDto getByEmail(String email);
}