package com.example.supportportal.dto;

import com.example.supportportal.domain.Role;
import com.example.supportportal.domain.User;

import java.time.Instant;

public record UserResponse(
        long id,
        String username,
        String email,
        Role role,
        boolean enabled,
        Instant createdAt
) {
    public static UserResponse from(User u) {
        return new UserResponse(u.getId(), u.getUsername(), u.getEmail(),
                u.getRole(), u.isEnabled(), u.getCreatedAt());
    }
}
