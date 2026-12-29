package com.example.supportportal.dto;

import com.example.supportportal.domain.Role;

import jakarta.validation.constraints.NotNull;

public record UpdateUserRoleRequest(
        @NotNull Role role
) {}
