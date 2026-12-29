package com.example.supportportal.dto;

import com.example.supportportal.domain.TicketStatus;

import jakarta.validation.constraints.NotNull;

public record UpdateTicketStatusRequest(
        @NotNull TicketStatus status
) {}
