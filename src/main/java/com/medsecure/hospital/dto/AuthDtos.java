package com.medsecure.hospital.dto;

import com.medsecure.hospital.security.Role;
import com.medsecure.hospital.validation.SafeText;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.Instant;

public final class AuthDtos {

    private AuthDtos() {
    }

    public record RegisterRequest(
            @NotBlank @Email @Size(max = 120) @SafeText String email,
            @NotBlank @Size(min = 2, max = 80) @SafeText String fullName,
            @NotBlank @Size(min = 10, max = 128) String password,
            @NotNull Role role,
            @Size(max = 60) @SafeText String department
    ) {
    }

    public record LoginRequest(
            @NotBlank @Email @Size(max = 120) @SafeText String email,
            @NotBlank @Size(min = 1, max = 128) String password
    ) {
    }

    public record AdminClaimRequest(
            @NotBlank @Email @Size(max = 120) @SafeText String email,
            @NotBlank @Size(min = 2, max = 80) @SafeText String fullName,
            @NotBlank @Size(min = 12, max = 128) String password
    ) {
    }

    public record AuthResponse(
            String accessToken,
            String tokenType,
            String tokenId,
            Instant expiresAt,
            String userId,
            String email,
            String fullName,
            Role role
    ) {
    }

    public record SetupStatusResponse(
            boolean adminClaimRequired,
            int registeredUsers
    ) {
    }
}
