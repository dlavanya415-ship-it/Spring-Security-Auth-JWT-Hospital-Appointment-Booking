package com.medsecure.hospital.domain;

import com.medsecure.hospital.security.Role;

import java.time.Instant;

public record UserAccount(
        String id,
        String email,
        String fullName,
        String passwordHash,
        Role role,
        String department,
        Instant createdAt
) {
}
