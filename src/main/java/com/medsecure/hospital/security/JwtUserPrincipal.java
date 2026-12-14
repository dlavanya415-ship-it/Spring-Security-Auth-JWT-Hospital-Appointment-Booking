package com.medsecure.hospital.security;

public record JwtUserPrincipal(
        String userId,
        String email,
        String fullName,
        Role role,
        String tokenId
) {
}
