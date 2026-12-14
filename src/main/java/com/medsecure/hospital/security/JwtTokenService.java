package com.medsecure.hospital.security;

import com.medsecure.hospital.config.JwtProperties;
import com.medsecure.hospital.service.TimingMetricsService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

@Service
public class JwtTokenService {

    private final JwtProperties properties;
    private final SecretKey signingKey;
    private final TimingMetricsService timingMetricsService;

    public JwtTokenService(JwtProperties properties, TimingMetricsService timingMetricsService) {
        this.properties = properties;
        this.signingKey = Keys.hmacShaKeyFor(properties.getSigningKey().getBytes(StandardCharsets.UTF_8));
        this.timingMetricsService = timingMetricsService;
    }

    public IssuedToken issueToken(String userId, String email, String fullName, Role role) {
        long start = System.nanoTime();
        try {
            Instant now = Instant.now();
            Instant expiresAt = now.plusSeconds(properties.getExpirationSeconds());
            String jti = UUID.randomUUID().toString();

            String token = Jwts.builder()
                    .id(jti)
                    .subject(userId)
                    .issuer(properties.getIssuer())
                    .audience().add(properties.getAudience()).and()
                    .issuedAt(Date.from(now))
                    .notBefore(Date.from(now))
                    .expiration(Date.from(expiresAt))
                    .claim("email", email)
                    .claim("name", fullName)
                    .claim("role", role.name())
                    .signWith(signingKey, Jwts.SIG.HS256)
                    .compact();

            return new IssuedToken(token, jti, expiresAt, role.name());
        } finally {
            timingMetricsService.recordTokenSign(System.nanoTime() - start);
        }
    }

    public JwtUserPrincipal verifyAndExtract(String token) {
        long start = System.nanoTime();
        try {
            if (token == null || token.isBlank() || token.length() > 4096) {
                throw new JwtException("Token is empty or exceeds maximum permitted size.");
            }

            Jws<Claims> parsed = Jwts.parser()
                    .verifyWith(signingKey)
                    .requireIssuer(properties.getIssuer())
                    .requireAudience(properties.getAudience())
                    .clockSkewSeconds(properties.getClockSkewSeconds())
                    .build()
                    .parseSignedClaims(token);

            if (!"HS256".equals(parsed.getHeader().getAlgorithm())) {
                throw new JwtException("Unexpected JWT signing algorithm.");
            }

            Claims claims = parsed.getPayload();
            String userId = claims.getSubject();
            String email = claims.get("email", String.class);
            String fullName = claims.get("name", String.class);
            String roleRaw = claims.get("role", String.class);
            String jti = claims.getId();

            if (userId == null || userId.isBlank() || roleRaw == null || roleRaw.isBlank() || jti == null || jti.isBlank()) {
                throw new JwtException("Required JWT identity claims are missing.");
            }

            Role role;
            try {
                role = Role.valueOf(roleRaw);
            } catch (IllegalArgumentException ex) {
                throw new JwtException("Unrecognized role claim in JWT.");
            }

            return new JwtUserPrincipal(userId, email, fullName, role, jti);
        } finally {
            timingMetricsService.recordTokenVerify(System.nanoTime() - start);
        }
    }

    public record IssuedToken(String token, String tokenId, Instant expiresAt, String role) {
    }
}
