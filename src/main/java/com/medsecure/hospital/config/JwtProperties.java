package com.medsecure.hospital.config;

import jakarta.annotation.PostConstruct;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@ConfigurationProperties(prefix = "app.jwt")
public class JwtProperties {

    private static final List<String> KNOWN_WEAK_TOKENS = List.of(
            "secret", "changeme", "default", "password", "test-key", "jwt-secret", "123456"
    );

    private String signingKey;
    private String issuer;
    private String audience;
    private long expirationSeconds = 900;
    private long clockSkewSeconds = 30;
    private int minimumKeyBytes = 32;

    @PostConstruct
    public void validate() {
        validateSigningKey(this.signingKey, this.minimumKeyBytes);
        if (issuer == null || issuer.isBlank()) {
            throw new IllegalStateException("app.jwt.issuer must be configured via JWT_ISSUER.");
        }
        if (audience == null || audience.isBlank()) {
            throw new IllegalStateException("app.jwt.audience must be configured via JWT_AUDIENCE.");
        }
        if (expirationSeconds < 60 || expirationSeconds > 86400) {
            throw new IllegalStateException("app.jwt.expiration-seconds must be between 60 and 86400.");
        }
        if (clockSkewSeconds < 0 || clockSkewSeconds > 120) {
            throw new IllegalStateException("app.jwt.clock-skew-seconds must be between 0 and 120.");
        }
    }

    public static void validateSigningKey(String candidateKey, int minBytes) {
        if (candidateKey == null || candidateKey.isBlank()) {
            throw new IllegalStateException(
                    "JWT_SIGNING_KEY is missing. Provide a high-entropy secret (>= " + minBytes + " bytes) at runtime."
            );
        }
        byte[] raw = candidateKey.getBytes(StandardCharsets.UTF_8);
        if (raw.length < minBytes) {
            throw new IllegalStateException(
                    "JWT_SIGNING_KEY is too short (" + raw.length + " bytes). Minimum required is " + minBytes + " bytes (256 bits)."
            );
        }
        String lower = candidateKey.toLowerCase(Locale.ROOT);
        for (String weak : KNOWN_WEAK_TOKENS) {
            if (lower.contains(weak)) {
                throw new IllegalStateException("JWT_SIGNING_KEY contains a disallowed placeholder or weak pattern.");
            }
        }
        Set<Character> uniqueChars = new HashSet<>();
        for (char c : candidateKey.toCharArray()) {
            uniqueChars.add(c);
        }
        if (uniqueChars.size() < 12) {
            throw new IllegalStateException(
                    "JWT_SIGNING_KEY fails minimum character diversity entropy (>= 12 unique characters required)."
            );
        }
    }

    public String getSigningKey() {
        return signingKey;
    }

    public void setSigningKey(String signingKey) {
        this.signingKey = signingKey;
    }

    public String getIssuer() {
        return issuer;
    }

    public void setIssuer(String issuer) {
        this.issuer = issuer;
    }

    public String getAudience() {
        return audience;
    }

    public void setAudience(String audience) {
        this.audience = audience;
    }

    public long getExpirationSeconds() {
        return expirationSeconds;
    }

    public void setExpirationSeconds(long expirationSeconds) {
        this.expirationSeconds = expirationSeconds;
    }

    public long getClockSkewSeconds() {
        return clockSkewSeconds;
    }

    public void setClockSkewSeconds(long clockSkewSeconds) {
        this.clockSkewSeconds = clockSkewSeconds;
    }

    public int getMinimumKeyBytes() {
        return minimumKeyBytes;
    }

    public void setMinimumKeyBytes(int minimumKeyBytes) {
        this.minimumKeyBytes = minimumKeyBytes;
    }
}
