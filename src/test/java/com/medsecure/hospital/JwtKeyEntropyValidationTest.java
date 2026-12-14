package com.medsecure.hospital;

import com.medsecure.hospital.config.JwtProperties;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class JwtKeyEntropyValidationTest {

    @Test
    void rejectsMissingBlankOrShortSigningKeys() {
        assertThrows(IllegalStateException.class, () -> JwtProperties.validateSigningKey(null, 32));
        assertThrows(IllegalStateException.class, () -> JwtProperties.validateSigningKey("   ", 32));
        assertThrows(IllegalStateException.class, () -> JwtProperties.validateSigningKey("shortKey123!", 32));
    }

    @Test
    void rejectsLowDiversityAndWeakPatternKeys() {
        String repeatedChars = "A".repeat(48);
        assertThrows(IllegalStateException.class, () -> JwtProperties.validateSigningKey(repeatedChars, 32));

        String weakPattern = "my-secret-key-with-enough-length-for-check-12345";
        assertThrows(IllegalStateException.class, () -> JwtProperties.validateSigningKey(weakPattern, 32));
    }

    @Test
    void acceptsHighEntropyRuntimeGeneratedKey() {
        byte[] bytes = new byte[48];
        new SecureRandom().nextBytes(bytes);
        String strongKey = Base64.getEncoder().encodeToString(bytes);
        assertDoesNotThrow(() -> JwtProperties.validateSigningKey(strongKey, 32));
    }
}
