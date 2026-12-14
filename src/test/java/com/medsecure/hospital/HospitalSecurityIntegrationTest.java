package com.medsecure.hospital;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.UUID;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class HospitalSecurityIntegrationTest {

    private static String runtimeSigningKey;
    private static String runtimePasscode;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @BeforeAll
    static void initEphemeralTestMaterial() {
        SecureRandom rng = new SecureRandom();
        byte[] keyBytes = new byte[48];
        rng.nextBytes(keyBytes);
        runtimeSigningKey = Base64.getEncoder().encodeToString(keyBytes);

        byte[] passBytes = new byte[18];
        rng.nextBytes(passBytes);
        runtimePasscode = "TestRun!" + Base64.getUrlEncoder().withoutPadding().encodeToString(passBytes);
    }

    @DynamicPropertySource
    static void registerDynamicProperties(DynamicPropertyRegistry registry) {
        registry.add("app.jwt.signing-key", () -> runtimeSigningKey);
    }

    @Test
    void fullRbacWorkflowAndEdgeCaseRejections() throws Exception {
        // 1. Claim initial Admin
        MvcResult adminClaim = mockMvc.perform(post("/api/auth/admin-claim")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "secadmin@hospital.test",
                                "fullName", "Security Admin",
                                "password", runtimePasscode
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.role").value("ADMIN"))
                .andReturn();
        String adminToken = extractToken(adminClaim);

        // 2. Register Doctor & Patient
        MvcResult doctorReg = mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "dr.lee@hospital.test",
                                "fullName", "Dr. Maya Lee",
                                "password", runtimePasscode,
                                "role", "DOCTOR",
                                "department", "Cardiology"
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String doctorToken = extractToken(doctorReg);
        String doctorId = extractField(doctorReg, "userId");

        MvcResult patientReg = mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "alex.pat@hospital.test",
                                "fullName", "Alex Rivera",
                                "password", runtimePasscode,
                                "role", "PATIENT"
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String patientToken = extractToken(patientReg);

        // 3. Self-registering ADMIN via public /register must be blocked
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "rogue@hospital.test",
                                "fullName", "Rogue User",
                                "password", runtimePasscode,
                                "role", "ADMIN"
                        ))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("SELF_ADMIN_REGISTRATION_BLOCKED"));

        // 4. Patient books an appointment -> 201
        String slot = Instant.now().plusSeconds(7200).toString();
        MvcResult booked = mockMvc.perform(post("/api/appointments")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + patientToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "doctorId", doctorId,
                                "scheduledStart", slot,
                                "durationMinutes", 30,
                                "reason", "Annual cardiology follow-up"
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.status").value("SCHEDULED"))
                .andReturn();
        String appointmentId = extractField(booked, "id");

        // 5. Cross-role enforcement: Patient cannot call doctor or admin endpoints -> 403
        mockMvc.perform(get("/api/doctor/schedule")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + patientToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("FORBIDDEN_ROLE"));

        mockMvc.perform(get("/api/admin/audit-logs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + patientToken))
                .andExpect(status().isForbidden());

        // 6. Doctor cannot book patient appointment -> 403
        mockMvc.perform(post("/api/appointments")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + doctorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "doctorId", doctorId,
                                "scheduledStart", Instant.now().plusSeconds(14400).toString(),
                                "durationMinutes", 30,
                                "reason", "Checkup"
                        ))))
                .andExpect(status().isForbidden());

        // 7. Doctor updates availability & confirms appointment -> 200
        mockMvc.perform(put("/api/doctor/availability")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + doctorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "department", "Cardiology & Electrophysiology",
                                "availableWindows", java.util.List.of("08:30-12:00", "13:30-16:30")
                        ))))
                .andExpect(status().isOk());

        mockMvc.perform(patch("/api/appointments/" + appointmentId + "/status")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + doctorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "status", "CONFIRMED",
                                "clinicalNotes", "ECG screening scheduled prior to visit."
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("CONFIRMED"));

        // 8. Admin reads audit logs & timings, and force-cancels -> 200
        mockMvc.perform(get("/api/admin/audit-logs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/admin/timings")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.jwtSigning.count").isNumber())
                .andExpect(jsonPath("$.jwtVerification.count").isNumber());

        mockMvc.perform(post("/api/admin/appointments/" + appointmentId + "/force-cancel")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "reason", "Facility maintenance window"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("CANCELLED_BY_ADMIN"));

        // 9. Missing, tampered, expired, wrong-issuer, and alg=none JWT rejection -> 401
        mockMvc.perform(get("/api/appointments/my"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/appointments/my")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + patientToken + "tamper"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_TOKEN"));

        String expiredToken = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject("usr-expired")
                .issuer("medsecure-hospital-api-test")
                .audience().add("medsecure-clinical-clients-test").and()
                .issuedAt(Date.from(Instant.now().minusSeconds(3600)))
                .expiration(Date.from(Instant.now().minusSeconds(120)))
                .claim("role", "PATIENT")
                .signWith(Keys.hmacShaKeyFor(runtimeSigningKey.getBytes(StandardCharsets.UTF_8)), Jwts.SIG.HS256)
                .compact();

        mockMvc.perform(get("/api/appointments/my")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + expiredToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("TOKEN_EXPIRED"));

        String wrongIssuerToken = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject("usr-wrong-iss")
                .issuer("untrusted-issuer")
                .audience().add("medsecure-clinical-clients-test").and()
                .issuedAt(Date.from(Instant.now()))
                .expiration(Date.from(Instant.now().plusSeconds(300)))
                .claim("role", "PATIENT")
                .signWith(Keys.hmacShaKeyFor(runtimeSigningKey.getBytes(StandardCharsets.UTF_8)), Jwts.SIG.HS256)
                .compact();

        mockMvc.perform(get("/api/appointments/my")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + wrongIssuerToken))
                .andExpect(status().isUnauthorized());

        String algNoneHeader = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String algNonePayload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"sub\":\"usr-1\",\"role\":\"ADMIN\"}".getBytes(StandardCharsets.UTF_8));
        mockMvc.perform(get("/api/admin/audit-logs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + algNoneHeader + "." + algNonePayload + "."))
                .andExpect(status().isUnauthorized());

        // 10. CRLF & HTML injection rejection + invalid field validation -> 400
        mockMvc.perform(post("/api/appointments")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + patientToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "doctorId", doctorId,
                                "scheduledStart", Instant.now().plusSeconds(20000).toString(),
                                "durationMinutes", 30,
                                "reason", "Routine check\r\nX-Injected: true"
                        ))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"));

        mockMvc.perform(post("/api/appointments")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + patientToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "doctorId", doctorId,
                                "scheduledStart", Instant.now().plusSeconds(20000).toString(),
                                "durationMinutes", 30,
                                "reason", "<script>alert(1)</script>"
                        ))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.reason", containsString("prohibited")));

        mockMvc.perform(post("/api/appointments")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + patientToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "doctorId", doctorId,
                                "scheduledStart", Instant.now().minusSeconds(600).toString(),
                                "durationMinutes", 5,
                                "reason", "ab"
                        ))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"));
    }

    private String extractToken(MvcResult result) throws Exception {
        return extractField(result, "accessToken");
    }

    private String extractField(MvcResult result, String field) throws Exception {
        JsonNode node = objectMapper.readTree(result.getResponse().getContentAsString());
        return node.get(field).asText();
    }
}
