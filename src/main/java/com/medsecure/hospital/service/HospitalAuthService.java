package com.medsecure.hospital.service;

import com.medsecure.hospital.domain.AuditEvent;
import com.medsecure.hospital.domain.UserAccount;
import com.medsecure.hospital.dto.AuthDtos.AdminClaimRequest;
import com.medsecure.hospital.dto.AuthDtos.AuthResponse;
import com.medsecure.hospital.dto.AuthDtos.LoginRequest;
import com.medsecure.hospital.dto.AuthDtos.RegisterRequest;
import com.medsecure.hospital.dto.AuthDtos.SetupStatusResponse;
import com.medsecure.hospital.exception.ConflictException;
import com.medsecure.hospital.exception.SecurityValidationException;
import com.medsecure.hospital.security.JwtTokenService;
import com.medsecure.hospital.security.Role;
import com.medsecure.hospital.validation.InputSanitizer;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

@Service
public class HospitalAuthService {

    private final Map<String, UserAccount> usersByEmail = new ConcurrentHashMap<>();
    private final Map<String, UserAccount> usersById = new ConcurrentHashMap<>();
    private final Map<String, List<String>> doctorWindows = new ConcurrentHashMap<>();
    private final List<AuditEvent> auditEvents = new CopyOnWriteArrayList<>();

    private final PasswordEncoder passwordEncoder;
    private final JwtTokenService jwtTokenService;
    private final String adminBootstrapPasscode;

    public HospitalAuthService(
            PasswordEncoder passwordEncoder,
            JwtTokenService jwtTokenService,
            @Value("${app.security.admin-bootstrap-passcode:}") String adminBootstrapPasscode
    ) {
        this.passwordEncoder = passwordEncoder;
        this.jwtTokenService = jwtTokenService;
        this.adminBootstrapPasscode = adminBootstrapPasscode == null ? "" : adminBootstrapPasscode.trim();
    }

    @PostConstruct
    public void initBootstrapAdminIfConfigured() {
        if (!adminBootstrapPasscode.isBlank()) {
            String email = "admin@medsecure.local";
            String id = "usr-admin-env";
            UserAccount admin = new UserAccount(
                    id,
                    email,
                    "Hospital Security Administrator",
                    passwordEncoder.encode(adminBootstrapPasscode),
                    Role.ADMIN,
                    "Governance",
                    Instant.now()
            );
            usersByEmail.put(email, admin);
            usersById.put(id, admin);
        }
    }

    public synchronized SetupStatusResponse getSetupStatus() {
        boolean hasAdmin = usersById.values().stream().anyMatch(u -> u.role() == Role.ADMIN);
        return new SetupStatusResponse(!hasAdmin && adminBootstrapPasscode.isBlank(), usersById.size());
    }

    public synchronized AuthResponse claimInitialAdmin(AdminClaimRequest req) {
        boolean hasAdmin = usersById.values().stream().anyMatch(u -> u.role() == Role.ADMIN);
        if (hasAdmin || !adminBootstrapPasscode.isBlank()) {
            throw new ConflictException("ADMIN_ALREADY_CLAIMED", "Initial administrator account has already been configured.");
        }
        String email = InputSanitizer.sanitizeStrict(req.email(), "email").toLowerCase(Locale.ROOT);
        String fullName = InputSanitizer.sanitizeStrict(req.fullName(), "fullName");
        if (usersByEmail.containsKey(email)) {
            throw new ConflictException("EMAIL_EXISTS", "An account with this email already exists.");
        }

        String id = "usr-" + UUID.randomUUID();
        UserAccount admin = new UserAccount(
                id,
                email,
                fullName,
                passwordEncoder.encode(req.password()),
                Role.ADMIN,
                "Governance",
                Instant.now()
        );
        usersByEmail.put(email, admin);
        usersById.put(id, admin);
        recordAudit(id, Role.ADMIN.name(), "ADMIN_CLAIMED", id, "Initial administrator claimed.");
        return buildAuthResponse(admin);
    }

    public synchronized AuthResponse register(RegisterRequest req) {
        if (req.role() == Role.ADMIN) {
            throw new SecurityValidationException(
                    "SELF_ADMIN_REGISTRATION_BLOCKED",
                    "ADMIN role cannot be self-registered via the public registration endpoint."
            );
        }
        String email = InputSanitizer.sanitizeStrict(req.email(), "email").toLowerCase(Locale.ROOT);
        String fullName = InputSanitizer.sanitizeStrict(req.fullName(), "fullName");
        String department = req.role() == Role.DOCTOR
                ? InputSanitizer.sanitizeStrict(
                        req.department() == null || req.department().isBlank() ? "General Medicine" : req.department(),
                        "department"
                )
                : "Outpatient";

        if (usersByEmail.containsKey(email)) {
            throw new ConflictException("EMAIL_EXISTS", "An account with this email already exists.");
        }

        String id = "usr-" + UUID.randomUUID();
        UserAccount account = new UserAccount(
                id,
                email,
                fullName,
                passwordEncoder.encode(req.password()),
                req.role(),
                department,
                Instant.now()
        );
        usersByEmail.put(email, account);
        usersById.put(id, account);
        if (req.role() == Role.DOCTOR) {
            doctorWindows.put(id, List.of("09:00-12:00", "14:00-17:00"));
        }
        recordAudit(id, req.role().name(), "USER_REGISTERED", id, "Registered " + req.role().name() + " account.");
        return buildAuthResponse(account);
    }

    public AuthResponse login(LoginRequest req) {
        String email = InputSanitizer.sanitizeStrict(req.email(), "email").toLowerCase(Locale.ROOT);
        UserAccount account = usersByEmail.get(email);
        if (account == null || !passwordEncoder.matches(req.password(), account.passwordHash())) {
            throw new BadCredentialsException("Invalid email or password.");
        }
        recordAudit(account.id(), account.role().name(), "USER_LOGIN", account.id(), "Issued stateless JWT.");
        return buildAuthResponse(account);
    }

    public Optional<UserAccount> findById(String userId) {
        return Optional.ofNullable(usersById.get(userId));
    }

    public List<UserAccount> listDoctors() {
        return usersById.values().stream()
                .filter(u -> u.role() == Role.DOCTOR)
                .toList();
    }

    public List<String> getDoctorWindows(String doctorId) {
        return doctorWindows.getOrDefault(doctorId, List.of());
    }

    public void updateDoctorProfile(String doctorId, String department, List<String> windows) {
        UserAccount existing = usersById.get(doctorId);
        if (existing != null && existing.role() == Role.DOCTOR) {
            UserAccount updated = new UserAccount(
                    existing.id(),
                    existing.email(),
                    existing.fullName(),
                    existing.passwordHash(),
                    existing.role(),
                    department,
                    existing.createdAt()
            );
            usersById.put(doctorId, updated);
            usersByEmail.put(existing.email(), updated);
            doctorWindows.put(doctorId, List.copyOf(windows));
        }
    }

    public void recordAudit(String actorId, String actorRole, String action, String targetId, String detail) {
        auditEvents.add(new AuditEvent(
                "aud-" + UUID.randomUUID(),
                Instant.now(),
                actorId,
                actorRole,
                action,
                targetId,
                InputSanitizer.stripControlAndRejectHtml(detail, "detail")
        ));
    }

    public List<AuditEvent> getAuditEvents() {
        return List.copyOf(auditEvents);
    }

    private AuthResponse buildAuthResponse(UserAccount account) {
        JwtTokenService.IssuedToken issued = jwtTokenService.issueToken(
                account.id(),
                account.email(),
                account.fullName(),
                account.role()
        );
        return new AuthResponse(
                issued.token(),
                "Bearer",
                issued.tokenId(),
                issued.expiresAt(),
                account.id(),
                account.email(),
                account.fullName(),
                account.role()
        );
    }
}
