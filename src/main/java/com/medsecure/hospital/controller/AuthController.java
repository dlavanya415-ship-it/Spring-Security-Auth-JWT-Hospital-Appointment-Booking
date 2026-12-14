package com.medsecure.hospital.controller;

import com.medsecure.hospital.dto.AuthDtos.AdminClaimRequest;
import com.medsecure.hospital.dto.AuthDtos.AuthResponse;
import com.medsecure.hospital.dto.AuthDtos.LoginRequest;
import com.medsecure.hospital.dto.AuthDtos.RegisterRequest;
import com.medsecure.hospital.dto.AuthDtos.SetupStatusResponse;
import com.medsecure.hospital.service.HospitalAuthService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final HospitalAuthService authService;

    public AuthController(HospitalAuthService authService) {
        this.authService = authService;
    }

    @GetMapping("/setup-status")
    public SetupStatusResponse setupStatus() {
        return authService.getSetupStatus();
    }

    @PostMapping("/admin-claim")
    public ResponseEntity<AuthResponse> claimAdmin(@Valid @RequestBody AdminClaimRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.claimInitialAdmin(request));
    }

    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody RegisterRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.register(request));
    }

    @PostMapping("/login")
    public AuthResponse login(@Valid @RequestBody LoginRequest request) {
        return authService.login(request);
    }
}
