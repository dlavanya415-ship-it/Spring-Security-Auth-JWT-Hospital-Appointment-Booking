package com.medsecure.hospital.controller;

import com.medsecure.hospital.domain.Appointment;
import com.medsecure.hospital.dto.AppointmentDtos.BookAppointmentRequest;
import com.medsecure.hospital.security.JwtUserPrincipal;
import com.medsecure.hospital.service.AppointmentService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/appointments")
public class AppointmentController {

    private final AppointmentService appointmentService;

    public AppointmentController(AppointmentService appointmentService) {
        this.appointmentService = appointmentService;
    }

    @PostMapping
    @PreAuthorize("hasRole('PATIENT')")
    public ResponseEntity<Appointment> book(
            @AuthenticationPrincipal JwtUserPrincipal principal,
            @Valid @RequestBody BookAppointmentRequest request
    ) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(appointmentService.bookAppointment(principal, request));
    }

    @GetMapping("/my")
    @PreAuthorize("hasRole('PATIENT')")
    public List<Appointment> myAppointments(@AuthenticationPrincipal JwtUserPrincipal principal) {
        return appointmentService.getPatientAppointments(principal.userId());
    }

    @PatchMapping("/{id}/cancel-by-patient")
    @PreAuthorize("hasRole('PATIENT')")
    public Appointment cancelByPatient(
            @AuthenticationPrincipal JwtUserPrincipal principal,
            @PathVariable("id") String appointmentId
    ) {
        return appointmentService.cancelByPatient(principal, appointmentId);
    }
}
