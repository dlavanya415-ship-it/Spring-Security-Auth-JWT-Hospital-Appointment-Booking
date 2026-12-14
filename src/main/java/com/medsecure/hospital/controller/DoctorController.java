package com.medsecure.hospital.controller;

import com.medsecure.hospital.domain.Appointment;
import com.medsecure.hospital.dto.AppointmentDtos.DoctorDirectoryEntry;
import com.medsecure.hospital.dto.AppointmentDtos.UpdateAppointmentStatusRequest;
import com.medsecure.hospital.dto.AppointmentDtos.UpdateAvailabilityRequest;
import com.medsecure.hospital.security.JwtUserPrincipal;
import com.medsecure.hospital.service.AppointmentService;
import jakarta.validation.Valid;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
public class DoctorController {

    private final AppointmentService appointmentService;

    public DoctorController(AppointmentService appointmentService) {
        this.appointmentService = appointmentService;
    }

    @GetMapping("/api/doctors/directory")
    public List<DoctorDirectoryEntry> directory() {
        return appointmentService.getDoctorDirectory();
    }

    @GetMapping("/api/doctor/schedule")
    @PreAuthorize("hasRole('DOCTOR')")
    public List<Appointment> schedule(@AuthenticationPrincipal JwtUserPrincipal principal) {
        return appointmentService.getDoctorSchedule(principal.userId());
    }

    @PutMapping("/api/doctor/availability")
    @PreAuthorize("hasRole('DOCTOR')")
    public DoctorDirectoryEntry updateAvailability(
            @AuthenticationPrincipal JwtUserPrincipal principal,
            @Valid @RequestBody UpdateAvailabilityRequest request
    ) {
        return appointmentService.updateDoctorAvailability(principal, request);
    }

    @PatchMapping("/api/appointments/{id}/status")
    @PreAuthorize("hasRole('DOCTOR')")
    public Appointment updateStatus(
            @AuthenticationPrincipal JwtUserPrincipal principal,
            @PathVariable("id") String appointmentId,
            @Valid @RequestBody UpdateAppointmentStatusRequest request
    ) {
        return appointmentService.updateStatusByDoctor(principal, appointmentId, request);
    }
}
