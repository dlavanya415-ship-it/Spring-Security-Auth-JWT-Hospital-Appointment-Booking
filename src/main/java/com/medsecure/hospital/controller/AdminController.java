package com.medsecure.hospital.controller;

import com.medsecure.hospital.domain.Appointment;
import com.medsecure.hospital.domain.AuditEvent;
import com.medsecure.hospital.dto.AppointmentDtos.ForceCancelRequest;
import com.medsecure.hospital.security.JwtUserPrincipal;
import com.medsecure.hospital.service.AppointmentService;
import com.medsecure.hospital.service.HospitalAuthService;
import com.medsecure.hospital.service.TimingMetricsService;
import com.medsecure.hospital.service.TimingMetricsService.TimingSnapshot;
import jakarta.validation.Valid;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/admin")
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {

    private final AppointmentService appointmentService;
    private final HospitalAuthService authService;
    private final TimingMetricsService timingMetricsService;

    public AdminController(
            AppointmentService appointmentService,
            HospitalAuthService authService,
            TimingMetricsService timingMetricsService
    ) {
        this.appointmentService = appointmentService;
        this.authService = authService;
        this.timingMetricsService = timingMetricsService;
    }

    @GetMapping("/appointments")
    public List<Appointment> allAppointments() {
        return appointmentService.getAllAppointmentsForAdmin();
    }

    @PostMapping("/appointments/{id}/force-cancel")
    public Appointment forceCancel(
            @AuthenticationPrincipal JwtUserPrincipal principal,
            @PathVariable("id") String appointmentId,
            @Valid @RequestBody ForceCancelRequest request
    ) {
        return appointmentService.forceCancelByAdmin(principal, appointmentId, request);
    }

    @GetMapping("/audit-logs")
    public List<AuditEvent> auditLogs() {
        return authService.getAuditEvents();
    }

    @GetMapping("/timings")
    public Map<String, TimingSnapshot> timings() {
        return timingMetricsService.snapshotAll();
    }
}
