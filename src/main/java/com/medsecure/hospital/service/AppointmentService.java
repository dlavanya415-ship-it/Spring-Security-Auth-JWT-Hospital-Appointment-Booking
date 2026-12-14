package com.medsecure.hospital.service;

import com.medsecure.hospital.domain.Appointment;
import com.medsecure.hospital.domain.AppointmentStatus;
import com.medsecure.hospital.domain.UserAccount;
import com.medsecure.hospital.dto.AppointmentDtos.BookAppointmentRequest;
import com.medsecure.hospital.dto.AppointmentDtos.DoctorDirectoryEntry;
import com.medsecure.hospital.dto.AppointmentDtos.ForceCancelRequest;
import com.medsecure.hospital.dto.AppointmentDtos.UpdateAppointmentStatusRequest;
import com.medsecure.hospital.dto.AppointmentDtos.UpdateAvailabilityRequest;
import com.medsecure.hospital.exception.ConflictException;
import com.medsecure.hospital.exception.ResourceNotFoundException;
import com.medsecure.hospital.exception.SecurityValidationException;
import com.medsecure.hospital.security.JwtUserPrincipal;
import com.medsecure.hospital.security.Role;
import com.medsecure.hospital.validation.InputSanitizer;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class AppointmentService {

    private final Map<String, Appointment> appointments = new ConcurrentHashMap<>();
    private final HospitalAuthService authService;

    public AppointmentService(HospitalAuthService authService) {
        this.authService = authService;
    }

    public List<DoctorDirectoryEntry> getDoctorDirectory() {
        return authService.listDoctors().stream()
                .map(d -> new DoctorDirectoryEntry(
                        d.id(),
                        d.fullName(),
                        d.department(),
                        authService.getDoctorWindows(d.id())
                ))
                .toList();
    }

    public synchronized Appointment bookAppointment(JwtUserPrincipal patient, BookAppointmentRequest req) {
        String doctorId = InputSanitizer.sanitizeStrict(req.doctorId(), "doctorId");
        String reason = InputSanitizer.sanitizeStrict(req.reason(), "reason");

        UserAccount doctor = authService.findById(doctorId)
                .filter(u -> u.role() == Role.DOCTOR)
                .orElseThrow(() -> new ResourceNotFoundException("Doctor not found: " + doctorId));

        Instant requestedStart = req.scheduledStart();
        Instant requestedEnd = requestedStart.plusSeconds(req.durationMinutes() * 60L);

        boolean overlapping = appointments.values().stream()
                .filter(a -> a.doctorId().equals(doctor.id()))
                .filter(a -> isActiveStatus(a.status()))
                .anyMatch(a -> {
                    Instant existingStart = a.scheduledStart();
                    Instant existingEnd = existingStart.plusSeconds(a.durationMinutes() * 60L);
                    return requestedStart.isBefore(existingEnd) && requestedEnd.isAfter(existingStart);
                });

        if (overlapping) {
            throw new ConflictException("SLOT_CONFLICT", "The requested doctor time slot overlaps an existing booking.");
        }

        Instant now = Instant.now();
        Appointment created = new Appointment(
                "apt-" + UUID.randomUUID(),
                patient.userId(),
                patient.fullName(),
                doctor.id(),
                doctor.fullName(),
                doctor.department(),
                requestedStart,
                req.durationMinutes(),
                reason,
                "",
                AppointmentStatus.SCHEDULED,
                now,
                now
        );
        appointments.put(created.id(), created);
        authService.recordAudit(
                patient.userId(),
                patient.role().name(),
                "APPOINTMENT_BOOKED",
                created.id(),
                "Booked with doctor " + doctor.fullName()
        );
        return created;
    }

    public List<Appointment> getPatientAppointments(String patientId) {
        return appointments.values().stream()
                .filter(a -> a.patientId().equals(patientId))
                .sorted(Comparator.comparing(Appointment::scheduledStart))
                .toList();
    }

    public synchronized Appointment cancelByPatient(JwtUserPrincipal patient, String appointmentId) {
        Appointment existing = findOrThrow(appointmentId);
        if (!existing.patientId().equals(patient.userId())) {
            throw new AccessDeniedException("Patients may only cancel their own appointments.");
        }
        if (!isActiveStatus(existing.status())) {
            throw new ConflictException("INVALID_STATUS_TRANSITION", "Appointment is already finalized or cancelled.");
        }
        Appointment updated = new Appointment(
                existing.id(),
                existing.patientId(),
                existing.patientName(),
                existing.doctorId(),
                existing.doctorName(),
                existing.department(),
                existing.scheduledStart(),
                existing.durationMinutes(),
                existing.reason(),
                existing.clinicalNotes(),
                AppointmentStatus.CANCELLED_BY_PATIENT,
                existing.createdAt(),
                Instant.now()
        );
        appointments.put(updated.id(), updated);
        authService.recordAudit(
                patient.userId(),
                patient.role().name(),
                "APPOINTMENT_CANCELLED_BY_PATIENT",
                updated.id(),
                "Patient cancelled appointment."
        );
        return updated;
    }

    public List<Appointment> getDoctorSchedule(String doctorId) {
        return appointments.values().stream()
                .filter(a -> a.doctorId().equals(doctorId))
                .sorted(Comparator.comparing(Appointment::scheduledStart))
                .toList();
    }

    public DoctorDirectoryEntry updateDoctorAvailability(JwtUserPrincipal doctor, UpdateAvailabilityRequest req) {
        String department = InputSanitizer.sanitizeStrict(req.department(), "department");
        List<String> sanitizedWindows = req.availableWindows().stream()
                .map(w -> InputSanitizer.sanitizeStrict(w, "availableWindows"))
                .toList();
        authService.updateDoctorProfile(doctor.userId(), department, sanitizedWindows);
        authService.recordAudit(
                doctor.userId(),
                doctor.role().name(),
                "DOCTOR_AVAILABILITY_UPDATED",
                doctor.userId(),
                "Updated department to " + department
        );
        return new DoctorDirectoryEntry(doctor.userId(), doctor.fullName(), department, sanitizedWindows);
    }

    public synchronized Appointment updateStatusByDoctor(
            JwtUserPrincipal doctor,
            String appointmentId,
            UpdateAppointmentStatusRequest req
    ) {
        Appointment existing = findOrThrow(appointmentId);
        if (!existing.doctorId().equals(doctor.userId())) {
            throw new AccessDeniedException("Doctors may only update appointments assigned to them.");
        }
        if (req.status() == AppointmentStatus.CANCELLED_BY_PATIENT
                || req.status() == AppointmentStatus.CANCELLED_BY_ADMIN) {
            throw new SecurityValidationException(
                    "INVALID_DOCTOR_STATUS",
                    "Doctors cannot set patient or admin cancellation statuses."
            );
        }
        String notes = req.clinicalNotes() == null
                ? existing.clinicalNotes()
                : InputSanitizer.sanitizeStrict(req.clinicalNotes(), "clinicalNotes");

        Appointment updated = new Appointment(
                existing.id(),
                existing.patientId(),
                existing.patientName(),
                existing.doctorId(),
                existing.doctorName(),
                existing.department(),
                existing.scheduledStart(),
                existing.durationMinutes(),
                existing.reason(),
                notes,
                req.status(),
                existing.createdAt(),
                Instant.now()
        );
        appointments.put(updated.id(), updated);
        authService.recordAudit(
                doctor.userId(),
                doctor.role().name(),
                "APPOINTMENT_STATUS_UPDATED",
                updated.id(),
                "Status changed to " + req.status().name()
        );
        return updated;
    }

    public List<Appointment> getAllAppointmentsForAdmin() {
        return appointments.values().stream()
                .sorted(Comparator.comparing(Appointment::scheduledStart))
                .toList();
    }

    public synchronized Appointment forceCancelByAdmin(
            JwtUserPrincipal admin,
            String appointmentId,
            ForceCancelRequest req
    ) {
        Appointment existing = findOrThrow(appointmentId);
        String reason = InputSanitizer.sanitizeStrict(req.reason(), "reason");
        Appointment updated = new Appointment(
                existing.id(),
                existing.patientId(),
                existing.patientName(),
                existing.doctorId(),
                existing.doctorName(),
                existing.department(),
                existing.scheduledStart(),
                existing.durationMinutes(),
                existing.reason(),
                reason,
                AppointmentStatus.CANCELLED_BY_ADMIN,
                existing.createdAt(),
                Instant.now()
        );
        appointments.put(updated.id(), updated);
        authService.recordAudit(
                admin.userId(),
                admin.role().name(),
                "APPOINTMENT_FORCE_CANCELLED",
                updated.id(),
                "Admin force-cancelled: " + reason
        );
        return updated;
    }

    private Appointment findOrThrow(String appointmentId) {
        String cleanId = InputSanitizer.sanitizeStrict(appointmentId, "appointmentId");
        Appointment existing = appointments.get(cleanId);
        if (existing == null) {
            throw new ResourceNotFoundException("Appointment not found: " + cleanId);
        }
        return existing;
    }

    private boolean isActiveStatus(AppointmentStatus status) {
        return status == AppointmentStatus.SCHEDULED
                || status == AppointmentStatus.CONFIRMED
                || status == AppointmentStatus.IN_PROGRESS;
    }
}
