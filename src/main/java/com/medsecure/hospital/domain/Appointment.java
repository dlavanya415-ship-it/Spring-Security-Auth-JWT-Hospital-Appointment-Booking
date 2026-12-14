package com.medsecure.hospital.domain;

import java.time.Instant;

public record Appointment(
        String id,
        String patientId,
        String patientName,
        String doctorId,
        String doctorName,
        String department,
        Instant scheduledStart,
        int durationMinutes,
        String reason,
        String clinicalNotes,
        AppointmentStatus status,
        Instant createdAt,
        Instant updatedAt
) {
}
