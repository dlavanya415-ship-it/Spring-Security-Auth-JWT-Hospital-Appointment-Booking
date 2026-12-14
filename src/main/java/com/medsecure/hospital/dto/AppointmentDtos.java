package com.medsecure.hospital.dto;

import com.medsecure.hospital.domain.AppointmentStatus;
import com.medsecure.hospital.validation.SafeText;
import jakarta.validation.constraints.Future;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;

public final class AppointmentDtos {

    private AppointmentDtos() {
    }

    public record BookAppointmentRequest(
            @NotBlank @Size(max = 64) @SafeText String doctorId,
            @NotNull @Future Instant scheduledStart,
            @Min(15) @Max(120) int durationMinutes,
            @NotBlank @Size(min = 4, max = 240) @SafeText String reason
    ) {
    }

    public record UpdateAppointmentStatusRequest(
            @NotNull AppointmentStatus status,
            @Size(max = 400) @SafeText String clinicalNotes
    ) {
    }

    public record UpdateAvailabilityRequest(
            @NotBlank @Size(min = 2, max = 60) @SafeText String department,
            @NotNull List<@SafeText @Size(min = 4, max = 40) String> availableWindows
    ) {
    }

    public record ForceCancelRequest(
            @NotBlank @Size(min = 4, max = 200) @SafeText String reason
    ) {
    }

    public record DoctorDirectoryEntry(
            String id,
            String fullName,
            String department,
            List<String> availableWindows
    ) {
    }
}
