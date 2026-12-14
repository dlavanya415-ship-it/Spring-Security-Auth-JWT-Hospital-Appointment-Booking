package com.medsecure.hospital.domain;

import java.time.Instant;

public record AuditEvent(
        String id,
        Instant timestamp,
        String actorId,
        String actorRole,
        String action,
        String targetId,
        String detail
) {
}
