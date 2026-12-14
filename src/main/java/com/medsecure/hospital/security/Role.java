package com.medsecure.hospital.security;

public enum Role {
    PATIENT,
    DOCTOR,
    ADMIN;

    public String asAuthority() {
        return "ROLE_" + this.name();
    }
}
