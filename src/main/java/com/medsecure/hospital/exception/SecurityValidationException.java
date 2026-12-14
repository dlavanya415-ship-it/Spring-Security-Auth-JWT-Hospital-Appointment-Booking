package com.medsecure.hospital.exception;

public class SecurityValidationException extends RuntimeException {
    private final String code;

    public SecurityValidationException(String code, String message) {
        super(message);
        this.code = code;
    }

    public String getCode() {
        return code;
    }
}
