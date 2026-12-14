package com.medsecure.hospital.validation;

import com.medsecure.hospital.exception.SecurityValidationException;

import java.util.regex.Pattern;

public final class InputSanitizer {

    private static final Pattern CONTROL_AND_CRLF = Pattern.compile("[\\r\\n\\x00-\\x1F\\x7F]");
    private static final Pattern HTML_ANGLE_BRACKETS = Pattern.compile("[<>]");

    private InputSanitizer() {
    }

    /**
     * Strictly rejects CRLF/control characters and HTML angle brackets if disallowControlChars is true,
     * and normalizes whitespace.
     */
    public static String sanitizeStrict(String raw, String fieldName) {
        if (raw == null) {
            return null;
        }
        if (CONTROL_AND_CRLF.matcher(raw).find()) {
            throw new SecurityValidationException(
                    "INPUT_CONTROL_CHARS_REJECTED",
                    "Field '" + fieldName + "' contains prohibited control or CRLF characters."
            );
        }
        if (HTML_ANGLE_BRACKETS.matcher(raw).find()) {
            throw new SecurityValidationException(
                    "INPUT_HTML_REJECTED",
                    "Field '" + fieldName + "' contains prohibited HTML angle brackets (< or >)."
            );
        }
        return raw.trim();
    }

    /**
     * Strips control/CRLF characters from non-critical diagnostic text while still rejecting HTML angle brackets.
     */
    public static String stripControlAndRejectHtml(String raw, String fieldName) {
        if (raw == null) {
            return null;
        }
        String stripped = CONTROL_AND_CRLF.matcher(raw).replaceAll(" ").trim();
        if (HTML_ANGLE_BRACKETS.matcher(stripped).find()) {
            throw new SecurityValidationException(
                    "INPUT_HTML_REJECTED",
                    "Field '" + fieldName + "' contains prohibited HTML angle brackets (< or >)."
            );
        }
        return stripped;
    }
}
