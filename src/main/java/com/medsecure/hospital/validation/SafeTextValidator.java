package com.medsecure.hospital.validation;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

import java.util.regex.Pattern;

public class SafeTextValidator implements ConstraintValidator<SafeText, String> {

    private static final Pattern CONTROL_AND_CRLF = Pattern.compile("[\\r\\n\\x00-\\x1F\\x7F]");
    private static final Pattern HTML_ANGLE_BRACKETS = Pattern.compile("[<>]");

    @Override
    public boolean isValid(String value, ConstraintValidatorContext context) {
        if (value == null) {
            return true;
        }
        return !CONTROL_AND_CRLF.matcher(value).find()
                && !HTML_ANGLE_BRACKETS.matcher(value).find();
    }
}
