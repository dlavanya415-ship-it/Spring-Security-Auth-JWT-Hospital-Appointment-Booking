package com.medsecure.hospital.security;

import com.medsecure.hospital.service.TimingMetricsService;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtTokenService jwtTokenService;
    private final RestAuthenticationEntryPoint authenticationEntryPoint;
    private final TimingMetricsService timingMetricsService;

    public JwtAuthenticationFilter(
            JwtTokenService jwtTokenService,
            RestAuthenticationEntryPoint authenticationEntryPoint,
            TimingMetricsService timingMetricsService
    ) {
        this.jwtTokenService = jwtTokenService;
        this.authenticationEntryPoint = authenticationEntryPoint;
        this.timingMetricsService = timingMetricsService;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        long filterStart = System.nanoTime();
        try {
            String header = request.getHeader(HttpHeaders.AUTHORIZATION);
            if (header == null || header.isBlank()) {
                filterChain.doFilter(request, response);
                return;
            }

            if (!header.startsWith(BEARER_PREFIX) || header.length() <= BEARER_PREFIX.length()) {
                request.setAttribute("auth_error_code", "MALFORMED_AUTH_HEADER");
                request.setAttribute("auth_error_message", "Authorization header must use the Bearer <token> scheme.");
                SecurityContextHolder.clearContext();
                authenticationEntryPoint.commence(request, response, new BadCredentialsException("Invalid Authorization header"));
                return;
            }

            String token = header.substring(BEARER_PREFIX.length()).trim();
            try {
                JwtUserPrincipal principal = jwtTokenService.verifyAndExtract(token);
                List<SimpleGrantedAuthority> authorities = List.of(
                        new SimpleGrantedAuthority(principal.role().asAuthority())
                );
                UsernamePasswordAuthenticationToken authentication =
                        new UsernamePasswordAuthenticationToken(principal, null, authorities);
                authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                SecurityContextHolder.getContext().setAuthentication(authentication);
            } catch (ExpiredJwtException ex) {
                SecurityContextHolder.clearContext();
                request.setAttribute("auth_error_code", "TOKEN_EXPIRED");
                request.setAttribute("auth_error_message", "JWT has expired.");
                authenticationEntryPoint.commence(request, response, new BadCredentialsException("Expired JWT", ex));
                return;
            } catch (JwtException | IllegalArgumentException ex) {
                SecurityContextHolder.clearContext();
                request.setAttribute("auth_error_code", "INVALID_TOKEN");
                request.setAttribute("auth_error_message", "JWT signature, issuer, audience, or structure is invalid.");
                authenticationEntryPoint.commence(request, response, new BadCredentialsException("Invalid JWT", ex));
                return;
            }

            filterChain.doFilter(request, response);
        } finally {
            timingMetricsService.recordAuthFilter(System.nanoTime() - filterStart);
        }
    }
}
