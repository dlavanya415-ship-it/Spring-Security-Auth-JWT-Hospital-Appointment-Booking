package com.medsecure.hospital.service;

import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
public class TimingMetricsService {

    private static final int MAX_SAMPLES = 512;

    private final List<Long> tokenSignNanos = new ArrayList<>();
    private final List<Long> tokenVerifyNanos = new ArrayList<>();
    private final List<Long> authFilterNanos = new ArrayList<>();

    public synchronized void recordTokenSign(long nanos) {
        append(tokenSignNanos, nanos);
    }

    public synchronized void recordTokenVerify(long nanos) {
        append(tokenVerifyNanos, nanos);
    }

    public synchronized void recordAuthFilter(long nanos) {
        append(authFilterNanos, nanos);
    }

    public synchronized Map<String, TimingSnapshot> snapshotAll() {
        Map<String, TimingSnapshot> summary = new LinkedHashMap<>();
        summary.put("jwtSigning", computeStats(tokenSignNanos));
        summary.put("jwtVerification", computeStats(tokenVerifyNanos));
        summary.put("authFilter", computeStats(authFilterNanos));
        return summary;
    }

    private void append(List<Long> buffer, long nanos) {
        if (buffer.size() >= MAX_SAMPLES) {
            buffer.remove(0);
        }
        buffer.add(Math.max(0L, nanos));
    }

    private TimingSnapshot computeStats(List<Long> samples) {
        if (samples.isEmpty()) {
            return new TimingSnapshot(0, 0.0, 0.0, 0.0, 0.0, 0.0);
        }
        List<Long> sorted = new ArrayList<>(samples);
        Collections.sort(sorted);
        long sum = 0L;
        for (long v : sorted) {
            sum += v;
        }
        double avgMs = (sum / (double) sorted.size()) / 1_000_000.0;
        double minMs = sorted.get(0) / 1_000_000.0;
        double maxMs = sorted.get(sorted.size() - 1) / 1_000_000.0;
        double p50Ms = percentile(sorted, 0.50) / 1_000_000.0;
        double p95Ms = percentile(sorted, 0.95) / 1_000_000.0;
        return new TimingSnapshot(sorted.size(), round4(avgMs), round4(p50Ms), round4(p95Ms), round4(minMs), round4(maxMs));
    }

    private long percentile(List<Long> sorted, double q) {
        int idx = (int) Math.ceil(q * sorted.size()) - 1;
        idx = Math.max(0, Math.min(idx, sorted.size() - 1));
        return sorted.get(idx);
    }

    private double round4(double v) {
        return Math.round(v * 10_000.0) / 10_000.0;
    }

    public record TimingSnapshot(
            int count,
            double avgMs,
            double p50Ms,
            double p95Ms,
            double minMs,
            double maxMs
    ) {
    }
}
