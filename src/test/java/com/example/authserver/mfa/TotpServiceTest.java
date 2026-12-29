package com.example.authserver.mfa;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

class TotpServiceTest {

    // RFC 6238, Appendix B: SHA1 secret "12345678901234567890"; at T=59s the 8-digit code is 94287082
    private static final String RFC_SECRET = TotpService.base32Encode("12345678901234567890".getBytes(StandardCharsets.US_ASCII));

    private TotpService at(long epochSeconds) {
        return new TotpService(Clock.fixed(Instant.ofEpochSecond(epochSeconds), ZoneOffset.UTC));
    }

    @Test
    void matchesTheRfcTestVector() {
        assertThat(RFC_SECRET).isEqualTo("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assertThat(at(59).codeAt(RFC_SECRET, 59)).isEqualTo("287082");             // last 6 of 94287082
        assertThat(at(1111111109).codeAt(RFC_SECRET, 1111111109)).isEqualTo("081804"); // last 6 of 07081804
    }

    @Test
    void acceptsTheCurrentCodeAndOneStepOfClockDrift() {
        TotpService totp = at(1_000_000);
        String secret = totp.newSecret();

        assertThat(totp.verify(secret, totp.codeAt(secret, 1_000_000))).isTrue();
        assertThat(totp.verify(secret, totp.codeAt(secret, 1_000_000 - 30))).isTrue();
        assertThat(totp.verify(secret, totp.codeAt(secret, 1_000_000 - 90))).isFalse();
    }

    @Test
    void rejectsMalformedCodes() {
        TotpService totp = at(1_000_000);
        String secret = totp.newSecret();

        assertThat(totp.verify(secret, "12345")).isFalse();
        assertThat(totp.verify(secret, "abcdef")).isFalse();
        assertThat(totp.verify(null, "123456")).isFalse();
    }

    @Test
    void base32RoundTrip() {
        byte[] data = {0, 1, 2, (byte) 250, (byte) 255, 42, 7};
        assertThat(TotpService.base32Decode(TotpService.base32Encode(data))).containsExactly(data);
    }
}
