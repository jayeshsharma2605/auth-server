package com.example.authserver.mfa;

import com.example.authserver.user.AppUser;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class MfaRecoveryServiceTest {

    private final MfaRecoveryCodeRepository repository = mock(MfaRecoveryCodeRepository.class);
    private final MfaRecoveryService service = new MfaRecoveryService(repository, Clock.systemUTC());
    private final List<MfaRecoveryCode> stored = new ArrayList<>();
    private final AppUser user = new AppUser("student1", "hash");

    MfaRecoveryServiceTest() {
        ReflectionTestUtils.setField(user, "id", 7L);
        when(repository.save(any(MfaRecoveryCode.class))).thenAnswer(inv -> {
            stored.add(inv.getArgument(0));
            return inv.getArgument(0);
        });
        when(repository.findByUserIdAndUsedAtIsNull(anyLong()))
                .thenAnswer(inv -> stored.stream().filter(MfaRecoveryCode::isUnused).toList());
    }

    @Test
    void makesTenReadableCodesAndStoresOnlyHashes() {
        List<String> codes = service.generate(user);

        assertThat(codes).hasSize(10).doesNotHaveDuplicates();
        assertThat(codes).allMatch(code -> code.matches("[A-HJ-NP-Z2-9]{5}-[A-HJ-NP-Z2-9]{5}"));
        assertThat(stored).hasSize(10);
        assertThat(stored).noneMatch(saved -> codes.contains(saved.getCodeHash()));   // hashes, not codes
    }

    @Test
    void aCodeWorksOnceInAnySpellingThenNeverAgain() {
        String code = service.generate(user).get(3);

        assertThat(service.redeem(user, code.toLowerCase().replace("-", " "))).isTrue();
        assertThat(service.redeem(user, code)).isFalse();                              // used up
        assertThat(service.redeem(user, "AAAAA-BBBBB")).isFalse();                     // never issued
        assertThat(stored.stream().filter(MfaRecoveryCode::isUnused)).hasSize(9);
    }

    @Test
    void recognisesRecoveryCodesApartFromAppCodes() {
        assertThat(MfaRecoveryService.looksLikeRecoveryCode("K7QPM-3XHWD")).isTrue();
        assertThat(MfaRecoveryService.looksLikeRecoveryCode("123456")).isFalse();
    }
}
