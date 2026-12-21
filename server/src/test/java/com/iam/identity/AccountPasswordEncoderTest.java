package com.iam.identity;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

class AccountPasswordEncoderTest {

    private final AccountPasswordEncoder encoder = new AccountPasswordEncoder();

    @Test
    void usesIndependentSaltsAndDelegatingFormat() {
        String password = "NewPass1!";
        String hash = encoder.encode(AccountPasswordPolicy.PERSONAL, password);
        assertThat(hash).startsWith("{bcrypt}").isNotEqualTo(encoder.encode(AccountPasswordPolicy.PERSONAL, password));
        assertThat(encoder.matches(password, hash)).isTrue();
        assertThat(PasswordEncoderFactories.createDelegatingPasswordEncoder().matches(password, hash)).isTrue();
    }

    @ParameterizedTest
    @CsvSource({"PERSONAL,8", "TENANT_ADMIN,12", "PLATFORM,16"})
    void enforcesLength(AccountPasswordPolicy policy, int min) {
        String prefix = "Aa1!";
        for (int length : new int[] {min, 32}) {
            String password = prefix + "z".repeat(length - prefix.length());
            assertThat(encoder.matches(password, encoder.encode(policy, password))).isTrue();
        }
        for (int length : new int[] {min - 1, 33}) {
            String invalid = prefix + "z".repeat(length - prefix.length());
            assertThatIllegalArgumentException().isThrownBy(() -> encoder.encode(policy, invalid))
                    .withMessageNotContaining(invalid);
        }
    }

    @ParameterizedTest
    @EnumSource(AccountPasswordPolicy.class)
    void checksCategoriesAndAllowedCharacters(AccountPasswordPolicy policy) {
        for (String three : new String[] {"Ab12", "Ab!@", "AB1!", "ab1!"}) {
            String password = three.repeat(4);
            if (policy == AccountPasswordPolicy.PLATFORM) {
                assertThatIllegalArgumentException().isThrownBy(() -> policy.validate(password));
            } else {
                policy.validate(password);
            }
        }
        for (String two : new String[] {"Aa", "A1", "A!", "a1", "a!", "1!"}) {
            assertThatIllegalArgumentException().isThrownBy(() -> policy.validate(two.repeat(8)));
        }
        String valid = "Aa1!@#$%^&*()-_=+";
        policy.validate(valid);
        for (String forbidden : new String[] {" ", "\t", "\n", "\0", "中", "🔑", ".", "/", "０", "\uD800"}) {
            assertThatIllegalArgumentException().isThrownBy(() -> encoder.encode(policy, valid + forbidden));
        }
        assertThatIllegalArgumentException().isThrownBy(() -> policy.validate(" " + valid));
    }

    @ParameterizedTest
    @EnumSource(AccountPasswordPolicy.class)
    void generatesIndependentCompliantPasswords(AccountPasswordPolicy policy) {
        String password = policy.generate();
        assertThat(password).isNotEqualTo(policy.generate());
        assertThat(encoder.matches(password, encoder.encode(policy, password))).isTrue();
    }

    @Test
    void verifiesLegacyPasswordsWithoutTrimming() {
        String password = " 密码🔑 ";
        String hash = PasswordEncoderFactories.createDelegatingPasswordEncoder().encode(password);
        assertThatIllegalArgumentException().isThrownBy(() -> encoder.encode(AccountPasswordPolicy.PERSONAL, password));
        assertThat(encoder.matches(password, hash)).isTrue();
        assertThat(encoder.matches(password.strip(), hash)).isFalse();
        assertThat(PasswordEncoderFactories.createDelegatingPasswordEncoder().matches(password, hash)).isTrue();
    }

    @Test
    void rejectsExtraBytesEvenWhenTheFirst72BytesMatch() {
        for (String password : new String[] {"a".repeat(72), "密".repeat(24), "🔑".repeat(18)}) {
            String hash = PasswordEncoderFactories.createDelegatingPasswordEncoder().encode(password);
            assertThat(encoder.matches(password, hash)).isTrue();
            assertThat(encoder.matches(password + "x", hash)).isFalse();
            assertThatIllegalArgumentException().isThrownBy(() -> encoder.encode(AccountPasswordPolicy.PERSONAL, password + "x"));
        }
    }

    @Test
    void rejectsMissingAndMalformedInputBeforeUtf8Replacement() {
        String hash = PasswordEncoderFactories.createDelegatingPasswordEncoder().encode("?");
        for (String invalid : new String[] {null, "", "\uD800", "\uDC00"}) {
            assertThatIllegalArgumentException().isThrownBy(() -> encoder.encode(AccountPasswordPolicy.PERSONAL, invalid));
            assertThat(encoder.matches(invalid, hash)).isFalse();
        }
    }

    @Test
    void rejectsMissingMalformedAndNonBcryptHashes() {
        for (String hash : new String[] {null, "", "{noop}secret", "{bcrypt}invalid",
                "{bcrypt}$2a$00$" + "a".repeat(53)}) {
            assertThat(encoder.matches("secret", hash)).isFalse();
        }
    }
}
