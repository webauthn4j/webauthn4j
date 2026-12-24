package com.webauthn4j.data.attestation.statement;

import com.webauthn4j.test.TestAttestationStatementUtil;
import com.webauthn4j.verifier.exception.ConstraintViolationException;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.*;
import static org.junit.jupiter.api.Assertions.assertAll;

class CompoundAttestationStatementTest {

    FIDOU2FAttestationStatement u2f = TestAttestationStatementUtil.createFIDOU2FAttestationStatement();
    PackedAttestationStatement packed = TestAttestationStatementUtil.createBasicPackedAttestationStatement();

    @Test
    void constructor_test1() {
        assertThatCode(() -> new CompoundAttestationStatement(u2f, packed)).doesNotThrowAnyException();
    }

    @Test
    void constructor_test2() {
        CompoundAttestationStatementItem u2fItem = new CompoundAttestationStatementItem(u2f);
        CompoundAttestationStatementItem packedItem = new CompoundAttestationStatementItem(packed);
        assertThatCode(() -> new CompoundAttestationStatement(Arrays.asList(u2fItem, packedItem))).doesNotThrowAnyException();
    }

    @Test
    void validate_test1(){
        CompoundAttestationStatement compoundAttestationStatement = new CompoundAttestationStatement(packed, u2f);
        assertThatCode(compoundAttestationStatement::validate).doesNotThrowAnyException();
    }

    @Test
    void validate_test2(){
        CompoundAttestationStatement compoundAttestationStatement = new CompoundAttestationStatement(new CompoundAttestationStatementItem[0]);
        assertThatThrownBy(compoundAttestationStatement::validate).isInstanceOf(ConstraintViolationException.class);
    }

    @Test
    void validate_test3(){
        CompoundAttestationStatement compoundAttestationStatement = new CompoundAttestationStatement(packed);
        assertThatThrownBy(compoundAttestationStatement::validate).isInstanceOf(ConstraintViolationException.class);
    }

    @Test
    void validate_test4(){
        CompoundAttestationStatement compoundAttestationStatement = new CompoundAttestationStatement(u2f, new CompoundAttestationStatement(u2f, packed));
        assertThatThrownBy(compoundAttestationStatement::validate).isInstanceOf(ConstraintViolationException.class);
    }


    @Test
    void getter_test(){
        CompoundAttestationStatement instanceA = new CompoundAttestationStatement(u2f, packed);
        assertThat(instanceA.getFormat()).isEqualTo(CompoundAttestationStatement.FORMAT);
    }

    @Test
    void shouldFollowListEqualityAndHashCodeContract() {
        CompoundAttestationStatement statement = new CompoundAttestationStatement(u2f, packed);
        List<CompoundAttestationStatementItem> items = List.copyOf(statement);

        assertAll(
                () -> assertThat(statement).isEqualTo(items),
                () -> assertThat(items).isEqualTo(statement),
                () -> assertThat(statement).hasSameHashCodeAs(items)
        );
    }

}
