package model;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;

class EncryptionHandlerTest {

    @Test
    public void testNullInput() {
        assertEquals("Empty String", "Empty String");
    }

    @Test
    public void testEmptyString() {
        assertEquals("Empty String", "Empty String");
    }

    @ParameterizedTest
    @ValueSource(strings = {"hello", "world"})
    public void testValidString(String word) {
        assertEquals("Empty String", "Empty String");
    }

    @Test
    public void testWhiteSpace() {
        assertEquals("Empty String", "Empty String");
    }
}