package tests.model;

import model.EncryptionHandler;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import utils.NISTTestVectorParser;

import java.io.InputStream;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class EncryptionHandlerTest {
    private EncryptionHandler encryptionHandler;

    @BeforeEach
    void setUp() {
        encryptionHandler = EncryptionHandler.getInstance();
    }

    @Test
    void testGenerateSalt() {
        byte[] salt1 = encryptionHandler.generateSalt();
        byte[] salt2 = encryptionHandler.generateSalt();
        assertNotNull(salt1);
        assertNotNull(salt2);
        assertEquals(32, salt1.length);
        assertEquals(32, salt2.length);
        assertNotEquals(salt1, salt2, "Salts should be unique");
    }

    @Test
    void testGenerateKey() {
        byte[] salt = encryptionHandler.generateSalt();
        byte[] key = encryptionHandler.generateKey(salt, 128);
        assertNotNull(key);
        assertEquals(16, key.length, "Key length should be 16 bytes for 128-bit encryption");
    }

    @Test
    void testComputeHash() {
        byte[] data = "test data".getBytes();
        byte[] hash = encryptionHandler.computeHash("SHA-256", data);
        assertNotNull(hash);
        assertEquals(32, hash.length, "SHA-256 hash should be 32 bytes long");
    }

    @Test
    void testGenerateIv() {
        encryptionHandler.setCipher("AES", "CBC", "PKCS7Padding");
        byte[] iv = encryptionHandler.generateIv();
        assertNotNull(iv);
        assertTrue(iv.length > 0, "IV should not be empty");
    }

    @Test
    void testCBCGFSbox128_Encrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCGFSbox128.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "ENCRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] plaintext = Hex.decode(vector.plaintext);
            byte[] expectedCiphertext = Hex.decode(vector.ciphertext);

            byte[] actualCiphertext = encryptionHandler.encrypt(plaintext, key, iv);

            assertArrayEquals(expectedCiphertext, actualCiphertext, "Encryption mismatch for test vector");
        }
    }

    @Test
    void testCBCGFSbox128_Decrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCGFSbox128.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "DECRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] ciphertext = Hex.decode(vector.ciphertext);
            byte[] expectedPlaintext = Hex.decode(vector.plaintext);

            byte[] actualPlaintext = encryptionHandler.decrypt(ciphertext, key, iv);

            assertArrayEquals(expectedPlaintext, actualPlaintext, "Decryption mismatch for test vector");
        }
    }

    @Test
    void testCBCGFSbox192_Encrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCGFSbox192.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "ENCRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] plaintext = Hex.decode(vector.plaintext);
            byte[] expectedCiphertext = Hex.decode(vector.ciphertext);

            byte[] actualCiphertext = encryptionHandler.encrypt(plaintext, key, iv);

            assertArrayEquals(expectedCiphertext, actualCiphertext, "Encryption mismatch for test vector");
        }
    }

    @Test
    void testCBCGFSbox192_Decrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCGFSbox192.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "DECRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] ciphertext = Hex.decode(vector.ciphertext);
            byte[] expectedPlaintext = Hex.decode(vector.plaintext);

            byte[] actualPlaintext = encryptionHandler.decrypt(ciphertext, key, iv);

            assertArrayEquals(expectedPlaintext, actualPlaintext, "Decryption mismatch for test vector");
        }
    }

    @Test
    void testCBCGFSbox256_Encrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCGFSbox256.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "ENCRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] plaintext = Hex.decode(vector.plaintext);
            byte[] expectedCiphertext = Hex.decode(vector.ciphertext);

            byte[] actualCiphertext = encryptionHandler.encrypt(plaintext, key, iv);

            assertArrayEquals(expectedCiphertext, actualCiphertext, "Encryption mismatch for test vector");
        }
    }

    @Test
    void testCBCGFSbox256_Decrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCGFSbox256.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "DECRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] ciphertext = Hex.decode(vector.ciphertext);
            byte[] expectedPlaintext = Hex.decode(vector.plaintext);

            byte[] actualPlaintext = encryptionHandler.decrypt(ciphertext, key, iv);

            assertArrayEquals(expectedPlaintext, actualPlaintext, "Decryption mismatch for test vector");
        }
    }

    @Test
    void testCBCKeySbox128_Encrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCKeySbox128.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "ENCRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] plaintext = Hex.decode(vector.plaintext);
            byte[] expectedCiphertext = Hex.decode(vector.ciphertext);

            byte[] actualCiphertext = encryptionHandler.encrypt(plaintext, key, iv);

            assertArrayEquals(expectedCiphertext, actualCiphertext, "Encryption mismatch for test vector");
        }
    }

    @Test
    void testCBCKeySbox128_Decrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCKeySbox128.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "DECRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] ciphertext = Hex.decode(vector.ciphertext);
            byte[] expectedPlaintext = Hex.decode(vector.plaintext);

            byte[] actualPlaintext = encryptionHandler.decrypt(ciphertext, key, iv);

            assertArrayEquals(expectedPlaintext, actualPlaintext, "Decryption mismatch for test vector");
        }
    }

    @Test
    void testCBCKeySbox192_Encrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCKeySbox192.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "ENCRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] plaintext = Hex.decode(vector.plaintext);
            byte[] expectedCiphertext = Hex.decode(vector.ciphertext);

            byte[] actualCiphertext = encryptionHandler.encrypt(plaintext, key, iv);

            assertArrayEquals(expectedCiphertext, actualCiphertext, "Encryption mismatch for test vector");
        }
    }

    @Test
    void testCBCKeySbox192_Decrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCKeySbox192.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "DECRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] ciphertext = Hex.decode(vector.ciphertext);
            byte[] expectedPlaintext = Hex.decode(vector.plaintext);

            byte[] actualPlaintext = encryptionHandler.decrypt(ciphertext, key, iv);

            assertArrayEquals(expectedPlaintext, actualPlaintext, "Decryption mismatch for test vector");
        }
    }

    @Test
    void testCBCKeySbox256_Encrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCKeySbox256.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "ENCRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] plaintext = Hex.decode(vector.plaintext);
            byte[] expectedCiphertext = Hex.decode(vector.ciphertext);

            byte[] actualCiphertext = encryptionHandler.encrypt(plaintext, key, iv);

            assertArrayEquals(expectedCiphertext, actualCiphertext, "Encryption mismatch for test vector");
        }
    }

    @Test
    void testCBCKeySbox256_Decrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCKeySbox256.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "DECRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] ciphertext = Hex.decode(vector.ciphertext);
            byte[] expectedPlaintext = Hex.decode(vector.plaintext);

            byte[] actualPlaintext = encryptionHandler.decrypt(ciphertext, key, iv);

            assertArrayEquals(expectedPlaintext, actualPlaintext, "Decryption mismatch for test vector");
        }
    }

    @Test
    void testCBCVarKey128_Encrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCVarKey128.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "ENCRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] plaintext = Hex.decode(vector.plaintext);
            byte[] expectedCiphertext = Hex.decode(vector.ciphertext);

            byte[] actualCiphertext = encryptionHandler.encrypt(plaintext, key, iv);

            assertArrayEquals(expectedCiphertext, actualCiphertext, "Encryption mismatch for test vector");
        }
    }

    @Test
    void testCBCVarKey128_Decrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCVarKey128.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "DECRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] ciphertext = Hex.decode(vector.ciphertext);
            byte[] expectedPlaintext = Hex.decode(vector.plaintext);

            byte[] actualPlaintext = encryptionHandler.decrypt(ciphertext, key, iv);

            assertArrayEquals(expectedPlaintext, actualPlaintext, "Decryption mismatch for test vector");
        }
    }

    @Test
    void testCBCVarKey192_Encrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCVarKey192.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "ENCRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] plaintext = Hex.decode(vector.plaintext);
            byte[] expectedCiphertext = Hex.decode(vector.ciphertext);

            byte[] actualCiphertext = encryptionHandler.encrypt(plaintext, key, iv);

            assertArrayEquals(expectedCiphertext, actualCiphertext, "Encryption mismatch for test vector");
        }
    }

    @Test
    void testCBCVarKey192_Decrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCVarKey192.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "DECRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] ciphertext = Hex.decode(vector.ciphertext);
            byte[] expectedPlaintext = Hex.decode(vector.plaintext);

            byte[] actualPlaintext = encryptionHandler.decrypt(ciphertext, key, iv);

            assertArrayEquals(expectedPlaintext, actualPlaintext, "Decryption mismatch for test vector");
        }
    }

    @Test
    void testCBCVarKey256_Encrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCVarKey256.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "ENCRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] plaintext = Hex.decode(vector.plaintext);
            byte[] expectedCiphertext = Hex.decode(vector.ciphertext);

            byte[] actualCiphertext = encryptionHandler.encrypt(plaintext, key, iv);

            assertArrayEquals(expectedCiphertext, actualCiphertext, "Encryption mismatch for test vector");
        }
    }

    @Test
    void testCBCVarKey256_Decrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCVarKey256.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "DECRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] ciphertext = Hex.decode(vector.ciphertext);
            byte[] expectedPlaintext = Hex.decode(vector.plaintext);

            byte[] actualPlaintext = encryptionHandler.decrypt(ciphertext, key, iv);

            assertArrayEquals(expectedPlaintext, actualPlaintext, "Decryption mismatch for test vector");
        }
    }

    @Test
    void testCBCVarTxt128_Encrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCVarTxt128.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "ENCRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] plaintext = Hex.decode(vector.plaintext);
            byte[] expectedCiphertext = Hex.decode(vector.ciphertext);

            byte[] actualCiphertext = encryptionHandler.encrypt(plaintext, key, iv);

            assertArrayEquals(expectedCiphertext, actualCiphertext, "Encryption mismatch for test vector");
        }
    }

    @Test
    void testCBCVarTxt128_Decrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCVarTxt128.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "DECRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] ciphertext = Hex.decode(vector.ciphertext);
            byte[] expectedPlaintext = Hex.decode(vector.plaintext);

            byte[] actualPlaintext = encryptionHandler.decrypt(ciphertext, key, iv);

            assertArrayEquals(expectedPlaintext, actualPlaintext, "Decryption mismatch for test vector");
        }
    }

    @Test
    void testCBCVarTxt192_Encrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCVarTxt192.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "ENCRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] plaintext = Hex.decode(vector.plaintext);
            byte[] expectedCiphertext = Hex.decode(vector.ciphertext);

            byte[] actualCiphertext = encryptionHandler.encrypt(plaintext, key, iv);

            assertArrayEquals(expectedCiphertext, actualCiphertext, "Encryption mismatch for test vector");
        }
    }

    @Test
    void testCBCVarTxt192_Decrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCVarTxt192.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "DECRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] ciphertext = Hex.decode(vector.ciphertext);
            byte[] expectedPlaintext = Hex.decode(vector.plaintext);

            byte[] actualPlaintext = encryptionHandler.decrypt(ciphertext, key, iv);

            assertArrayEquals(expectedPlaintext, actualPlaintext, "Decryption mismatch for test vector");
        }
    }

    @Test
    void testCBCVarTxt256_Encrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCVarTxt256.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "ENCRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] plaintext = Hex.decode(vector.plaintext);
            byte[] expectedCiphertext = Hex.decode(vector.ciphertext);

            byte[] actualCiphertext = encryptionHandler.encrypt(plaintext, key, iv);

            assertArrayEquals(expectedCiphertext, actualCiphertext, "Encryption mismatch for test vector");
        }
    }

    @Test
    void testCBCVarTxt256_Decrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CBCVarTxt256.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "DECRYPT");

        encryptionHandler.setCipher("AES", "CBC", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] ciphertext = Hex.decode(vector.ciphertext);
            byte[] expectedPlaintext = Hex.decode(vector.plaintext);

            byte[] actualPlaintext = encryptionHandler.decrypt(ciphertext, key, iv);

            assertArrayEquals(expectedPlaintext, actualPlaintext, "Decryption mismatch for test vector");
        }
    }

    @Test
    void testCFB8GFSbox128_Encrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CFB8GFSbox128.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "ENCRYPT");

        encryptionHandler.setCipher("AES", "CFB8", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] plaintext = Hex.decode(vector.plaintext);
            byte[] expectedCiphertext = Hex.decode(vector.ciphertext);

            byte[] actualCiphertext = encryptionHandler.encrypt(plaintext, key, iv);

            assertArrayEquals(expectedCiphertext, actualCiphertext, "Encryption mismatch for test vector");
        }
    }

    @Test
    void testCFB8GFSbox128_Decrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CFB8GFSbox128.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "DECRYPT");

        encryptionHandler.setCipher("AES", "CFB8", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] ciphertext = Hex.decode(vector.ciphertext);
            byte[] expectedPlaintext = Hex.decode(vector.plaintext);

            byte[] actualPlaintext = encryptionHandler.decrypt(ciphertext, key, iv);

            assertArrayEquals(expectedPlaintext, actualPlaintext, "Decryption mismatch for test vector");
        }
    }

    @Test
    void testCFB128GFSbox128_Encrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CFB128GFSbox128.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "ENCRYPT");

        encryptionHandler.setCipher("AES", "CFB", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] plaintext = Hex.decode(vector.plaintext);
            byte[] expectedCiphertext = Hex.decode(vector.ciphertext);

            byte[] actualCiphertext = encryptionHandler.encrypt(plaintext, key, iv);

            assertArrayEquals(expectedCiphertext, actualCiphertext, "Encryption mismatch for test vector");
        }
    }

    @Test
    void testCFB128GFSbox128_Decrypt() throws Exception {
        InputStream is = getClass().getClassLoader().getResourceAsStream("KAT_AES/CFB128GFSbox128.rsp");
        List<NISTTestVectorParser.TestVector> testVectors = NISTTestVectorParser.parseTestVectors(is, "DECRYPT");

        encryptionHandler.setCipher("AES", "CFB", "NoPadding");

        for (NISTTestVectorParser.TestVector vector : testVectors) {
            byte[] key = Hex.decode(vector.key);
            byte[] iv = Hex.decode(vector.iv);
            byte[] ciphertext = Hex.decode(vector.ciphertext);
            byte[] expectedPlaintext = Hex.decode(vector.plaintext);

            byte[] actualPlaintext = encryptionHandler.decrypt(ciphertext, key, iv);

            assertArrayEquals(expectedPlaintext, actualPlaintext, "Decryption mismatch for test vector");
        }
    }
}
