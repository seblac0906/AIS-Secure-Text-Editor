package utils;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Utility class for parsing NIST AES test vectors from a formatted input stream.
 * <p>
 * This parser reads test vectors from official NIST response files (.rsp),
 * which contain predefined encryption and decryption test cases.
 * It supports parsing both encryption and decryption sections separately.
 * </p>
 * <p>
 * The parser extracts values for the key, IV (if applicable), plaintext,
 * and ciphertext, ensuring that only fully defined test vectors are stored.
 * </p>
 *
 * @author Sebastian Lackhoff
 */

public class NISTTestVectorParser {
    /**
     * Represents a test vector containing key, IV, plaintext, and ciphertext.
     */
    public static class TestVector {
        public String key;
        public String iv;  // Optional for modes with IV
        public String plaintext;
        public String ciphertext;

        public TestVector(String key, String iv, String plaintext, String ciphertext) {
            this.key = key;
            this.iv = iv;
            this.plaintext = plaintext;
            this.ciphertext = ciphertext;
        }
    }

    /**
     * Parses NIST test vectors from a given input stream.
     *
     * @param inputStream The input stream containing test vectors.
     * @param mode        The mode to parse ("ENCRYPT" or "DECRYPT").
     * @return A list of parsed test vectors.
     * @throws IOException If an error occurs while reading the file.
     */
    public static List<TestVector> parseTestVectors(InputStream inputStream, String mode) throws IOException {
        List<TestVector> testVectors = new ArrayList<>();

        try (BufferedReader reader = new BufferedReader(new InputStreamReader(inputStream, StandardCharsets.UTF_8))) {
            String line;
            String key = null, iv = null, plaintext = null, ciphertext = null;
            boolean parsing = false; // Becomes true when the relevant section starts

            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue; // Ignore comments or empty lines
                }

                // Determine when to start parsing the relevant section
                if (line.equals("[ENCRYPT]")) {
                    parsing = mode.equals("ENCRYPT"); // Start only if ENCRYPT mode is requested
                    continue;
                } else if (line.equals("[DECRYPT]")) {
                    parsing = mode.equals("DECRYPT"); // Start only if DECRYPT mode is requested
                    continue;
                }

                // Skip lines until the correct section is reached
                if (!parsing) {
                    continue;
                }

                if (line.startsWith("COUNT")) {
                    // Reset values for each new test vector
                    key = iv = plaintext = ciphertext = null;
                } else if (line.startsWith("KEY")) {
                    key = line.split("=")[1].trim();
                } else if (line.startsWith("IV")) {
                    iv = line.split("=")[1].trim();
                } else if (line.startsWith("PLAINTEXT")) {
                    plaintext = line.split("=")[1].trim();
                } else if (line.startsWith("CIPHERTEXT")) {
                    ciphertext = line.split("=")[1].trim();
                }

                // A test vector is only stored if ALL required values are available.
                if (key != null && plaintext != null && ciphertext != null) {
                    testVectors.add(new TestVector(key, iv, plaintext, ciphertext));
                    key = iv = plaintext = ciphertext = null; // Reset for the next vector
                }
            }
        }

        return testVectors;
    }
}
