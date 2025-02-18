package utils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

public class NISTTestVectorParser {
    public static class TestVector {
        public String key;
        public String plaintext;
        public String ciphertext;
        public String iv;  // optional für Modi mit IV

        public TestVector(String key, String plaintext, String ciphertext, String iv) {
            this.key = key;
            this.plaintext = plaintext;
            this.ciphertext = ciphertext;
            this.iv = iv;
        }
    }

    public static List<TestVector> parseTestVectors(String filePath) throws IOException {
        List<TestVector> testVectors = new ArrayList<>();
        List<String> lines = Files.readAllLines(Paths.get(filePath));

        String key = null, plaintext = null, ciphertext = null, iv = null;

        for (String line : lines) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("[")) continue;

            String[] parts = line.split("=");
            if (parts.length != 2) continue;

            String keyName = parts[0].trim();
            String value = parts[1].trim();

            switch (keyName) {
                case "KEY":
                    key = value;
                    break;
                case "PLAINTEXT":
                    plaintext = value;
                    break;
                case "CIPHERTEXT":
                    ciphertext = value;
                    break;
                case "IV":
                    iv = value;
                    break;
            }

            if (key != null && plaintext != null && ciphertext != null) {
                testVectors.add(new TestVector(key, plaintext, ciphertext, iv));
                plaintext = ciphertext = iv = null;  // Zurücksetzen für nächsten Test
            }
        }
        return testVectors;
    }
}
