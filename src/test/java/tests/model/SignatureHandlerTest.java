package tests.model;

import model.SignatureHandler;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

class SignatureHandlerTest {

    private SignatureHandler signatureHandler;

    @BeforeEach
    void setUp() {
        signatureHandler = new SignatureHandler();
    }

    @Test
    void testCreatePublicKey() throws Exception {
        // Schritt 1: Schlüsselpaar generieren
        KeyPair keyPair = signatureHandler.generateKeyPair();
        PublicKey originalPublicKey = keyPair.getPublic();

        // Schritt 2: Public Key in KeySpec umwandeln
        byte[] encodedPublicKey = originalPublicKey.getEncoded();
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(encodedPublicKey);

        // Schritt 3: Public Key aus KeySpec wiederherstellen
        PublicKey reconstructedPublicKey = signatureHandler.createPublicKey("DSA", keySpec);

        // Schritt 4: Vergleichen, ob der rekonstruierte Schlüssel gleich dem Original ist
        assertEquals(originalPublicKey, reconstructedPublicKey);
        assertArrayEquals(originalPublicKey.getEncoded(), reconstructedPublicKey.getEncoded());
    }
}
