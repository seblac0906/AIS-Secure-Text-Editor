package controller;

/**
 * This class represents a data object for storing JSON data.
 * It contains information about the encryption parameters and the encrypted text.
 *
 * @author Sebastian Mustermann
 */
public record EncryptionDataPublic(String plaintext, String salt, String algorithm, Integer keyLength, String blockmode,
                                   String padding, String iv, String ciphertext, String macSalt, String hash,
                                   String hashcode, String associatedData, String signature,
                                   String signaturePublicKey) {
}
