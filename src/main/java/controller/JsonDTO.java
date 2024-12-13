package controller;

/**
 * This class represents a data object for storing JSON data.
 * It contains information about the encryption parameters and the encrypted text.
 */
public record JsonDTO(String cipher, String blockmode, String padding, String key, String iv, String encryptedText,
                      String hashMethod, String hash) {
}
