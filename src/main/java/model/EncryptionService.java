package model;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.swing.*;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Objects;

/**
 * This class provides the encryption service and enables the encryption and decryption of text
 * using the various algorithms and block modes.
 */
public class EncryptionService {
    private static EncryptionService instance;
    private SecretKey key;
    private Cipher cipher;
    private byte[] cipherText;
    private byte[] iv;

    /**
     * Private constructor for the singleton pattern.
     * Adds the BouncyCastle provider to enable cryptographic functions.
     */
    private EncryptionService() {
        Security.addProvider(new BouncyCastleProvider());
    }

    /**
     * Returns the instance of the EncryptionService (singleton).
     *
     * @return The instance of the EncryptionService
     */
    public static EncryptionService getInstance() {
        if (instance == null) {
            instance = new EncryptionService();
        }
        return instance;
    }

    /**
     * Encrypts the specified text with the selected encryption algorithm, block mode and padding.
     *
     * @param input   The plain text to be encrypted
     * @param cipher  The encryption algorithm
     * @param mode    The block mode
     * @param padding The padding method
     * @return The encrypted text as a hex string
     */
    public String encrypt(String input, String cipher, int keySize, String mode, String padding) {
        try {
            // Generating secret keys for a specific algorithm
            KeyGenerator kGen = KeyGenerator.getInstance(cipher, "BC");
            kGen.init(keySize);
            key = kGen.generateKey();

            this.cipher = Cipher.getInstance(cipher + "/" + mode + "/" + padding, "BC");

            if (Objects.equals(mode, "CTS") && input.length() < this.cipher.getBlockSize()) {
                JOptionPane.showMessageDialog(null,
                        "For CTS mode and " + cipher + ", the given input has to be at least "
                                + this.cipher.getBlockSize() + " digits long. Please check the input and try again.",
                        "Warning",
                        JOptionPane.WARNING_MESSAGE);
                return null;
            } else {
                // Generating random iv
                SecureRandom random = new SecureRandom();
                iv = new byte[this.cipher.getBlockSize()];
                random.nextBytes(iv);

                this.cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));

                cipherText = this.cipher.doFinal(input.getBytes(StandardCharsets.UTF_8));

                return Hex.toHexString(cipherText);
            }
        } catch (Exception e) {
            JOptionPane.showMessageDialog(null,
                    "An error occurred during encryption. Please check the parameters and try again.",
                    "Encryption Error",
                    JOptionPane.ERROR_MESSAGE);
            return null;
        }
    }

    /**
     * Sets the encryption cipher with the specified algorithm, mode, and padding.
     * <p>
     * This method configures the cipher instance using the provided cipher algorithm, block mode,
     * and padding scheme. If the algorithm, mode, or padding is invalid, a runtime exception will be thrown.
     *
     * @param cipher  The encryption algorithm (e.g., "AES").
     * @param mode    The block cipher mode (e.g., "CBC").
     * @param padding The padding scheme (e.g., "PKCS7Padding").
     * @throws RuntimeException If the specified algorithm, mode, or padding is not available.
     */
    public void setCipher(String cipher, String mode, String padding) {
        try {
            this.cipher = Cipher.getInstance(cipher + "/" + mode + "/" + padding, "BC");
        } catch (NoSuchAlgorithmException | NoSuchPaddingException | NoSuchProviderException e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * Sets the encryption key and initialization vector (IV) for the decryption process.
     *
     * @param cipher The name of the cipher algorithm (e.g., "AES").
     * @param key    The encryption key in hexadecimal format.
     * @param iv     The initialization vector (IV) in hexadecimal format.
     */
    public void setKeyAndIv(String cipher, String key, String iv) {
        this.key = new SecretKeySpec(Hex.decode(key), cipher);
        this.iv = Hex.decode(iv);
    }

    /**
     * Sets the cipher text by decoding the provided hexadecimal string.
     * <p>
     * This method takes a hexadecimal-encoded cipher text, decodes it, and stores it for further processing.
     *
     * @param cipherText The cipher text in hexadecimal format to be decoded and stored.
     */
    public void setCipherText(String cipherText) {
        this.cipherText = Hex.decode(cipherText);
    }

    /**
     * Decrypts the encrypted text and returns the plain text.
     *
     * @return The decrypted plain text
     */
    public String decrypt() {
        try {
            if (key == null || iv == null) {
                throw new IllegalStateException("Key and IV must be set before decryption.");
            }
            IvParameterSpec ivSpec = new IvParameterSpec(iv);

            cipher.init(Cipher.DECRYPT_MODE, key, ivSpec);
            byte[] decryptedBytes = cipher.doFinal(cipherText);

            return new String(decryptedBytes, StandardCharsets.UTF_8);
        } catch (Exception e) {
            JOptionPane.showMessageDialog(null,
                    "An error occurred during decryption. Please check the encryption parameters and try again.",
                    "Decryption Error",
                    JOptionPane.ERROR_MESSAGE);
            return null;
        }
    }

    /**
     * Returns the used key.
     *
     * @return The key as a SecretKey object
     */
    public SecretKey getKey() {
        return key;
    }

    /**
     * Returns the used initialization vector (IV).
     *
     * @return The IV as a byte array
     */
    public byte[] getIv() {
        return iv;
    }
}
