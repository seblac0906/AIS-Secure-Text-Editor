package model;

import org.bouncycastle.crypto.PBEParametersGenerator;
import org.bouncycastle.crypto.generators.SCrypt;
import org.bouncycastle.jcajce.spec.AEADParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.swing.*;
import java.security.*;

/**
 * This class provides encryption and decryption services.
 * It supports various encryption algorithms, block modes, and padding schemes.
 * The class follows the Singleton design pattern.
 *
 * @author Sebastian Lackhoff
 */
public class EncryptionHandler {
    // Singleton instance of the encryption handler
    private static EncryptionHandler instance;

    // Secure random number generator for cryptographic operations
    private final SecureRandom random;

    // Password used for key derivation
    private char[] keyPassword;

    // Salt used for key derivation to increase security
    private byte[] salt;

    // Length of the encryption key in bits (e.g., 128, 192, 256)
    private int keyLength;

    // Cipher instance used for encryption and decryption
    private Cipher cipher;

    // Initialization vector (IV) used for encryption
    private byte[] iv;

    // Stores the encrypted data after encryption
    private byte[] ciphertext;

    // Stores the hash algorithm used (e.g., SHA-256)
    private String hash;

    // Associated data for authenticated encryption modes like GCM/CCM
    private String associatedData;

    // Flag indicating whether data is currently encrypted
    private boolean encrypted = false;

    /**
     * Private constructor for the Singleton pattern.
     * Initializes the BouncyCastle provider for cryptographic operations.
     */
    private EncryptionHandler() {
        Security.addProvider(new BouncyCastleProvider());
        random = new SecureRandom();
    }

    /**
     * Returns the Singleton instance of the EncryptionService.
     *
     * @return the instance of the EncryptionService.
     */
    public static EncryptionHandler getInstance() {
        if (instance == null) {
            instance = new EncryptionHandler();
        }
        return instance;
    }

    // ===================== Encryption and Decryption =====================

    /**
     * Encrypts the provided plaintext using the configured encryption algorithm, block mode, and key.
     * <p>
     * If the encryption mode is GCM or CCM, an {@link GCMParameterSpec} is used instead of a standard IV.
     * Additional authenticated data (AAD) is also applied in these modes.
     * </p>
     *
     * @param input    the plaintext data to be encrypted as a byte array.
     * @param keyBytes the encryption key as a byte array.
     * @param iv       the initialization vector (IV) used for encryption. In CCM mode, a nonce may be generated instead.
     * @return the encrypted ciphertext as a byte array, or {@code null} if encryption fails.
     */
    public byte[] encrypt(byte[] input, byte[] keyBytes, byte[] iv) {
        try {
            String algorithm = getAlgorithm();

            // Create a secret key from the derived key bytes
            SecretKey key = new SecretKeySpec(keyBytes, algorithm);

            boolean cipherInitialized = false;

            if (!algorithm.equals("ChaCha20")) {
                String blockmode = cipher.getAlgorithm().split("/")[1];

                // Using the GCMParameterSpec if GCM or CCM is selected as the blockmode
                if ("GCM".equals(blockmode) || "CCM".equals(blockmode)) {
                    GCMParameterSpec spec;
                    if ("GCM".equals(blockmode)) {
                        // GCM-specific parameter specification
                        spec = new GCMParameterSpec(128, iv);
                    } else {
                        // Nonce for CCM
                        byte[] nonce = generateNonce(12);
                        spec = new GCMParameterSpec(128, nonce);
                        // Saving the nonce as the iv
//                        iv = nonce;
                    }
                    cipher.init(Cipher.ENCRYPT_MODE, key, spec);
                    cipherInitialized = true;
                }

                // Adding the associated data if GCM or CCM is selected as the blockmode
                if ("GCM".equals(blockmode) || "CCM".equals(blockmode)) {
                    cipher.updateAAD(associatedData.getBytes());
                }
            }

            // Initialize the cipher only if it hasn't been initialized already
            if (!cipherInitialized) {
                cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
            }

            // Encrypt the data
            ciphertext = cipher.doFinal(input);

            // Mark the data as encrypted
            encrypted = true;

            return ciphertext;
        } catch (Exception e) {
            JOptionPane.showMessageDialog(null,
                    "An error occurred during encryption. Please check the parameters and try again.",
                    "Encryption Error",
                    JOptionPane.ERROR_MESSAGE);
            return null;
        }
    }

    /**
     * Decrypts the provided ciphertext using the configured encryption algorithm, block mode, and key.
     * <p>
     * If the encryption mode was GCM or CCM, an {@link AEADParameterSpec} is used instead of a standard IV.
     * The method ensures that authenticated encryption modes verify the integrity of the data before returning the result.
     * </p>
     *
     * @param input    the encrypted ciphertext as a byte array.
     * @param keyBytes the decryption key as a byte array.
     * @param iv       the initialization vector (IV) that was used during encryption.
     * @return the decrypted plaintext as a byte array, or {@code null} if decryption fails.
     */
    public byte[] decrypt(byte[] input, byte[] keyBytes, byte[] iv) {
        try {
            String algorithm = getAlgorithm();

            // Create a secret key for decryption
            SecretKey key = new SecretKeySpec(keyBytes, algorithm);

            boolean cipherInitialized = false;

            if (!algorithm.equals("ChaCha20")) {
                String blockmode = cipher.getAlgorithm().split("/")[1];

                // Using the GCMParameterSpec if GCM or CCM is selected as the blockmode
                if ("GCM".equals(blockmode) || "CCM".equals(blockmode)) {
                    // AEAD-specific parameter for authenticated encryption
                    AEADParameterSpec spec = new AEADParameterSpec(iv, 128, associatedData.getBytes());
                    cipher.init(Cipher.DECRYPT_MODE, key, spec);
                    cipherInitialized = true;
                }
            }

            // Initialize the cipher only if it hasn't been initialized already
            if (!cipherInitialized) {
                cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(iv));
            }

            // Decrypt the ciphertext
            byte[] plaintextBytes = cipher.doFinal(input);

            // Mark the data as decrypted
            encrypted = false;

            // Return the plaintext as a byte array
            return plaintextBytes;
        } catch (Exception e) {
            JOptionPane.showMessageDialog(null,
                    "An error occurred during decryption. Please check the encryption parameters and try again.",
                    "Decryption Error",
                    JOptionPane.ERROR_MESSAGE);
            return null;
        }
    }

    // ===================== Hash and MAC Computation =====================

    /**
     * Computes the hash of the provided data using the specified algorithm.
     *
     * @param algorithm the hash algorithm (e.g., "SHA-256").
     * @param data      the data to be hashed.
     * @return the computed hash as a byte array.
     */
    public byte[] computeHash(String algorithm, byte[] data) {
        try {
            MessageDigest digest = MessageDigest.getInstance(algorithm, "BC"); // Get MessageDigest instance for the algorithm
            return digest.digest(data); // Compute the hash
        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * Computes the Message Authentication Code (MAC) for the provided data using the specified algorithm and secret key.
     *
     * @param algorithm the MAC algorithm (e.g., "HMACSHA256").
     * @param key       the secret key used to compute the MAC.
     * @param data      the data to compute the MAC for.
     * @return the computed MAC as a byte array.
     */
    public byte[] computeMac(String algorithm, SecretKey key, byte[] data) {
        try {
            Mac mac = Mac.getInstance(algorithm, "BC"); // Get Mac instance for the algorithm

            mac.init(key); // Initialize the MAC with the secret key

            mac.update(data); // Update the MAC with the data

            return mac.doFinal(); // Compute and return the MAC
        } catch (NoSuchAlgorithmException | NoSuchProviderException | InvalidKeyException e) {
            throw new RuntimeException(e);
        }
    }

    // ===================== Key and Salt Generation =====================

    /**
     * Generates a random salt for the password-based key derivation function (PBKDF).
     * The salt is used to randomize the key derivation process.
     *
     * @return a byte array containing the generated salt.
     */
    public byte[] generateSalt() {
        byte[] salt = new byte[23];
        // Populate the salt array with random bytes
        random.nextBytes(salt);
        return salt;
    }

    /**
     * Generates a password-based key using the SCrypt key derivation function.
     * The key is generated using the password and the provided salt.
     *
     * @param salt      the salt to use for key derivation.
     * @param keyLength the desired length of the generated key in bits.
     * @return the generated key as a byte array.
     */
    public byte[] generateKey(byte[] salt, int keyLength) {
        int costParameter = (int) Math.pow(2, 16); // 65536 iterations
        int blocksize = 2; // 128-byte blocks
        int parallelization = 4; // 4 parallelization factors

        // Generate password-based key with SCrypt
        return bcSCRYPT(keyPassword, salt, costParameter, blocksize, parallelization, keyLength);
    }

    /**
     * Calculates a derived key using the SCrypt key derivation function from the Bouncy Castle library.
     *
     * @param password             the password input as a character array.
     * @param salt                 the salt value used in the key derivation.
     * @param costParameter        the cost parameter for the derivation (e.g., 2^16).
     * @param blocksize            the blocksize parameter for SCrypt (e.g., 8).
     * @param parallelizationParam the parallelization factor for SCrypt (e.g., 4).
     * @param keyLength            the desired key length in bits.
     * @return the derived key as a byte array.
     */
    public byte[] bcSCRYPT(char[] password, byte[] salt,
                           int costParameter, int blocksize,
                           int parallelizationParam, int keyLength) {
        return SCrypt.generate(
                PBEParametersGenerator.PKCS5PasswordToUTF8Bytes(password),
                salt, costParameter, blocksize, parallelizationParam,
                keyLength / 8); // Generate the SCrypt key
    }

    // ===================== Cipher, IV and Nonce Configuration =====================

    /**
     * Configures the Cipher instance with the specified algorithm, block mode, and padding scheme.
     *
     * @param algorithm the encryption algorithm (e.g., "AES").
     * @param mode      the block algorithm mode (e.g., "CBC").
     * @param padding   the padding scheme (e.g., "PKCS7Padding").
     * @throws RuntimeException if the specified algorithm, mode, or padding is invalid or unavailable.
     */
    public void setCipher(String algorithm, String mode, String padding) {
        try {
            if (algorithm.equals("ChaCha20")) {
                this.cipher = Cipher.getInstance(algorithm, "BC");
            } else {
                this.cipher = Cipher.getInstance(algorithm + "/" + mode + "/" + padding, "BC");
            }
        } catch (NoSuchAlgorithmException | NoSuchPaddingException | NoSuchProviderException e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * Generates an initialization vector (IV) for encryption or decryption.
     * The IV adds randomness to the encryption process to ensure identical plaintexts produce different ciphertexts.
     *
     * @return a byte array containing the generated IV.
     */
    public byte[] generateIv() {
        int blocksize;
        if (getAlgorithm().equals("ChaCha20")) {
            blocksize = 12;
        } else {
            blocksize = this.cipher != null ? this.cipher.getBlockSize() : 16;
        }
        byte[] iv = new byte[blocksize]; // Generate an IV of appropriate block size
        random.nextBytes(iv); // Populate the IV with random bytes
        return iv;
    }

    /**
     * Generates a nonce of a specified length for authenticated encryption algorithms like GCM or CCM.
     * The length must be between 7 and 13 bytes.
     *
     * @param nonceLength the length of the nonce to be generated (between 7 and 13 bytes).
     * @return a byte array containing the generated nonce.
     */
    public byte[] generateNonce(int nonceLength) {
        if (nonceLength < 7 || nonceLength > 13) {
            throw new IllegalArgumentException("Nonce length must be between 7 and 13 bytes.");
        }

        byte[] nonce = new byte[nonceLength];  // Generate the nonce with the specified length
        random.nextBytes(nonce);  // Fill the nonce with random bytes
        return nonce;
    }

    // ===================== Getters and Setters =====================

    /**
     * Retrieves the name of the cryptographic algorithm used by the cipher.
     * <p>
     * If the algorithm is "ChaCha20", it returns the full algorithm name.
     * Otherwise, it extracts and returns the base algorithm name before any mode or padding details.
     * </p>
     *
     * @return the algorithm name as a {@code String}.
     */
    public String getAlgorithm() {
        if (cipher.getAlgorithm().equals("ChaCha20")) {
            return cipher.getAlgorithm();
        }
        return cipher.getAlgorithm().split("/")[0];
    }

    /**
     * Returns the current Cipher instance.
     *
     * @return the Cipher instance.
     */
    public Cipher getCipher() {
        return cipher;
    }

    /**
     * Returns the current salt used in encryption.
     *
     * @return the salt as a byte array.
     */
    public byte[] getSalt() {
        return salt;
    }

    /**
     * Sets the salt.
     *
     * @param salt the salt as a byte array.
     */
    public void setSalt(byte[] salt) {
        this.salt = salt;
    }

    /**
     * Returns the current initialization vector (IV) used in encryption.
     *
     * @return the IV as a byte array.
     */
    public byte[] getIv() {
        return iv;
    }

    /**
     * Sets the initialization vector (IV).
     *
     * @param iv the initialization vector (IV) as a byte array.
     */
    public void setIv(byte[] iv) {
        this.iv = iv;
    }

    /**
     * Sets the password to be used for key derivation.
     *
     * @param keyPassword the password as a character array.
     */
    public void setKeyPassword(char[] keyPassword) {
        this.keyPassword = keyPassword;
    }

    /**
     * Returns the current Hash, MAC or Signature algorithm.
     *
     * @return the current hash, MAC or signature algorithm.
     */
    public String getHash() {
        return hash;
    }

    /**
     * Sets the hash, MAC or signature algorithm.
     *
     * @param hash the hash, MAC or signature algorithm.
     */
    public void setHash(String hash) {
        this.hash = hash;
    }

    /**
     * Returns the current ciphertext.
     * The ciphertext is the encrypted data that was generated during the encryption process.
     *
     * @return the current ciphertext as a byte array.
     */
    public byte[] getCiphertext() {
        return ciphertext;
    }

    /**
     * Sets the ciphertext.
     * This method is used to set the encrypted data (ciphertext) after encryption.
     *
     * @param ciphertext the encrypted data as a byte array.
     */
    public void setCiphertext(byte[] ciphertext) {
        this.ciphertext = ciphertext;
    }

    /**
     * Returns the current key length.
     * The key length determines the size of the encryption key (e.g., 128, 192, 256 bits for AES).
     *
     * @return the current key length (as int) in bits.
     */
    public int getKeyLength() {
        return keyLength;
    }

    /**
     * Sets the key length.
     * This method sets the desired key length for encryption. The key length typically
     * depends on the encryption algorithm being used.
     *
     * @param keyLength the desired key length (as int) in bits.
     */
    public void setKeyLength(int keyLength) {
        this.keyLength = keyLength;
    }

    /**
     * Returns whether the data is currently encrypted.
     * This method checks if the encryption process has been completed.
     *
     * @return {@code true} if the data has been encrypted, {@code false} otherwise.
     */
    public boolean getIsEncrypted() {
        return encrypted;
    }

    /**
     * Sets the encryption status of the data.
     * This method allows updating whether the data is considered encrypted.
     *
     * @param encrypted {@code true} if the data is encrypted, {@code false} otherwise.
     */
    public void setIsEncrypted(boolean encrypted) {
        this.encrypted = encrypted;
    }

    /**
     * Sets the associated data for encryption (for algorithms like GCM or CCM).
     *
     * @param associatedData the associated data as a String.
     */
    public void setAssociatedData(String associatedData) {
        this.associatedData = associatedData;
    }
}
