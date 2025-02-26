package model;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.*;
import java.security.spec.KeySpec;

/**
 * This class provides methods for generating and verifying digital signatures using DSA with SHA-256.
 * It also supports key pair generation and public key creation from key specifications.
 *
 * @author Sebastian Lackhoff
 */
public class SignatureHandler {

    /**
     * Constructs a new SignatureHandler and adds the Bouncy Castle security provider
     * to ensure support for cryptographic algorithms.
     */
    public SignatureHandler() {
        Security.addProvider(new BouncyCastleProvider());
    }

    /**
     * Generates a digital signature for the given data using the specified private key.
     *
     * @param input      the data to sign.
     * @param privateKey the private key used for signing.
     * @return the generated digital signature as a byte array.
     * @throws GeneralSecurityException if an error occurs during the signing process.
     */
    public byte[] signData(byte[] input, PrivateKey privateKey) throws GeneralSecurityException {
        Signature signature = Signature.getInstance("SHA256withDSA");
        signature.initSign(privateKey);
        signature.update(input);
        return signature.sign();
    }

    /**
     * Verifies a digital signature against the given data using the corresponding public key.
     *
     * @param input        the original data.
     * @param encSignature the digital signature to verify (Base64-encoded).
     * @param publicKey    the public key used for verification.
     * @return true if the signature is valid, false otherwise.
     * @throws GeneralSecurityException if an error occurs during the verification process.
     */
    public boolean verifySignature(byte[] input, byte[] encSignature, PublicKey publicKey)
            throws GeneralSecurityException {
        Signature signature = Signature.getInstance("SHA256withDSA");
        signature.initVerify(publicKey);
        signature.update(input);
        return signature.verify(encSignature);
    }

    /**
     * Generates a new RSA key pair (private and public key).
     *
     * @return a new KeyPair containing the private and public key.
     * @throws NoSuchAlgorithmException If the RSA algorithm is not available.
     */
    public KeyPair generateKeyPair() throws GeneralSecurityException {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("DSA", "BC");
        keyGen.initialize(3072);
        return keyGen.generateKeyPair();
    }

    /**
     * Return a public key for algorithm built from the details in keySpec.
     *
     * @param algorithm the algorithm the key specification is for.
     * @param keySpec   a key specification holding details of the public key.
     * @return a PublicKey for algorithm
     */
    public PublicKey createPublicKey(String algorithm, KeySpec keySpec) throws GeneralSecurityException {
        KeyFactory keyFactory = KeyFactory.getInstance(algorithm, "BC");
        return keyFactory.generatePublic(keySpec);
    }
}
