package controller;

import com.google.gson.Gson;
import model.EncryptionHandler;
import model.SignatureHandler;
import org.bouncycastle.util.encoders.Hex;
import view.DialogFactory;
import view.TextEditor;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.swing.*;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Objects;

import static view.FileChooserHelper.getJFileChooser;

/**
 * This class implements the action for opening an encrypted file.
 * It handles the process of opening the file, validating its integrity using hash or MAC,
 * and displaying the content (either plaintext or ciphertext) in the text editor.
 *
 * @author Sebastian Mustermann
 */
public class OpenAction implements ActionListener {
    private final TextEditor textEditor;
    private final EncryptionHandler encryptionHandler = EncryptionHandler.getInstance();
    private final Gson gson = new Gson();

    /**
     * Constructor for the OpenAction class.
     *
     * @param textEditor the user interface with which the user interacts.
     */
    public OpenAction(TextEditor textEditor) {
        this.textEditor = textEditor;
    }

    /**
     * Handles the event for opening an encrypted file.
     * It opens a file dialog, reads the content of the selected file,
     * checks the integrity of the data using hash or MAC,
     * and displays the content in the text area.
     *
     * @param e the event triggered by the user (e.g., pressing the open button).
     */
    @Override
    public void actionPerformed(ActionEvent e) {
        JFileChooser fileChooser = getJFileChooser();

        // If the user selects a file to open
        if (fileChooser.showOpenDialog(textEditor) == JFileChooser.APPROVE_OPTION) {
            try (BufferedReader reader = new BufferedReader(new FileReader(fileChooser.getSelectedFile()))) {
                StringBuilder content = new StringBuilder();
                String line;

                // Read the entire content of the file
                while ((line = reader.readLine()) != null) {
                    content.append(line);
                }

                // Parse the content into an EncryptionData object
                EncryptionDataPublic encryptionDataPublic =
                        gson.fromJson(content.toString(), EncryptionDataPublic.class);

                String plaintext = encryptionDataPublic.plaintext();
                String salt = encryptionDataPublic.salt();
                String algorithm = encryptionDataPublic.algorithm();
                Integer keyLength = encryptionDataPublic.keyLength();
                String blockmode = encryptionDataPublic.blockmode();
                String padding = encryptionDataPublic.padding();
                String iv = encryptionDataPublic.iv();
                String ciphertext = encryptionDataPublic.ciphertext();
                String macSalt = encryptionDataPublic.macSalt();
                String hash = encryptionDataPublic.hash();
                String hashcode = encryptionDataPublic.hashcode();
                String associatedData = encryptionDataPublic.associatedData();
                String signature = encryptionDataPublic.signature();
                String signaturePublicKey = encryptionDataPublic.signaturePublicKey();

                // Variable to check the Hash/MAC value for integrity
                String tmpHash = null;
                boolean validSignature = true;

                // Check whether data has been hashed, MACed or signed
                if (hash != null) {
                    if (Objects.equals(hash, "SHA-256")) {
                        // Hash check
                        // Distinction between plain text and cipher text
                        if (plaintext != null) {
                            tmpHash = Hex.toHexString(encryptionHandler.computeHash(hash, plaintext.getBytes()));
                        } else {
                            tmpHash = Hex.toHexString(encryptionHandler.computeHash(hash, ciphertext.getBytes()));
                        }
                    } else if (Objects.equals(hash, "AESCMAC") || Objects.equals(hash, "HMACSHA256")) {
                        // MAC check
                        // Request password for MAC computation
                        DialogFactory dialogFactory = new DialogFactory(textEditor);
                        String dialogTitle = "Enter the password for the MAC";
                        JDialog passwordDialog =
                                dialogFactory.createPasswordDialog(dialogTitle, "Password:", true);
                        passwordDialog.setVisible(true);

                        byte[] keyBytes = encryptionHandler.generateKey(Hex.decode(macSalt), 256);
                        SecretKey key = new SecretKeySpec(keyBytes, hash);

                        // Distinction between plain text and cipher text
                        if (plaintext != null) {
                            tmpHash = Hex.toHexString(encryptionHandler.computeMac(hash, key, plaintext.getBytes()));
                        } else {
                            tmpHash = Hex.toHexString(encryptionHandler.computeMac(hash, key, ciphertext.getBytes()));
                        }
                    } else {
                        // Signature check
                        SignatureHandler signatureHandler = new SignatureHandler();

                        String signatureAlgorithm = hash.split("with")[1];

                        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(Hex.decode(signaturePublicKey), hash);
                        PublicKey publicKey = signatureHandler.createPublicKey(signatureAlgorithm, keySpec);

                        // Distinction between plain text and cipher text
                        if (plaintext != null) {
                            validSignature = signatureHandler.verifySignature(
                                    plaintext.getBytes(), Hex.decode(signature), publicKey);
                        } else {
                            validSignature = signatureHandler.verifySignature(
                                    ciphertext.getBytes(), Hex.decode(signature), publicKey);
                        }
                    }
                }

                // If the hash doesn't match, show an error and prevent further processing
                if (hashcode != null && !hashcode.equals(tmpHash)) {
                    JOptionPane.showMessageDialog(textEditor,
                            "The file could not be opened. The data has been manipulated.",
                            "Error opening file",
                            JOptionPane.ERROR_MESSAGE);
                    return;
                }

                // If the hash doesn't match, show an error and prevent further processing
                if (!validSignature) {
                    JOptionPane.showMessageDialog(textEditor,
                            "The file could not be opened. The signature could not be verified.",
                            "Error opening file",
                            JOptionPane.ERROR_MESSAGE);
                    return;
                }

                // Set the decryption parameters if ciphertext is present
                if (ciphertext != null) {
                    encryptionHandler.setSalt(Hex.decode(salt));
                    encryptionHandler.setKeyLength(keyLength);
                    encryptionHandler.setCipher(algorithm, blockmode, padding);
                    encryptionHandler.setIv(Hex.decode(iv));
                    encryptionHandler.setAssociatedData(associatedData);
                }

                // Display the content (either plaintext or ciphertext) in the text area
                textEditor.getTextArea().setText(Objects.requireNonNullElse(plaintext, ciphertext));
            } catch (IOException ex) {
                // Show an error message if there is an issue opening or reading the file
                JOptionPane.showMessageDialog(textEditor,
                        "The file could not be opened. Please check if the file exists and if you have the " +
                                "necessary permissions.",
                        "Error opening file",
                        JOptionPane.ERROR_MESSAGE);
            } catch (Exception ex) {
                // Handle other errors (e.g., parsing errors)
                JOptionPane.showMessageDialog(textEditor,
                        "There was a problem processing the file. Ensure the file is in the correct format.",
                        "Error processing file",
                        JOptionPane.ERROR_MESSAGE);
            }
        }
    }
}
