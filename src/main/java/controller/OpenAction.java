package controller;

import com.google.gson.Gson;
import model.EncryptionHandler;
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
     * @param textEditor The user interface with which the user interacts.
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
     * @param e The event triggered by the user (e.g., pressing the open button).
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
                EncryptionData encryptionData = gson.fromJson(content.toString(), EncryptionData.class);

                String plaintext = encryptionData.plaintext();
                String salt = encryptionData.salt();
                String algorithm = encryptionData.algorithm();
                Integer keyLength = encryptionData.keyLength();
                String blockmode = encryptionData.blockmode();
                String padding = encryptionData.padding();
                String iv = encryptionData.iv();
                String ciphertext = encryptionData.ciphertext();
                String macSalt = encryptionData.macSalt();
                String hash = encryptionData.hash();
                String hashcode = encryptionData.hashcode();
                String associatedData = encryptionData.associatedData();

                // Variable to check the hash value for integrity
                String tmpHash = null;

                // Check the hash or MAC to ensure data integrity
                if (Objects.equals(hash, "SHA-256")) {
                    if (plaintext != null) {
                        tmpHash = Hex.toHexString(encryptionHandler.computeHash(hash, plaintext.getBytes()));
                    } else {
                        tmpHash = Hex.toHexString(encryptionHandler.computeHash(hash, ciphertext.getBytes()));
                    }
                } else if (Objects.equals(hash, "AESCMAC") || Objects.equals(hash, "HMACSHA256")) {
                    // Request password for MAC computation
                    DialogFactory dialogFactory = new DialogFactory(textEditor);
                    String dialogTitle = "Enter the password for the MAC";
                    JDialog pdialog = dialogFactory.createPasswordDialog(dialogTitle, "Password:", true);
                    pdialog.setVisible(true);

                    byte[] keyBytes = encryptionHandler.generateKey(Hex.decode(macSalt), 256);
                    SecretKey key = new SecretKeySpec(keyBytes, hash);

                    if (plaintext != null) {
                        tmpHash = Hex.toHexString(encryptionHandler.computeMac(hash, key, plaintext.getBytes()));
                    } else {
                        tmpHash = Hex.toHexString(encryptionHandler.computeMac(hash, key, ciphertext.getBytes()));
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
                        "The file could not be opened. Please check if the file exists and if you have the necessary permissions.",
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
