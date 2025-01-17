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
 */
public class OpenAction implements ActionListener {
    private final TextEditor textEditor;
    private final EncryptionHandler encryptionHandler = EncryptionHandler.getInstance();
    private final Gson gson = new Gson();

    /**
     * Constructor
     *
     * @param textEditor The user interface with which the user interacts
     */
    public OpenAction(TextEditor textEditor) {
        this.textEditor = textEditor;
    }

    /**
     * Click event for opening an encrypted file.
     * Opens a file dialog and loads the content of the file into the text area.
     *
     * @param e The event to be processed
     */
    @Override
    public void actionPerformed(ActionEvent e) {
        JFileChooser fileChooser = getJFileChooser();

        if (fileChooser.showOpenDialog(textEditor) == JFileChooser.APPROVE_OPTION) {
            try (BufferedReader reader = new BufferedReader(new FileReader(fileChooser.getSelectedFile()))) {
                StringBuilder content = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null) {
                    content.append(line);
                }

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

                // Variable to check the digest
                String tmpHash = null;

                if (Objects.equals(hash, "SHA-256")) {
                    // Apply Hash (SHA-256) to check data integrity
                    if (plaintext != null) {
                        tmpHash = Hex.toHexString(encryptionHandler.computeHash(hash, plaintext.getBytes()));
                    } else {
                        tmpHash = Hex.toHexString(encryptionHandler.computeHash(hash, ciphertext.getBytes()));
                    }
                } else if (Objects.equals(hash, "AESCMAC") || Objects.equals(hash, "HMACSHA256")) {
                    // Creating a dialog for the password request
                    DialogFactory dialogFactory = new DialogFactory(textEditor);
                    String dialogTitle = "Enter the password for the MAC";
                    JDialog pdialog = dialogFactory.createPasswordDialog(dialogTitle, "Password:", true);

                    // Show the password dialog
                    pdialog.setVisible(true);

                    // Apply MAC (AESCMAC or HMACSHA256) to check data integrity
                    byte[] keyBytes = encryptionHandler.generateKey(Hex.decode(macSalt), 256);
                    SecretKey key = new SecretKeySpec(keyBytes, hash);

                    if (plaintext != null) {
                        tmpHash = Hex.toHexString(encryptionHandler.computeMac(hash, key, plaintext.getBytes()));
                    } else {
                        tmpHash = Hex.toHexString(encryptionHandler.computeMac(hash, key, ciphertext.getBytes()));
                    }
                }

                // Check if data is manipulated
                if (hashcode != null && !hashcode.equals(tmpHash)) {
                    JOptionPane.showMessageDialog(textEditor,
                            "The file could not be opened. The data has been manipulated.",
                            "Error opening file",
                            JOptionPane.ERROR_MESSAGE);
                    return;
                }

                // Sets the decryption parameters for possible decryption
                if (ciphertext != null) {
                    encryptionHandler.setSalt(Hex.decode(salt));
                    encryptionHandler.setKeyLength(keyLength);
                    encryptionHandler.setCipher(algorithm, blockmode, padding);
                    encryptionHandler.setIv(Hex.decode(iv));
                    encryptionHandler.setAssociatedData(associatedData);
                }

                // Writes the data into the textarea
                textEditor.getTextArea().setText(Objects.requireNonNullElse(plaintext, ciphertext));
            } catch (IOException ex) {
                // If there is an error opening or reading the file
                JOptionPane.showMessageDialog(textEditor,
                        "The file could not be opened. Please check if the file exists and if you have the " +
                                "necessary permissions.",
                        "Error opening file",
                        JOptionPane.ERROR_MESSAGE);
            } catch (Exception ex) {
                // Error processing the file (e.g., parsing errors)
                JOptionPane.showMessageDialog(textEditor,
                        "There was a problem processing the file. Ensure the file is in the correct format.",
                        "Error processing file",
                        JOptionPane.ERROR_MESSAGE);
            }
        }
    }
}
