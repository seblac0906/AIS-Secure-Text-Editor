package controller;

import model.EncryptionHandler;
import org.bouncycastle.util.encoders.Hex;
import view.DialogFactory;
import view.TextEditor;

import javax.crypto.Cipher;
import javax.swing.*;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * This class handles the decryption action in the text editor.
 * When triggered, it retrieves the encrypted data from the text area,
 * prompts the user for the password, and then performs the decryption.
 *
 * @author Sebastian Lackhoff
 */
public class DecryptAction implements ActionListener {
    private final TextEditor textEditor;
    private final EncryptionHandler encryptionHandler = EncryptionHandler.getInstance();

    /**
     * Constructor for the DecryptAction class.
     *
     * @param textEditor The user interface with which the user interacts.
     */
    public DecryptAction(TextEditor textEditor) {
        this.textEditor = textEditor;
    }

    /**
     * Handles the decryption action when triggered by the user.
     * It retrieves the encrypted text, prompts the user for a password,
     * generates the decryption key, and performs the decryption process.
     *
     * @param e The event triggered by the user (e.g., pressing the decrypt button).
     */
    @Override
    public void actionPerformed(ActionEvent e) {
        // Get the ciphertext from the text area
        String ciphertext = textEditor.getTextArea().getText();

        // Check if the text area is not empty
        if (ciphertext != null && !ciphertext.trim().isEmpty()) {
            if (encryptionHandler.getIsEncrypted()) {
                // Creating a dialog to request the password for decryption
                DialogFactory dialogFactory = new DialogFactory(textEditor);
                String dialogTitle = "Enter the password for the decryption";
                JDialog pdialog = dialogFactory.createPwAADDialog(dialogTitle, "Password:", true);
                pdialog.setVisible(true);

                // If the password request is canceled, the entire decryption is canceled
                if (dialogFactory.isDialogCancelled()) {
                    return;
                }

                Cipher cipher = encryptionHandler.getCipher();

                if(!cipher.getAlgorithm().equals("ChaCha20")) {
                    String blockmode = cipher.getAlgorithm().split("/")[1];

                    // If the selected block mode is GCM or CCM, the user must enter associated data.
                    if (Objects.equals(blockmode, "GCM") || Objects.equals(blockmode, "CCM")) {
                        dialogTitle = "Please enter associated data for the " + blockmode + " blockmode";
                        JDialog dialog = dialogFactory.createPwAADDialog(dialogTitle, "Associated data:", false);
                        dialog.setVisible(true);
                    }
                }

                // Retrieve the necessary information for decryption
                byte[] salt = encryptionHandler.getSalt();
                int keyLength = encryptionHandler.getKeyLength();

                // Generate the decryption key using the password, salt, and key length
                byte[] key = encryptionHandler.generateKey(salt, keyLength);

                // Decode the ciphertext from the text area
                byte[] ciphertextBytes = Hex.decode(ciphertext);

                // Get the IV (Initialization Vector) used for encryption
                byte[] iv = encryptionHandler.getIv();

                // Decrypt the ciphertext and get the plaintext
                byte[] plaintextBytes = encryptionHandler.decrypt(ciphertextBytes, key, iv);

                // Convert the plain text bytes into a string
                String plaintext = new String(plaintextBytes, StandardCharsets.UTF_8);

                // Set the decrypted plaintext back into the text area
                textEditor.getTextArea().setText(plaintext);
            } else {
                // If the text area is empty, show a warning message
                JOptionPane.showMessageDialog(textEditor,
                        "The text is not encrypted. There is nothing to decrypt.",
                        "Warning",
                        JOptionPane.WARNING_MESSAGE);
            }
        } else {
            // If the text area is empty, show a warning message
            JOptionPane.showMessageDialog(textEditor,
                    "The text area is empty. There is nothing to decrypt.",
                    "Warning",
                    JOptionPane.WARNING_MESSAGE);
        }
    }
}
