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
 * This class handles the encryption action in the text editor.
 * When triggered, it collects the user-selected encryption parameters,
 * prompts the user for necessary inputs (e.g., password, associated data),
 * and performs the encryption.
 *
 * @author Sebastian Mustermann
 */
public class EncryptAction implements ActionListener {
    private final TextEditor textEditor;
    private final EncryptionHandler encryptionHandler = EncryptionHandler.getInstance();

    /**
     * Constructor for the EncryptAction class.
     *
     * @param textEditor The user interface with which the user interacts.
     */
    public EncryptAction(TextEditor textEditor) {
        this.textEditor = textEditor;
    }

    /**
     * Handles the encryption action when triggered by the user.
     * It checks if the input text is empty, retrieves encryption settings,
     * prompts the user for a password and associated data (if required),
     * and then encrypts the text.
     *
     * @param e The event triggered by the user (e.g., pressing the encrypt button).
     */
    @Override
    public void actionPerformed(ActionEvent e) {
        // Get the plaintext from the text area
        byte[] plaintext = textEditor.getTextArea().getText().getBytes(StandardCharsets.UTF_8);

        // Check if the text area is not empty
        if (plaintext.length != 0) {
            // Get the selected algorithm and configurations from the UI
            String algorithm = Objects.requireNonNull(textEditor.getCipherCombo().getSelectedItem()).toString();
            Integer keyLengthObject = (Integer) textEditor.getKeyLengthCombo().getSelectedItem();
            assert keyLengthObject != null;
            int keyLength = keyLengthObject;
            String blockmode = Objects.requireNonNull(textEditor.getModeCombo().getSelectedItem()).toString();
            String padding = Objects.requireNonNull(textEditor.getPaddingCombo().getSelectedItem()).toString();
            padding = padding.replaceAll("[#.\\s]", "");

            // Set encryption parameters
            encryptionHandler.setCipher(algorithm, blockmode, padding);
            encryptionHandler.setKeyLength(keyLength);

            // Get the cipher instance for encryption
            Cipher cipher = encryptionHandler.getCipher();

            /*
              In Cipher Text Stealing (CTS) mode, the input length must be at least the block size.
              If the input length is smaller than the block size, the encryption cannot proceed.
             */
            if (Objects.equals(blockmode, "CTS") && plaintext.length < cipher.getBlockSize()) {
                JOptionPane.showMessageDialog(null,
                        "For CTS mode and " + algorithm + ", the given input has to be at least "
                                + cipher.getBlockSize() + " digits long. Please check the input and try again.",
                        "Warning",
                        JOptionPane.WARNING_MESSAGE);
                return;
            }

            // Create the password dialog for the encryption key
            DialogFactory dialogFactory = new DialogFactory(textEditor);
            String dialogTitle = "Enter a password for a key";
            JDialog dialog = dialogFactory.createPasswordDialog(dialogTitle, "Password:", true);
            dialog.setVisible(true);

            // If the password request is canceled, the entire encryption is canceled
            if (dialogFactory.isDialogCancelled()) {
                return;
            }

            /*
              If the selected block mode is GCM or CCM, the user must enter associated data.
              A new dialog is shown to collect this input.
             */
            if (Objects.equals(blockmode, "GCM") || Objects.equals(blockmode, "CCM")) {
                dialogTitle = "Please enter associated data for the " + blockmode + " blockmode";
                dialog = dialogFactory.createPasswordDialog(dialogTitle, "Associated data:", false);
                dialog.setVisible(true);
            }

            // Generate a random salt
            byte[] salt = encryptionHandler.generateSalt();
            encryptionHandler.setSalt(salt);

            // Derive the key using the salt
            byte[] keyBytes = encryptionHandler.generateKey(salt, keyLength);

            // Generate an initialization vector
            byte[] iv = encryptionHandler.generateIv();
            encryptionHandler.setIv(iv);

            // Encrypt the plaintext
            byte[] ciphertext = encryptionHandler.encrypt(plaintext, keyBytes, iv);

            // Store the encrypted ciphertext
            encryptionHandler.setCiphertext(ciphertext);

            // Display the encrypted text as a hexadecimal string in the text area
            textEditor.getTextArea().setText(Hex.toHexString(ciphertext));
        } else {
            // If the text area is empty, show a warning message
            JOptionPane.showMessageDialog(textEditor,
                    "The text area is empty. There is nothing to encrypt.",
                    "Warning",
                    JOptionPane.WARNING_MESSAGE);
        }
    }
}
