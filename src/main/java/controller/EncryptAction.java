package controller;

import model.EncryptionService;
import org.bouncycastle.util.encoders.Hex;
import view.DialogFactory;
import view.TextEditor;

import javax.crypto.Cipher;
import javax.swing.*;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.util.Objects;

public class EncryptAction implements ActionListener {
    private final TextEditor textEditor;
    private final EncryptionService encryptionService = EncryptionService.getInstance();

    /**
     * Constructor
     *
     * @param textEditor The user interface with which the user interacts
     */
    public EncryptAction(TextEditor textEditor) {
        this.textEditor = textEditor;
    }

    /**
     * Handles the encryption action when triggered by the user.
     * It checks if the input text is empty and processes the encryption accordingly.
     *
     * @param e The event triggered by the user (e.g., pressing the encrypt button)
     */
    @Override
    public void actionPerformed(ActionEvent e) {
        // Get the plaintext from the text area
        String plaintext = textEditor.getTextArea().getText();

        // Check if the text area is not empty
        if (plaintext != null && !plaintext.trim().isEmpty()) {
            // Get the selected algorithm and configurations from the UI
            String algorithm = Objects.requireNonNull(textEditor.getCipherCombo().getSelectedItem()).toString();
            Integer keyLengthObject = (Integer) textEditor.getKeyLengthCombo().getSelectedItem();
            assert keyLengthObject != null;
            int keyLength = keyLengthObject;
            String blockmode = Objects.requireNonNull(textEditor.getModeCombo().getSelectedItem()).toString();
            String padding = Objects.requireNonNull(textEditor.getPaddingCombo().getSelectedItem()).toString();
            padding = padding.replaceAll("[#.\\s]", "");

            // Set encryption parameters
            encryptionService.setCipher(algorithm, blockmode, padding);
            encryptionService.setKeyLength(keyLength);

            // Get the cipher instance for encryption
            Cipher cipher = encryptionService.getCipher();

            // Check for CTS block size condition
            if (Objects.equals(blockmode, "CTS") && plaintext.length() < cipher.getBlockSize()) {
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

            // Create the dialog for associated data when GCM or CCM blockmode is selected
            if (Objects.equals(blockmode, "GCM") || Objects.equals(blockmode, "CCM")) {
                dialogTitle = "Please enter associated data for the " + blockmode + " blockmode";
                dialog = dialogFactory.createPasswordDialog(dialogTitle, "Associated data:", false);
                dialog.setVisible(true);
            }

            // Encrypt the plaintext
            byte[] ciphertext = encryptionService.encrypt(plaintext, algorithm, keyLength);

            // Set the encrypted ciphertext in the encryption service
            encryptionService.setCiphertext(ciphertext);

            // Display the encrypted text as hexadecimal in the text area
            textEditor.getTextArea().setText(Hex.toHexString(ciphertext));
        } else {
            // If the text area is empty, show a warning
            JOptionPane.showMessageDialog(textEditor,
                    "The text area is empty. There is nothing to encrypt.",
                    "Warning",
                    JOptionPane.WARNING_MESSAGE);
        }
    }
}
