package controller;

import model.EncryptionHandler;
import org.bouncycastle.util.encoders.Hex;
import view.DialogFactory;
import view.TextEditor;

import javax.swing.*;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;

public class DecryptAction implements ActionListener {
    private final TextEditor textEditor;
    private final EncryptionHandler encryptionHandler = EncryptionHandler.getInstance();

    /**
     * Constructor
     *
     * @param textEditor The user interface with which the user interacts
     */
    public DecryptAction(TextEditor textEditor) {
        this.textEditor = textEditor;
    }

    @Override
    public void actionPerformed(ActionEvent e) {
        // Get the plaintext from the text area
        String plaintext = textEditor.getTextArea().getText();

        // Check if the text area is not empty
        if (plaintext != null && !plaintext.trim().isEmpty()) {
            // Creating a dialog for the password request
            DialogFactory dialogFactory = new DialogFactory(textEditor);
            String dialogTitle = "Enter the password for the decryption";
            JDialog pdialog = dialogFactory.createPasswordDialog(dialogTitle, "Password:", true);
            pdialog.setVisible(true);

            byte[] salt = encryptionHandler.getSalt();
            int keyLength = encryptionHandler.getKeyLength();

            byte[] key = encryptionHandler.generateKey(salt, keyLength);

            byte[] ciphertext = Hex.decode(textEditor.getTextArea().getText());
            String algorithm = encryptionHandler.getCipher().getAlgorithm();
            byte[] iv = encryptionHandler.getIv();

            plaintext = encryptionHandler.decrypt(ciphertext, key, algorithm, iv);

            textEditor.getTextArea().setText(plaintext);
        } else {
            // If the text area is empty, show a warning
            JOptionPane.showMessageDialog(textEditor,
                    "The text area is empty. There is nothing to decrypt.",
                    "Warning",
                    JOptionPane.WARNING_MESSAGE);
        }
    }
}
