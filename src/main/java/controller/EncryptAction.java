package controller;

import com.google.gson.Gson;
import model.EncryptionService;
import org.bouncycastle.util.encoders.Hex;
import view.TextEditor;

import javax.swing.*;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.util.Optional;

/**
 * This class implements the action for encrypting text.
 */
public class EncryptAction implements ActionListener {
    private final TextEditor textEditor;

    /**
     * Constructor
     *
     * @param textEditor The user interface with which the user interacts
     */
    public EncryptAction(TextEditor textEditor) {
        this.textEditor = textEditor;
    }

    /**
     * Click event for encrypting text.
     * Encrypts the text from the text area and displays the encrypted text.
     *
     * @param e The event to be processed
     */
    @Override
    public void actionPerformed(ActionEvent e) {
        String plainText = textEditor.getTextArea().getText();
        if (!plainText.isEmpty()) {
            String cipher = (String) textEditor.getCipherCombo().getSelectedItem();
            int keySize = (int) Optional.ofNullable(textEditor.getKeySizeCombo().getSelectedItem()).orElse(256);
            String blockmode = (String) textEditor.getModeCombo().getSelectedItem();
            String padding = (String) textEditor.getPaddingCombo().getSelectedItem();

            assert padding != null;
            padding = padding.trim().replace("#", "").replace(" ", "");

            EncryptionService encryptionService = EncryptionService.getInstance();
            String encryptedText = encryptionService.encrypt(plainText, cipher, keySize, blockmode, padding);

            if (encryptedText != null) {
                String key = Hex.toHexString(encryptionService.getKey().getEncoded());
                String iv = Hex.toHexString(encryptionService.getIv());

                JsonDTO jsonDTO = new JsonDTO(cipher, blockmode, padding, key, iv, encryptedText, null,
                        null);

                Gson gson = new Gson();
                String json = gson.toJson(jsonDTO);

                SaveAction.setJson(json);

                textEditor.getTextArea().setText(encryptedText);
            }
        } else {
            JOptionPane.showMessageDialog(textEditor, "Text area is empty. Nothing to encrypt.", "Warning",
                    JOptionPane.WARNING_MESSAGE);
        }
    }
}
