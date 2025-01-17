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
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.util.Objects;

import static view.FileChooserHelper.getJFileChooser;

/**
 * This class implements the action for saving an encrypted text to a file.
 */
public class SaveAction implements ActionListener {
    private final TextEditor textEditor;
    private final EncryptionHandler encryptionHandler = EncryptionHandler.getInstance();
    private final Gson gson = new Gson();

    /**
     * Constructor
     *
     * @param textEditor The user interface with which the user interacts
     */
    public SaveAction(TextEditor textEditor) {
        this.textEditor = textEditor;
    }

    /**
     * Click event for saving an encrypted text to a file.
     * Opens a file dialog to choose a file and saves the JSON string.
     *
     * @param e The event to be processed
     */
    @Override
    public void actionPerformed(ActionEvent e) {
        String content = textEditor.getTextArea().getText();
        String algorithm = Objects.requireNonNull(textEditor.getCipherCombo().getSelectedItem()).toString();
        Integer keyLengthObject = (Integer) textEditor.getKeyLengthCombo().getSelectedItem();
        assert keyLengthObject != null;
        int keyLength = keyLengthObject;
        String blockmode = Objects.requireNonNull(textEditor.getModeCombo().getSelectedItem()).toString();
        String padding = Objects.requireNonNull(textEditor.getPaddingCombo().getSelectedItem()).toString();
        padding = padding.replaceAll("[#.\\s]", "");

        // Open the Hash/MAC selection dialog
        DialogFactory dialogFactory = new DialogFactory(textEditor);
        JDialog hmdialog = dialogFactory.createHashMacDialog();
        hmdialog.setVisible(true);

        String macSalt = null;
        String hash = null;
        String hashcode = null;

        // After the dialog, check which algorithm was chosen
        if (encryptionHandler.getHash() != null) {
            hash = encryptionHandler.getHash(); // Get selected hash/mac method
            if (hash.equals("SHA-256")) {
                // Apply SHA-256 hash
                hashcode = Hex.toHexString(encryptionHandler.computeHash(hash, content.getBytes()));
            } else {
                // Apply MAC (AESCMAC or HMACSHA256)
                byte[] salt = encryptionHandler.generateSalt();
                byte[] keyBytes = encryptionHandler.generateKey(salt, 256);
                macSalt = Hex.toHexString(salt);
                SecretKey key = new SecretKeySpec(keyBytes, algorithm);
                hashcode = Hex.toHexString(encryptionHandler.computeMac(hash, key, content.getBytes()));
            }
        }

        EncryptionData encryptionData;
        String json;

        // Generating the JSON-file
        if (encryptionHandler.isEncrypted()) {
            String salt = Hex.toHexString(encryptionHandler.getSalt());
            String iv = Hex.toHexString(encryptionHandler.getIv());
            String associatedData = encryptionHandler.getAssociatedData();
            String ciphertext = Hex.toHexString(encryptionHandler.getCiphertext());
            encryptionData = new EncryptionData(null, salt, algorithm, keyLength, blockmode, padding, iv, ciphertext,
                    macSalt, hash, hashcode, associatedData);
        } else {
            // Handle plain text
            encryptionData = new EncryptionData(content, null, null, null, null, null,
                    null, null, macSalt, hash, hashcode, null);
        }
        json = gson.toJson(encryptionData);

        JFileChooser fileChooser = getJFileChooser();

        if (fileChooser.showSaveDialog(textEditor) == JFileChooser.APPROVE_OPTION) {
            try {
                File selectedFile = fileChooser.getSelectedFile();

                if (!selectedFile.getName().toLowerCase().endsWith(".json")) {
                    selectedFile = new File(selectedFile.getAbsolutePath() + ".json");
                }

                try (BufferedWriter writer = new BufferedWriter(new FileWriter(selectedFile))) {
                    String plainText = textEditor.getTextArea().getText();
                    if (!plainText.isEmpty()) {
                        writer.write(json);
                    }
                    // Show a confirmation if the save was successful
                    JOptionPane.showMessageDialog(textEditor,
                            "The file has been saved successfully.",
                            "Success",
                            JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    // Show an error message if writing to the file fails
                    JOptionPane.showMessageDialog(textEditor,
                            "An error occurred while saving the file. Please try again.",
                            "Error",
                            JOptionPane.ERROR_MESSAGE);
                }
            } catch (Exception ex) {
                // Show an error message if selecting or processing the file fails
                JOptionPane.showMessageDialog(textEditor,
                        "An error occurred while selecting the file. Please check the file and try again.",
                        "Error",
                        JOptionPane.ERROR_MESSAGE);
            }
        }
    }
}
