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
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.Objects;

import static view.FileChooserHelper.getJFileChooser;

/**
 * This class implements the action for saving an encrypted text or plain text to a file.
 * It prompts the user to select a file, then saves the encrypted content in JSON format.
 * It also handles the computation of MAC or hash for the selected algorithm.
 *
 * @author Sebastian Mustermann
 */
public class SaveAction implements ActionListener {
    private final TextEditor textEditor;
    private final EncryptionHandler encryptionHandler = EncryptionHandler.getInstance();
    private final Gson gson = new Gson();

    /**
     * Constructor for the SaveAction class.
     *
     * @param textEditor the user interface with which the user interacts.
     */
    public SaveAction(TextEditor textEditor) {
        this.textEditor = textEditor;
    }

    /**
     * Handles the event of saving the encrypted text (or plain text) to a file.
     * It opens a file dialog for the user to choose a location to save the file.
     * The content is saved as a JSON string, which includes encryption metadata if applicable.
     *
     * @param e the event triggered by the user (e.g., pressing the save button).
     */
    @Override
    public void actionPerformed(ActionEvent e) {
        // Get the content of the text area
        String content = textEditor.getTextArea().getText();
        String algorithm = Objects.requireNonNull(textEditor.getCipherCombo().getSelectedItem()).toString();
        Integer keyLengthObject = (Integer) textEditor.getKeyLengthCombo().getSelectedItem();
        assert keyLengthObject != null;
        int keyLength = keyLengthObject;
        String blockmode = Objects.requireNonNull(textEditor.getModeCombo().getSelectedItem()).toString();
        String padding = Objects.requireNonNull(textEditor.getPaddingCombo().getSelectedItem()).toString();
        padding = padding.replaceAll("[#.\\s]", "");

        // Open the Hash/MAC/Signature selection dialog
        DialogFactory dialogFactory = new DialogFactory(textEditor);
        JDialog hmsdialog = dialogFactory.createHMSDialog();
        hmsdialog.setVisible(true);

        String macSalt = null;
        String hash = null;
        String hashcode = null;
        String signature = null;
        String signaturePublicKey = null;
        String signaturePrivateKey = null;

        // After the dialog, check which algorithm was chosen
        if (encryptionHandler.getHash() != null) {
            hash = encryptionHandler.getHash(); // Get selected hash/mac method
            if (hash.equals("SHA-256")) {
                // Apply SHA-256 hash
                hashcode = Hex.toHexString(encryptionHandler.computeHash(hash, content.getBytes()));
            } else if (hash.equals("AESCMAC") || hash.equals("HMACSHA256")) {
                // Apply MAC (AESCMAC or HMACSHA256)
                byte[] salt = encryptionHandler.generateSalt();
                byte[] keyBytes = encryptionHandler.generateKey(salt, 256);
                macSalt = Hex.toHexString(salt);
                SecretKey key = new SecretKeySpec(keyBytes, algorithm);
                hashcode = Hex.toHexString(encryptionHandler.computeMac(hash, key, content.getBytes()));
            } else {
                // Apply digital signature (SHA256withDSA)
                SignatureHandler signatureHandler = new SignatureHandler();
                try {
                    // Creating a key pair
                    KeyPair keyPair = signatureHandler.generateKeyPair();
                    signaturePublicKey = Hex.toHexString(keyPair.getPublic().getEncoded());
                    signaturePrivateKey = Hex.toHexString(keyPair.getPrivate().getEncoded());
                    signature = Hex.toHexString(signatureHandler.signData(content.getBytes(), keyPair.getPrivate()));
                } catch (GeneralSecurityException ex) {
                    throw new RuntimeException(ex);
                }
            }
        }

        EncryptionDataPublic encryptionDataPublic;
        String json;

        // Generating the JSON string to save
        if (encryptionHandler.isEncrypted()) {
            // Handle encrypted content
            String salt = Hex.toHexString(encryptionHandler.getSalt());
            String iv = Hex.toHexString(encryptionHandler.getIv());
            String associatedData = encryptionHandler.getAssociatedData();
            String ciphertext = Hex.toHexString(encryptionHandler.getCiphertext());
            encryptionDataPublic = new EncryptionDataPublic(null, salt, algorithm, keyLength, blockmode,
                    padding, iv, ciphertext, macSalt, hash, hashcode, associatedData, signature, signaturePublicKey);
        } else {
            // Handle plain text
            encryptionDataPublic = new EncryptionDataPublic(content, null, null, null,
                    null, null, null, null, macSalt, hash, hashcode, null,
                    signature, signaturePublicKey);
        }
        json = gson.toJson(encryptionDataPublic);

        // Open a file chooser dialog for the user to select the file location for the public encryption data
        JFileChooser fileChooser = getJFileChooser();

        // If the user selects a file to save
        if (fileChooser.showSaveDialog(textEditor) == JFileChooser.APPROVE_OPTION) {
            try {
                File selectedFile = fileChooser.getSelectedFile();

                // Ensure the file has a ".json" extension
                if (!selectedFile.getName().toLowerCase().endsWith(".json")) {
                    selectedFile = new File(selectedFile.getAbsolutePath() + ".json");
                }

                // Write the JSON content to the selected file
                try (BufferedWriter writer = new BufferedWriter(new FileWriter(selectedFile))) {
                    if (!content.isEmpty()) {
                        writer.write(json);
                    }
                    // Show a success message if the file is saved successfully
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

                // Only save a private file if it has been signed
                if (signature != null && !signature.isEmpty()) {
                    // Storage location for the private encryption data file
                    String privateDir = System.getProperty("user.home") + "/Documents/FH-Dortmund/7 . Semester/" +
                            "Fortgeschrittene Informationssicherheit (WPF)/Secure Text Editor/tmp/secret_data";
                    File privateDirectory = new File(privateDir);

                    // Generate file name (matching the public JSON file)
                    File privateFile = new File(privateDirectory, selectedFile.getName().replace(".json", "_private.json"));

                    // Create private encryption data
                    EncryptionDataPrivate encryptionDataPrivate = new EncryptionDataPrivate(signaturePrivateKey);

                    // Conversion to JSON
                    json = gson.toJson(encryptionDataPrivate);

                    // Save private JSON data
                    try (BufferedWriter privateWriter = new BufferedWriter(new FileWriter(privateFile))) {
                        privateWriter.write(json);
                    } catch (Exception ex) {
                        JOptionPane.showMessageDialog(textEditor,
                                "An error occurred while saving the private encryption data.",
                                "Error",
                                JOptionPane.ERROR_MESSAGE);
                    }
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
