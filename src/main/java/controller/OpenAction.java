package controller;

import com.google.gson.Gson;
import model.EncryptionService;
import org.bouncycastle.util.encoders.Hex;
import view.TextEditor;

import javax.swing.*;
import javax.swing.filechooser.FileFilter;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.security.MessageDigest;

/**
 * This class implements the action for opening an encrypted file.
 */
public class OpenAction implements ActionListener {
    private final TextEditor textEditor;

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
        JFileChooser fileChooser = new JFileChooser();

        fileChooser.setFileFilter(new FileFilter() {
            @Override
            public boolean accept(File f) {
                return f.isDirectory() || f.getName().toLowerCase().endsWith(".txt") ||
                        f.getName().toLowerCase().endsWith(".json");
            }

            @Override
            public String getDescription() {
                return "Text- und JSON-Dateien (*.txt, *.json)";
            }
        });

        if (fileChooser.showOpenDialog(textEditor) == JFileChooser.APPROVE_OPTION) {
            try (BufferedReader reader = new BufferedReader(new FileReader(fileChooser.getSelectedFile()))) {
                StringBuilder content = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null) {
                    content.append(line).append("\n");
                }

                EncryptionService encryptionService = EncryptionService.getInstance();
                Gson gson = new Gson();
                JsonDTO jsonDTO = gson.fromJson(content.toString(), JsonDTO.class);

                String cipher = jsonDTO.cipher();
                String blockmode = jsonDTO.blockmode();
                String padding = jsonDTO.padding();
                String key = jsonDTO.key();
                String iv = jsonDTO.iv();
                String encryptedText = jsonDTO.encryptedText();
                String hashMethod = jsonDTO.hashMethod();
                String hash = jsonDTO.hash();

                // Checking, if the data in the file is hashes or not
                if (hash != null) {
                    encryptionService.setCipher("AES", "CBC", "PKCS7Padding");
                    encryptionService.setKeyAndIv("AES", key, iv);
                    encryptionService.setCipherText(hash);
                    String decryptedText = encryptionService.decrypt();

                    // 256 Bits = 64 Hex digits
                    String plainText = decryptedText.substring(0, decryptedText.length() - 64);
                    String hashCode = decryptedText.substring(decryptedText.length() - 64);

                    MessageDigest digest = MessageDigest.getInstance(hashMethod, "BC");
                    digest.update(plainText.getBytes());

                    String tmpHash = Hex.toHexString(digest.digest());

                    if (MessageDigest.isEqual(hashCode.getBytes(), tmpHash.getBytes())) {
                        textEditor.getTextArea().setText(plainText);
                    } else {
                        throw new IndexOutOfBoundsException();
                    }
                } else {
                    EncryptionService.getInstance().setCipher(cipher, blockmode, padding);
                    EncryptionService.getInstance().setKeyAndIv(cipher, key, iv);
                    EncryptionService.getInstance().setCipherText(encryptedText);
                    textEditor.getTextArea().setText(jsonDTO.encryptedText());
                }
            } catch (IndexOutOfBoundsException ex) {
                // If the plain text was manipulated
                JOptionPane.showMessageDialog(textEditor,
                        "The file could not be opened. The plain text has been manipulated.",
                        "Error opening file",
                        JOptionPane.ERROR_MESSAGE);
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
