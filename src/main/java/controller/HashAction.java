package controller;

import com.google.gson.Gson;
import org.bouncycastle.util.encoders.Hex;
import view.TextEditor;

import javax.crypto.*;
import javax.crypto.spec.IvParameterSpec;
import javax.swing.*;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.nio.charset.StandardCharsets;
import java.security.*;

/**
 * This class implements the action for hashing input.
 */
public class HashAction implements ActionListener {
    private final TextEditor textEditor;

    /**
     * Constructor
     *
     * @param textEditor The user interface with which the user interacts
     */
    public HashAction(TextEditor textEditor) {
        this.textEditor = textEditor;
    }

    @Override
    public void actionPerformed(ActionEvent e) {
        String plainText = textEditor.getTextArea().getText();
        if (!plainText.isEmpty()) {
            String hashMethod = (String) textEditor.getHashCombo().getSelectedItem();
            try {
                assert hashMethod != null;
                MessageDigest digest = MessageDigest.getInstance(hashMethod, "BC");
                digest.update(plainText.getBytes());
                String hashCode = Hex.toHexString(digest.digest());

                // Hard-coded encryption of the hash
                KeyGenerator kGen = KeyGenerator.getInstance("AES", "BC");
                kGen.init(256);
                SecretKey key = kGen.generateKey();
                Cipher cipher = Cipher.getInstance("AES/CBC/PKCS7Padding", "BC");

                // Generating random iv
                SecureRandom random = new SecureRandom();
                byte[] iv = new byte[cipher.getBlockSize()];
                random.nextBytes(iv);

                cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));

                String plainHash = plainText + hashCode;

                String encryptedHash = Hex.toHexString(cipher.doFinal(plainHash.getBytes(StandardCharsets.UTF_8)));

                String hkey = Hex.toHexString(key.getEncoded());
                String ivString = Hex.toHexString(iv);

                JsonDTO jsonDTO = new JsonDTO(null, null, null, hkey, ivString, null,
                        hashMethod, encryptedHash);

                Gson gson = new Gson();
                String json = gson.toJson(jsonDTO);

                SaveAction.setJson(json);

                textEditor.getTextArea().setText(plainHash);
            } catch (NoSuchAlgorithmException | NoSuchProviderException | NoSuchPaddingException |
                     InvalidAlgorithmParameterException | InvalidKeyException | IllegalBlockSizeException |
                     BadPaddingException ex) {
                throw new RuntimeException(ex);
            }
        } else {
            JOptionPane.showMessageDialog(textEditor, "Text area is empty. Nothing to encrypt.", "Warning",
                    JOptionPane.WARNING_MESSAGE);
        }
    }
}
