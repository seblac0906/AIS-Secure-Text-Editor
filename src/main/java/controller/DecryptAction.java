package controller;

import model.EncryptionService;
import view.TextEditor;

import javax.swing.*;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;

/**
 * This class implements the action for decrypting text.
 */
public class DecryptAction implements ActionListener {
    private final TextEditor textEditor;

    /**
     * Constructor
     *
     * @param textEditor The user interface with which the user interacts
     */
    public DecryptAction(TextEditor textEditor) {
        this.textEditor = textEditor;
    }

    /**
     * Click event for decrypting text.
     * Decrypts the current text in the text area and displays the plain text.
     *
     * @param e The event to be processed
     */
    @Override
    public void actionPerformed(ActionEvent e) {
        String text = textEditor.getTextArea().getText();
        if (!text.isEmpty()) {
            String decryptedText = EncryptionService.getInstance().decrypt();
            textEditor.getTextArea().setText(decryptedText);
        } else {
            JOptionPane.showMessageDialog(textEditor, "Text area is empty. Nothing to decrypt.", "Warning", JOptionPane.WARNING_MESSAGE);
        }
    }
}
