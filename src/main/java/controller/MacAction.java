package controller;

import view.TextEditor;

import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;

public class MacAction implements ActionListener {
    private final TextEditor textEditor;

    /**
     * Constructor
     *
     * @param textEditor The user interface with which the user interacts
     */
    public MacAction(TextEditor textEditor) {
        this.textEditor = textEditor;
    }

    @Override
    public void actionPerformed(ActionEvent e) {
        textEditor.getTextArea().setText("TBD");
    }
}
