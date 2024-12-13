package controller;

import view.TextEditor;

import javax.swing.*;
import javax.swing.filechooser.FileFilter;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;

/**
 * This class implements the action for saving an encrypted text to a file.
 */
public class SaveAction implements ActionListener {
    private final TextEditor textEditor;
    private static String JSON;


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
        JFileChooser fileChooser = new JFileChooser();

        fileChooser.setFileFilter(new FileFilter() {
            @Override
            public boolean accept(File f) {
                return f.isDirectory() || f.getName().toLowerCase().endsWith(".json");
            }

            @Override
            public String getDescription() {
                return "JSON-Dateien (*.json)";
            }
        });

        if (fileChooser.showSaveDialog(textEditor) == JFileChooser.APPROVE_OPTION) {
            try {
                File selectedFile = fileChooser.getSelectedFile();

                if (!selectedFile.getName().toLowerCase().endsWith(".json")) {
                    selectedFile = new File(selectedFile.getAbsolutePath() + ".json");
                }

                try (BufferedWriter writer = new BufferedWriter(new FileWriter(selectedFile))) {
                    String plainText = textEditor.getTextArea().getText();
                    if (!plainText.isEmpty()) {
                        writer.write(JSON);
                    }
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

    /**
     * Sets the JSON string that will be saved.
     *
     * @param json The JSON string to be saved
     */
    public static void setJson(String json) {
        JSON = json;
    }
}
