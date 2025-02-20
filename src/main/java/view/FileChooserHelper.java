package view;

import javax.swing.*;
import javax.swing.filechooser.FileFilter;
import java.io.File;

/**
 * A helper class for creating and configuring a {@link JFileChooser} instance.
 * This class initializes a file chooser with a predefined default directory
 * and sets a file filter to allow only JSON files or directories.
 *
 * @author Sebastian Mustermann
 */
public class FileChooserHelper {
    public static JFileChooser getJFileChooser() {
        // Path where the file explorer should open
        File defaultDirectory = new File("C:/Users/Sebastian/Documents/FH-Dortmund/7 . Semester/" +
                "Fortgeschrittene Informationssicherheit (WPF)/Secure Text Editor/tmp");

        // Initialize the file chooser
        JFileChooser fileChooser = new JFileChooser();

        // Set the start directory of the file explorer
        fileChooser.setCurrentDirectory(defaultDirectory);

        // Set the filter for accepted file types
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
        return fileChooser;
    }
}
