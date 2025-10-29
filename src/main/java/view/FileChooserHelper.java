package view;

import javax.swing.*;
import javax.swing.filechooser.FileFilter;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.io.File;

/**
 * A helper class for creating and configuring a {@link JFileChooser} instance.
 * This class initializes a file chooser with a predefined default directory
 * and sets a file filter to allow only JSON files or directories.
 *
 * @author Sebastian Lackhoff
 */
public class FileChooserHelper {
    public static JFileChooser getJFileChooser() {
        // Path where the file explorer should open
        File defaultDirectory = new File(System.getProperty("user.home") + File.separator + "Documents" +
                File.separator + "FH-Dortmund" + File.separator + "7 . Semester" + File.separator +
                "Fortgeschrittene Informationssicherheit (WPF)" + File.separator + "Secure Text Editor" +
                File.separator + "tmp");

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

    public static JFileChooser getJFileChooser(File startDir) {
        JFileChooser fileChooser = new JFileChooser(startDir);
        fileChooser.setFileFilter(new FileNameExtensionFilter("JSON files", "json"));
        return fileChooser;
    }
}
