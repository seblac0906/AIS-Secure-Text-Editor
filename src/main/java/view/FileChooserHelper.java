package view;

import javax.swing.*;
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
    public static JFileChooser getJFileChooser(File startDir) {
        JFileChooser fileChooser = new JFileChooser(startDir);
        fileChooser.setFileFilter(new FileNameExtensionFilter("JSON files (*.json)", "json"));
        return fileChooser;
    }
}
