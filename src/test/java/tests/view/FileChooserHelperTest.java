package tests.view;

import org.junit.jupiter.api.Test;
import view.FileChooserHelper;

import javax.swing.*;
import java.io.File;

import static org.junit.jupiter.api.Assertions.*;

class FileChooserHelperTest {

    @Test
    void testJFileChooserConfiguration() {
        JFileChooser fileChooser = FileChooserHelper.getJFileChooser();

        // Überprüfen, ob das Startverzeichnis korrekt gesetzt wurde
        File expectedDirectory = new File(System.getProperty("user.home") + File.separator + "Documents" +
                File.separator + "FH-Dortmund" + File.separator + "7 . Semester" + File.separator +
                "Fortgeschrittene Informationssicherheit (WPF)" + File.separator + "Secure Text Editor" +
                File.separator + "tmp");
        assertEquals(expectedDirectory.getAbsolutePath(), fileChooser.getCurrentDirectory().getAbsolutePath());

        // Überprüfen, ob der FileFilter korrekt funktioniert
        assertNotNull(fileChooser.getFileFilter());
        assertTrue(fileChooser.getFileFilter().accept(new File("test.json")));  // Sollte akzeptiert werden
        assertFalse(fileChooser.getFileFilter().accept(new File("test.txt")));  // Sollte nicht akzeptiert werden
    }
}
