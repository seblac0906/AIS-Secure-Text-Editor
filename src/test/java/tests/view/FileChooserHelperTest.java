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
        File expectedDirectory = new File("C:/Users/Sebastian/Documents/FH-Dortmund/7 . Semester/" +
                "Fortgeschrittene Informationssicherheit (WPF)/Secure Text Editor/tmp");
        assertEquals(expectedDirectory.getAbsolutePath(), fileChooser.getCurrentDirectory().getAbsolutePath());

        // Überprüfen, ob der FileFilter korrekt funktioniert
        assertNotNull(fileChooser.getFileFilter());
        assertTrue(fileChooser.getFileFilter().accept(new File("test.json")));  // Sollte akzeptiert werden
        assertFalse(fileChooser.getFileFilter().accept(new File("test.txt")));  // Sollte nicht akzeptiert werden
    }
}
