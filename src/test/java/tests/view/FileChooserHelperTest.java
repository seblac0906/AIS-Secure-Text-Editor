package tests.view;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import view.FileChooserHelper;

import javax.swing.*;
import java.io.File;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class FileChooserHelperTest {

    @TempDir
    Path tempDir;

    @Test
    void testJFileChooserConfiguration() {
        JFileChooser fileChooser = FileChooserHelper.getJFileChooser(tempDir.toFile());

        assertEquals(tempDir.toFile().getAbsolutePath(), fileChooser.getCurrentDirectory().getAbsolutePath());

        assertNotNull(fileChooser.getFileFilter());
        assertTrue(fileChooser.getFileFilter().accept(new File("test.json")));
        assertFalse(fileChooser.getFileFilter().accept(new File("test.txt")));
    }
}
