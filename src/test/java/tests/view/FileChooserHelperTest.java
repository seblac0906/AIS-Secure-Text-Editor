package tests.view;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import view.FileChooserHelper;

import javax.swing.*;
import java.io.File;
import java.io.IOException;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class FileChooserHelperTest {

    @TempDir
    Path tempDir;

    @Test
    void testJFileChooserConfiguration() throws IOException {
        JFileChooser fileChooser = FileChooserHelper.getJFileChooser(tempDir.toFile());

        assertEquals(tempDir.toFile().getCanonicalPath(), fileChooser.getCurrentDirectory().getCanonicalPath());

        assertNotNull(fileChooser.getFileFilter());
        assertTrue(fileChooser.getFileFilter().accept(new File("test.json")));
        assertFalse(fileChooser.getFileFilter().accept(new File("test.txt")));
    }
}
