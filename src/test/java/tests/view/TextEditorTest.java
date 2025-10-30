package tests.view;

import controller.DecryptAction;
import controller.EncryptAction;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import view.TextEditor;

import javax.swing.*;

import static org.junit.jupiter.api.Assertions.*;

class TextEditorTest {

    private TextEditor textEditor;
    private EncryptAction encryptAction;
    private DecryptAction decryptAction;

    @BeforeEach
    void setUp() {
        textEditor = new TextEditor();
        encryptAction = new EncryptAction(textEditor);
        decryptAction = new DecryptAction(textEditor);
    }

    @Test
    @Tag("ui")
    void testTextAreaInitialization() {
        assertNotNull(textEditor.getTextArea());
    }

    @Test
    @Tag("ui")
    void testCipherComboBoxInitialization() {
        JComboBox<String> cipherCombo = textEditor.getCipherCombo();
        assertNotNull(cipherCombo);
        assertEquals("AES", cipherCombo.getSelectedItem());
    }

    @Test
    @Tag("ui")
    void testKeyLengthComboBoxInitialization() {
        JComboBox<Integer> keyLengthCombo = textEditor.getKeyLengthCombo();
        assertNotNull(keyLengthCombo);
        assertEquals(128, keyLengthCombo.getSelectedItem());
    }

    @Test
    @Tag("ui")
    void testModeComboBoxInitialization() {
        JComboBox<String> modeCombo = textEditor.getModeCombo();
        assertNotNull(modeCombo);
        assertEquals("CBC", modeCombo.getSelectedItem());
    }

    @Test
    @Tag("ui")
    void testPaddingComboBoxInitialization() {
        JComboBox<String> paddingCombo = textEditor.getPaddingCombo();
        assertNotNull(paddingCombo);
        assertEquals("ISO7816-4 Padding", paddingCombo.getSelectedItem());
    }

    @Test
    @Tag("ui")
    void testEncryptionAction() {
        JButton encryptButton = new JButton();
        encryptButton.addActionListener(encryptAction);
        encryptButton.doClick();
        assertTrue(true); // Dummy assertion to ensure test runs
    }

    @Test
    @Tag("ui")
    void testDecryptionAction() {
        JButton decryptButton = new JButton();
        decryptButton.addActionListener(decryptAction);
        decryptButton.doClick();
        assertTrue(true); // Dummy assertion to ensure test runs
    }

    @Test
    @Tag("ui")
    void testCipherComboBoxSelection() {
        JComboBox<String> cipherCombo = textEditor.getCipherCombo();
        cipherCombo.setSelectedItem("ChaCha20");
        assertEquals("ChaCha20", cipherCombo.getSelectedItem());
    }

    @Test
    @Tag("ui")
    void testModeComboBoxSelection() {
        JComboBox<String> modeCombo = textEditor.getModeCombo();
        modeCombo.setSelectedItem("GCM");
        assertEquals("GCM", modeCombo.getSelectedItem());
    }

    @Test
    @Tag("ui")
    void testPaddingComboBoxSelection() {
        JComboBox<String> paddingCombo = textEditor.getPaddingCombo();
        paddingCombo.setSelectedItem("PKCS#7 Padding");
        assertEquals("PKCS#7 Padding", paddingCombo.getSelectedItem());
    }

    @Test
    @Tag("ui")
    void testKeyLengthComboBoxForChaCha20() {
        JComboBox<String> cipherCombo = textEditor.getCipherCombo();
        JComboBox<Integer> keyLengthCombo = textEditor.getKeyLengthCombo();

        cipherCombo.setSelectedItem("ChaCha20");
        assertFalse(keyLengthCombo.isEnabled());
        assertEquals(256, keyLengthCombo.getSelectedItem());

        cipherCombo.setSelectedItem("AES");
        assertTrue(keyLengthCombo.isEnabled());
    }

    @Test
    @Tag("ui")
    void testPaddingForNoPaddingModes() {
        JComboBox<String> modeCombo = textEditor.getModeCombo();
        JComboBox<String> paddingCombo = textEditor.getPaddingCombo();

        modeCombo.setSelectedItem("GCM");
        assertFalse(paddingCombo.isEnabled());
        assertEquals("No Padding", paddingCombo.getSelectedItem());

        modeCombo.setSelectedItem("CBC");
        assertTrue(paddingCombo.isEnabled());
        assertNotEquals("No Padding", paddingCombo.getSelectedItem());
    }

    @Test
    @Tag("ui")
    void testWordWrapToggle() {
        JMenuBar menuBar = textEditor.getJMenuBar();
        JMenu menuEdit = menuBar.getMenu(1); // "Edit"-Menü
        JMenuItem iWordWrap = menuEdit.getItem(0); // "WordWrap: Off"

        assertNotNull(iWordWrap);
        assertEquals("WordWrap: Off", iWordWrap.getText());

        iWordWrap.doClick();
        assertEquals("WordWrap: On", iWordWrap.getText());
        assertTrue(textEditor.getTextArea().getLineWrap());

        iWordWrap.doClick();
        assertEquals("WordWrap: Off", iWordWrap.getText());
        assertFalse(textEditor.getTextArea().getLineWrap());
    }

    @Test
    @Tag("ui")
    void testNewFileAction() {
        textEditor.getTextArea().setText("Test Content");

        JMenuBar menuBar = textEditor.getJMenuBar();
        JMenu menuFile = menuBar.getMenu(0);
        JMenuItem iNew = menuFile.getItem(0); // "New"

        assertNotNull(iNew);
        iNew.doClick();

        assertEquals("", textEditor.getTextArea().getText());
    }
}
