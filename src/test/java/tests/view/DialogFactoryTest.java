package tests.view;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import view.DialogFactory;
import view.TextEditor;

import javax.swing.*;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class DialogFactoryTest {

    @Test
    @Tag("ui")
    void testCreatePwAADDialog() {
        TextEditor textEditor = new TextEditor(); // Falls der Konstruktor nötig ist
        DialogFactory factory = new DialogFactory(textEditor);
        JDialog dialog = factory.createPwAADDialog("Test Dialog", "Password:", true);

        assertNotNull(dialog);
        assertEquals("Test Dialog", dialog.getTitle());

        // Prüfen, ob das Layout korrekt ist
        assertEquals(2, dialog.getContentPane().getComponentCount()); // Input-Panel + Button-Panel
    }

    @Test
    @Tag("ui")
    void testCreateHMSDialog() {
        TextEditor textEditor = new TextEditor();
        DialogFactory factory = new DialogFactory(textEditor);
        JDialog dialog = factory.createHMSDialog();

        assertNotNull(dialog);
        assertEquals("Select Hash/MAC/Signature Algorithm", dialog.getTitle());

        JComboBox<?> comboBox = (JComboBox<?>) ((JPanel) dialog.getContentPane().getComponent(0)).getComponent(1);
        assertNotNull(comboBox);
        assertEquals(4, comboBox.getItemCount()); // SHA-256, AESCMAC, HMACSHA256, SHA256withDSA
    }
}
