package view;

import controller.DecryptAction;
import controller.EncryptAction;
import controller.OpenAction;
import controller.SaveAction;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.swing.*;
import java.awt.*;
import java.security.Security;
import java.util.Objects;
import java.util.Set;


/**
 * This class implements the user interface of the secure text editor.
 * It enables the insertion of text, the selection of encryption parameters and the encryption/decryption of text.
 *
 * @author Sebastian Mustermann
 */
public class TextEditor extends JFrame {
    // Text area for user input and displaying text
    private final JTextArea textArea;

    // Dropdown menu for selecting the encryption algorithm
    private final JComboBox<String> cipherCombo;

    // Dropdown menu for selecting the key size
    private final JComboBox<Integer> keyLengthCombo;

    // Dropdown menu for selecting the block mode
    private final JComboBox<String> modeCombo;

    // Dropdown menu for selecting the padding method
    private final JComboBox<String> paddingCombo;

    // Available encryption algorithms
    String[] ciphers = {"AES", "ChaCha20"};

    // Possible key sizes (only relevant for AES)
    Integer[] keyLengths = {128, 192, 256};

    // Block modes for block ciphers
    String[] blockmodes = {"CBC", "CTS", "CTR", "CFB", "OFB", "GCM", "CCM"};

    // Padding methods for block ciphers
    String[] paddings = {"ISO7816-4 Padding", "ISO10126-2 Padding", "PKCS#7 Padding", "TBC Padding", "X9.23 Padding",
            "Zero Byte Padding"};

    // Block modes that do not require padding
    Set<String> noPaddingBlockmodes = Set.of("CTS", "CTR", "CFB", "OFB", "GCM", "CCM");

    // Flag to track whether word wrap is enabled
    private boolean wordWrap = false;

    // Flag to track whether "No Padding" has been added to the padding dropdown
    private boolean noPaddingAdded = false;

    /**
     * Constructor that initializes the user interface of the text editor.
     * Sets the window size, layout and adds all components.
     */
    public TextEditor() {
        setTitle("Secure Text Editor");
        setSize(800, 600);
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLayout(new BorderLayout());

        textArea = new JTextArea();
        add(new JScrollPane(textArea, JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED, JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED), BorderLayout.CENTER);
        textArea.setFont(new Font("Consolas", Font.PLAIN, 16));

        JMenuBar menuBar = new JMenuBar();
        setJMenuBar(menuBar);
        JMenu menuFile = new JMenu("File");
        menuBar.add(menuFile);
        JMenu menuEdit = new JMenu("Edit");
        menuBar.add(menuEdit);

        JMenuItem iNew, iOpen, iSave, iExit, iWordWrap;
        iNew = new JMenuItem("New");
        iOpen = new JMenuItem("Open");
        iSave = new JMenuItem("Save");
        iExit = new JMenuItem("Exit");
        iWordWrap = new JMenuItem("WordWrap: Off");
        menuFile.add(iNew);
        menuFile.add(iOpen);
        menuFile.add(iSave);
        menuFile.add(iExit);
        menuEdit.add(iWordWrap);

        JPanel panel = new JPanel();

        JLabel clabel = new JLabel("Algorithm:");
        cipherCombo = new JComboBox<>(ciphers);
        JLabel kslabel = new JLabel("Key size:");
        keyLengthCombo = new JComboBox<>(keyLengths);
        JLabel blabel = new JLabel("Blockmode:");
        modeCombo = new JComboBox<>(blockmodes);
        JLabel plabel = new JLabel("Padding:");
        paddingCombo = new JComboBox<>(paddings);

        JButton encryptButton = new JButton("Encrypt");
        JButton decryptButton = new JButton("Decrypt");

        panel.add(clabel);
        panel.add(cipherCombo);
        panel.add(kslabel);
        panel.add(keyLengthCombo);
        panel.add(blabel);
        panel.add(modeCombo);
        panel.add(plabel);
        panel.add(paddingCombo);
        panel.add(encryptButton);
        panel.add(decryptButton);

        // Add the panel to the bottom of the window
        add(panel, BorderLayout.SOUTH);

        // Menu item actions
        iNew.addActionListener(_ -> textArea.setText(""));
        iSave.addActionListener(new SaveAction(this));
        iOpen.addActionListener(new OpenAction(this));
        iExit.addActionListener(_ -> System.exit(0));
        iWordWrap.addActionListener(_ -> {
            if (wordWrap) {
                textArea.setLineWrap(false);
                iWordWrap.setText("WordWrap: Off");
            } else {
                textArea.setLineWrap(true);
                iWordWrap.setText("WordWrap: On");
            }
            wordWrap = !wordWrap;
        });
        cipherCombo.addItemListener(_ -> {
            if (Objects.equals(cipherCombo.getSelectedItem(), "ChaCha20")) {
                keyLengthCombo.setSelectedItem(256);
                keyLengthCombo.setEnabled(false);
                modeCombo.setEnabled(false);
                paddingCombo.setEnabled(false);
            } else {
                keyLengthCombo.setEnabled(true);
                modeCombo.setEnabled(true);
                paddingCombo.setEnabled(true);
            }
        });
        modeCombo.addItemListener(_ -> {
            String selectedItem = (String) modeCombo.getSelectedItem();
            if (noPaddingBlockmodes.contains(selectedItem)) {
                if (!noPaddingAdded) {
                    paddingCombo.addItem("No Padding");
                    paddingCombo.setSelectedItem("No Padding");
                    paddingCombo.setEnabled(false);
                    noPaddingAdded = true;
                }
            } else {
                paddingCombo.setEnabled(true);
                paddingCombo.removeItem("No Padding");
                paddingCombo.setSelectedItem("ISO7816-4 Padding");
                noPaddingAdded = false;
            }
        });
        encryptButton.addActionListener(new EncryptAction(this));
        decryptButton.addActionListener(new DecryptAction(this));
    }

    /**
     * Entry point of the application. Initializes the TextEditor and displays the window.
     *
     * @param args Command line arguments
     */
    public static void main(String[] args) {
        Security.addProvider(new BouncyCastleProvider());
        SwingUtilities.invokeLater(() -> {
            TextEditor editor = new TextEditor();
            editor.setVisible(true);
        });
    }

    /**
     * Returns the text field in which the user can enter the text.
     *
     * @return the TextArea object
     */
    public JTextArea getTextArea() {
        return textArea;
    }

    /**
     * Returns the drop-down menu for selecting the encryption algorithm.
     *
     * @return the ComboBox object for the algorithms
     */
    public JComboBox<String> getCipherCombo() {
        return cipherCombo;
    }

    /**
     * Returns the drop-down menu for selecting the key length.
     *
     * @return the ComboBox object for the key lengths
     */
    public JComboBox<Integer> getKeyLengthCombo() {
        return keyLengthCombo;
    }

    /**
     * Returns the drop-down menu for selecting the block mode.
     *
     * @return the ComboBox object for the block modes
     */
    public JComboBox<String> getModeCombo() {
        return modeCombo;
    }

    /**
     * Returns the drop-down menu for selecting the padding methods.
     *
     * @return the ComboBox object for the padding methods
     */
    public JComboBox<String> getPaddingCombo() {
        return paddingCombo;
    }
}
