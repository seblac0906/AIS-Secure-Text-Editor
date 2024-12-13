package view;

import controller.*;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.swing.*;
import java.awt.*;
import java.security.Security;
import java.util.Objects;
import java.util.Set;


/**
 * This class implements the user interface of the secure text editor.
 * It enables the insertion of text, the selection of encryption parameters and the encryption/decryption of text.
 */
public class TextEditor extends JFrame {
    private final JTextArea textArea;
    private final JComboBox<String> cipherCombo;
    private final JComboBox<Integer> keySizeCombo;
    private final JComboBox<String> modeCombo;
    private final JComboBox<String> paddingCombo;
    private final JComboBox<String> hashCombo;
    private final JComboBox<String> macCombo;

    String[] ciphers = {"AES", "ChaCha20"};
    Integer[] keySizes = {128, 192, 256};
    String[] blockmodes = {"CBC", "CTS", "CTR", "CFB", "OFB"};
    String[] paddings = {"ISO7816-4 Padding", "ISO10126-2 Padding", "PKCS#7 Padding", "TBC Padding", "X9.23 Padding", "Zero Byte Padding"};

    String[] hashes = {"SHA-256"};
    String[] macs = {"AESCMAC", "HMACSHA256"};

    Set<String> streamingBlockmodes = Set.of("CTS", "CTR", "CFB", "OFB");

    private boolean wordWrap = false;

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

        JPanel ppanel = new JPanel(new BorderLayout());
        JPanel panel1 = new JPanel();
        JPanel panel2 = new JPanel();

        JLabel clabel = new JLabel("Algorithm:");
        cipherCombo = new JComboBox<>(ciphers);
        JLabel klabel = new JLabel("Key size:");
        keySizeCombo = new JComboBox<>(keySizes);
        JLabel blabel = new JLabel("Blockmode:");
        modeCombo = new JComboBox<>(blockmodes);
        JLabel plabel = new JLabel("Padding:");
        paddingCombo = new JComboBox<>(paddings);

        JLabel hlabel = new JLabel("Hash:");
        hashCombo = new JComboBox<>(hashes);
        JLabel mlabel = new JLabel("MAC:");
        macCombo = new JComboBox<>(macs);

        JButton encryptButton = new JButton("Encrypt");
        JButton decryptButton = new JButton("Decrypt");

        JButton hashButton = new JButton("Go!");
        JButton macButton = new JButton("Go!");

        panel1.add(clabel);
        panel1.add(cipherCombo);
        panel1.add(klabel);
        panel1.add(keySizeCombo);
        panel1.add(blabel);
        panel1.add(modeCombo);
        panel1.add(plabel);
        panel1.add(paddingCombo);
        panel1.add(encryptButton);
        panel1.add(decryptButton);

        panel2.add(hlabel);
        panel2.add(hashCombo);
        panel2.add(hashButton);
        panel2.add(mlabel);
        panel2.add(macCombo);
        panel2.add(macButton);

        ppanel.add(panel1, BorderLayout.NORTH);
        ppanel.add(panel2, BorderLayout.SOUTH);

        add(ppanel, BorderLayout.SOUTH);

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
                modeCombo.setEnabled(false);
                paddingCombo.setEnabled(false);
            } else {
                modeCombo.setEnabled(true);
                paddingCombo.setEnabled(true);
            }
        });
        modeCombo.addItemListener(_ -> {
            String selectedItem = (String) modeCombo.getSelectedItem();
            if (streamingBlockmodes.contains(selectedItem)) {
                paddingCombo.addItem("No Padding");
                paddingCombo.setSelectedItem("No Padding");
                paddingCombo.setEnabled(false);
            } else {
                paddingCombo.setEnabled(true);
                paddingCombo.removeItem("No Padding");
                paddingCombo.setSelectedItem("ISO7816-4 Padding");
            }
        });
        encryptButton.addActionListener(new EncryptAction(this));
        decryptButton.addActionListener(new DecryptAction(this));
        hashButton.addActionListener(new HashAction(this));
        macButton.addActionListener(new MacAction(this));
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
     * @return The TextArea object
     */
    public JTextArea getTextArea() {
        return textArea;
    }

    /**
     * Returns the drop-down menu for selecting the encryption algorithm.
     *
     * @return The ComboBox object for the algorithms
     */
    public JComboBox<String> getCipherCombo() {
        return cipherCombo;
    }

    /**
     * Returns the drop-down menu for selecting the key length.
     *
     * @return The ComboBox object for the key lengths
     */
    public JComboBox<Integer> getKeySizeCombo() {
        return keySizeCombo;
    }

    /**
     * Returns the drop-down menu for selecting the block mode.
     *
     * @return The ComboBox object for the block modes
     */
    public JComboBox<String> getModeCombo() {
        return modeCombo;
    }

    /**
     * Returns the drop-down menu for selecting the padding methods.
     *
     * @return The ComboBox object for the padding methods
     */
    public JComboBox<String> getPaddingCombo() {
        return paddingCombo;
    }

    /**
     * Returns the drop-down menu for selecting the hashing methods.
     *
     * @return The ComboBox object for the hashing methods
     */
    public JComboBox<String> getHashCombo() {
        return hashCombo;
    }

    /**
     * Returns the drop-down menu for selecting the MAC methods.
     *
     * @return The ComboBox object for the MAC methods
     */
    public JComboBox<String> getMacCombo() {
        return macCombo;
    }
}
