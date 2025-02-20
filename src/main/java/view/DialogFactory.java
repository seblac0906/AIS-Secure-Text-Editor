package view;

import model.EncryptionHandler;

import javax.swing.*;
import java.awt.*;
import java.util.Objects;

/**
 * A factory class for creating various dialog windows used in the application.
 * This class provides methods to create password input dialogs and hash/MAC selection dialogs.
 * The dialogs are modal and designed to be used in conjunction with the {@link TextEditor} class.
 *
 * @author Sebastian Lackhoff
 */
public class DialogFactory {

    private final TextEditor textEditor;
    private final EncryptionHandler encryptionHandler = EncryptionHandler.getInstance();

    private boolean dialogCancelled = false;

    /**
     * Constructs a DialogFactory with a reference to the main text editor window.
     *
     * @param textEditor the parent window for the dialogs.
     */
    public DialogFactory(TextEditor textEditor) {
        this.textEditor = textEditor;
    }

    /**
     * Creates a password input dialog with an optional password field.
     * The dialog can be used for both password input and general text input, depending on the parameters.
     *
     * @param title            the title of the dialog.
     * @param label            the label describing the input field (e.g., "Password:").
     * @param isPasswordDialog if {@code true}, the input field will be a password field; otherwise, it will be a text
     *                         field.
     * @return a configured JDialog instance.
     */
    public JDialog createPwAADDialog(String title, String label, boolean isPasswordDialog) {
        JDialog dialog = new JDialog(textEditor, title, true);
        dialog.setLayout(new BorderLayout());
        dialog.setSize(400, 105);

        // Create the label
        JLabel plabel = new JLabel(label);

        // Declare a variable of type JTextComponent
        JComponent inputField;

        // Use different field types based on whether it's a password dialog or associated data dialog
        if (Objects.equals(label, "Password:")) {
            inputField = new JPasswordField(25);
        } else {
            inputField = new JTextField(25);
        }
        inputField.setPreferredSize(new Dimension(200, 27)); // Adjust preferred size

        // Create a panel to hold the label and password field
        JPanel inputPanel = new JPanel();
        inputPanel.setLayout(new FlowLayout(FlowLayout.LEFT)); // Align components to the left
        inputPanel.add(plabel);
        inputPanel.add(inputField);

        // Add the input panel to the center of the dialog
        dialog.add(inputPanel, BorderLayout.CENTER);

        // Create a panel for the buttons
        JPanel buttonPanel = getButtonPanel(inputField, dialog, isPasswordDialog);

        // Add the button panel to the SOUTH area (bottom) of the dialog
        dialog.add(buttonPanel, BorderLayout.SOUTH);

        // Position the dialog relative to the main window
        dialog.setLocationRelativeTo(textEditor);

        return dialog;
    }

    /**
     * Creates a button panel with OK and Cancel buttons for the password input dialog.
     * The OK button validates input and forwards the entered data to the {@link EncryptionHandler}.
     *
     * @param inputField       the input field (password or text).
     * @param dialog           the dialog to be closed when a button is clicked.
     * @param isPasswordDialog if {@code true}, input is handled as a password; otherwise, as associated data.
     * @return a JPanel containing OK and Cancel buttons.
     */
    private JPanel getButtonPanel(JComponent inputField, JDialog dialog, boolean isPasswordDialog) {
        JPanel buttonPanel = new JPanel();
        buttonPanel.setLayout(new FlowLayout(FlowLayout.RIGHT)); // Align buttons to the right
        JButton okButton = new JButton("OK");
        JButton cancelButton = new JButton("Cancel");

        // Action listener for the OK button
        okButton.addActionListener(_ -> {
            // Handle different cases depending on whether it's a password dialog or not
            char[] input = null;

            if (isPasswordDialog && inputField instanceof JPasswordField) {
                input = ((JPasswordField) inputField).getPassword();
            } else if (!isPasswordDialog && inputField instanceof JTextField) {
                input = ((JTextField) inputField).getText().toCharArray();
            }

            // If the input is empty or just whitespace, show an error message
            if (input == null || input.length == 0 || new String(input).trim().isEmpty()) {
                JOptionPane.showMessageDialog(dialog,
                        "Please enter a password to proceed.",
                        "Error",
                        JOptionPane.ERROR_MESSAGE);
            } else {
                // Handle the input data depending on the context
                if (isPasswordDialog) {
                    encryptionHandler.setKeyPassword(input);  // For password-based key generation
                } else {
                    encryptionHandler.setAssociatedData(new String(input));  // For associated data input
                }
                dialog.dispose(); // Close the dialog when "OK" is clicked
            }
        });

        // Action listener for the Cancel button
        cancelButton.addActionListener(_ -> {
            dialogCancelled = true;
            dialog.dispose(); // Close the dialog
        });

        // Add the buttons to the button panel
        buttonPanel.add(okButton);
        buttonPanel.add(cancelButton);
        return buttonPanel;
    }

    /**
     * Creates a dialog for selecting a Hash, MAC or Signature algorithm.
     * The dialog provides a dropdown menu with algorithm options and, if required, a password field for MAC algorithms.
     *
     * @return a configured JDialog instance.
     */
    public JDialog createHMSDialog() {
        JDialog dialog = new JDialog(textEditor, "Select Hash/MAC/Signature Algorithm", true);
        // Use BorderLayout for the dialog
        dialog.setLayout(new BorderLayout());
        // Adjust dialog size to fit all components
        dialog.setSize(400, 160);

        // Create the label and dropdown menu (JComboBox) with available algorithms
        JLabel alabel = new JLabel("Hash/MAC/Signature function: ");
        String[] algorithms = {"SHA-256", "AESCMAC", "HMACSHA256", "SHA256withDSA"};
        JComboBox<String> dropdown = new JComboBox<>(algorithms);

        // Create a panel for the algorithm selection (center layout)
        JPanel selectionPanel = new JPanel();
        selectionPanel.setLayout(new FlowLayout(FlowLayout.CENTER, 10, 10)); // FlowLayout for center alignment
        selectionPanel.add(alabel);
        selectionPanel.add(dropdown);

        // Add the selection panel to the center of the dialog
        dialog.add(selectionPanel, BorderLayout.CENTER);

        // Create a panel for the password label and field (flow layout for horizontal alignment)
        JPanel passwordPanel = new JPanel();
        passwordPanel.setLayout(new FlowLayout(FlowLayout.LEFT, 10, 5));

        // Add the password field but keep it hidden initially
        passwordPanel.setVisible(false);

        // Create the label and password field (for AESCMAC or HMACSHA256)
        JLabel plabel = new JLabel("Password:");
        JPasswordField passwordField = new JPasswordField(25);
        passwordField.setPreferredSize(new Dimension(200, 27));

        // Add the label and password field to the password panel
        passwordPanel.add(plabel);
        passwordPanel.add(passwordField);

        // Add password panel below the dropdown menu
        selectionPanel.add(passwordPanel);

        // Create a panel for the buttons
        JPanel buttonPanel = new JPanel();
        buttonPanel.setLayout(new FlowLayout(FlowLayout.RIGHT)); // Align buttons to the right
        JButton okButton = new JButton("OK");
        JButton cancelButton = new JButton("Cancel");

        // Item listener for the dropdown menu
        dropdown.addItemListener(_ -> {
            String hash = (String) dropdown.getSelectedItem();
            // Only show the password field for "AESCMAC" or "HMACSHA256"
            passwordPanel.setVisible(Objects.equals(hash, "AESCMAC") || Objects.equals(hash, "HMACSHA256"));
            dialog.revalidate(); // Update layout to reflect the changes
        });

        // Action listener for the OK button
        okButton.addActionListener(_ -> {
            String hash = (String) dropdown.getSelectedItem();

            // Check if a password has been entered
            if (Objects.equals(hash, "AESCMAC") || Objects.equals(hash, "HMACSHA256")) {
                char[] password = passwordField.getPassword();
                if (password.length == 0 || new String(password).trim().isEmpty()) {
                    // If the password field is empty, show an error message
                    JOptionPane.showMessageDialog(dialog,
                            "Please enter a password to proceed.",
                            "Error",
                            JOptionPane.ERROR_MESSAGE);
                } else {
                    // Store the password for MAC
                    encryptionHandler.setKeyPassword(password);
                }
            }
            // Setting the chosen Hash/MAC/Signature algorithm
            encryptionHandler.setHash(hash);
            dialog.dispose(); // Close the dialog
        });

        // Action listener for the Cancel button
        cancelButton.addActionListener(_ -> {
            dialog.dispose(); // Close the dialog
        });

        // Add the buttons to the button panel
        buttonPanel.add(okButton);
        buttonPanel.add(cancelButton);

        // Add the button panel to the SOUTH area (bottom) of the dialog
        dialog.add(buttonPanel, BorderLayout.SOUTH);

        // Position the dialog relative to the main window
        dialog.setLocationRelativeTo(textEditor);

        return dialog;
    }

    /**
     * Checks if the dialog was cancelled by the user.
     *
     * @return {@code true} if the dialog was cancelled, {@code false} otherwise.
     */
    public boolean isDialogCancelled() {
        return dialogCancelled;
    }
}
