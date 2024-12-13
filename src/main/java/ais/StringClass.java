package ais;

public class StringClass {

    public String getStringValue(String input) throws IllegalArgumentException {

        if (input == null) { //check null
            throw new IllegalArgumentException("Input cannot be null");
        } else if (input.isEmpty()) { //check empty
            return "Empty String";
        } else if (input.trim().isEmpty()) { //check empty after deleting all whitespace
            return "Whitespace";
        } else {
            return input.toUpperCase(); //convert to upper case
        }
    }
}