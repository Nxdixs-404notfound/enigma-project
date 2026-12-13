# Simplified Enigma I Simulator

A text-based Python simulator of the three-rotor German Enigma I machine (Phase 1), along with classical cipher exercises and unit tests.

## Files in This Project
- `enigma.py`: Main Enigma I simulator (`Plugboard`, `Rotor`, `Reflector`, `EnigmaMachine`, and CLI).
- `test_enigma_student.py`: Unit tests covering valid encryption/decryption, double-stepping, and invalid input handling.
- `classical_ciphers.py`: Implementations of Caesar, monoalphabetic substitution, and Vigenère ciphers (Part A).

## Requirements
- Python 3.10 or newer (standard library only; no third-party packages required).

## How to Run
Run the interactive Enigma simulator from the project directory:
```bash
python3 enigma.py