ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def caesar_encrypt(message, shift):
    ans = ""
    for c in message.upper():
        if c in ALPHABET:
            x = ord(c) - ord("A")
            new_x = (x + shift) % 26
            ans += ALPHABET[new_x]
        else:
            ans += c
    return ans


def caesar_decrypt(message, shift):
    return caesar_encrypt(message, -shift)


def substitute(message, cipher_alphabet):
    cipher_alphabet = cipher_alphabet.upper()
    ans = ""
    for c in message.upper():
        if c in ALPHABET:
            idx = ALPHABET.index(c)
            ans += cipher_alphabet[idx]
        else:
            ans += c
    return ans


def substitute_decrypt(message, cipher_alphabet):
    cipher_alphabet = cipher_alphabet.upper()
    ans = ""
    for c in message.upper():
        if c in cipher_alphabet:
            idx = cipher_alphabet.index(c)
            ans += ALPHABET[idx]
        else:
            ans += c
    return ans


def vigenere_encrypt(message, key):
    k = ""
    for c in key.upper():
        if c in ALPHABET:
            k += c

    ans = ""
    j = 0
    for c in message.upper():
        if c in ALPHABET:
            x = ord(c) - ord("A")
            shift = ord(k[j % len(k)]) - ord("A")
            ans += ALPHABET[(x + shift) % 26]
            j += 1
        else:
            ans += c
    return ans


def vigenere_decrypt(message, key):
    k = ""
    for c in key.upper():
        if c in ALPHABET:
            k += c

    ans = ""
    j = 0
    for c in message.upper():
        if c in ALPHABET:
            y = ord(c) - ord("A")
            shift = ord(k[j % len(k)]) - ord("A")
            ans += ALPHABET[(y - shift) % 26]
            j += 1
        else:
            ans += c
    return ans


print(caesar_encrypt("HELLO", 3))
print(caesar_encrypt("HELLO", 26))

sub = "QWERTYUIOPASDFGHJKLZXCVBNM"
c_sub = substitute("HELLO", sub)
print(c_sub)
print(substitute_decrypt(c_sub, sub))

c_vig = vigenere_encrypt("HELLO", "KEY")
print(c_vig)
print(vigenere_decrypt(c_vig, "KEY"))