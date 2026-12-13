import unittest
from enigma import ALPHABET, REFLECTOR_B, ROTOR_SPECS, Plugboard, Reflector, Rotor, make_machine


class TestMyEnigma(unittest.TestCase):

    def test_plugboard_swap_and_errors(self):
        pb = Plugboard(("xy", "mn"))
        self.assertEqual(pb.pairs, ("MN", "XY"))
        self.assertEqual(pb.swap(23), 24)
        self.assertEqual(pb.swap(24), 23)
        self.assertEqual(pb.swap(0), 0)

        with self.assertRaises(ValueError):
            Plugboard(("ZZ",))
        with self.assertRaises(ValueError):
            Plugboard(("XY", "YZ"))

    def test_rotor_notch_and_wrap(self):
        wiring, notch = ROTOR_SPECS["I"]
        r = Rotor("I", wiring, notch, position="P")
        self.assertFalse(r.at_notch)
        r.advance()
        self.assertEqual(r.position, "Q")
        self.assertTrue(r.at_notch)

        r.position = "Z"
        r.advance()
        self.assertEqual(r.position, "A")

        with self.assertRaises(ValueError):
            r.position = "9"

    def test_rotor_forward_and_backward(self):
        wiring, notch = ROTOR_SPECS["II"]
        r = Rotor("II", wiring, notch, position="G")
        for num in range(26):
            after = r.forward(num)
            back = r.backward(after)
            self.assertEqual(back, num)

    def test_reflector_invalid_cases(self):
        ref = Reflector(REFLECTOR_B)
        self.assertEqual(ref.reflect(1), 17)
        self.assertEqual(ref.reflect(17), 1)

        with self.assertRaises(ValueError):
            Reflector(ALPHABET)
        with self.assertRaises(ValueError):
            Reflector("ABCD")

    def test_machine_bad_setup(self):
        with self.assertRaises(ValueError):
            make_machine(order=("II", "II", "I"))

        m = make_machine(positions="KFC")
        with self.assertRaises(ValueError):
            m.set_positions("A1B")
        self.assertEqual(m.positions, "KFC")

    def test_double_step_with_word(self):
        m = make_machine(positions="ADU", order=("I", "II", "III"))
        m.process_text("CAT")
        self.assertEqual(m.positions, "BFX")

    def test_skip_numbers_and_spaces(self):
        m1 = make_machine(positions="AAA")
        self.assertEqual(m1.process_text("  2026 !@#  "), "")
        self.assertEqual(m1.positions, "AAA")

        m2 = make_machine(positions="AAA")
        m3 = make_machine(positions="AAA")
        self.assertEqual(m2.process_text("Final Project 2026!"), m3.process_text("FINALPROJECT"))

    def test_encrypt_decrypt_round_trip(self):
        msg = "SEE YOU AFTER CLASS"
        m_send = make_machine(positions="SUN", pairs=("CH", "AI", "RT"), order=("III", "II", "I"))
        secret = m_send.process_text(msg)

        m_recv = make_machine(positions="SUN", pairs=("CH", "AI", "RT"), order=("III", "II", "I"))
        decoded = m_recv.process_text(secret)
        self.assertEqual(decoded, "SEEYOUAFTERCLASS")


if __name__ == "__main__":
    unittest.main()