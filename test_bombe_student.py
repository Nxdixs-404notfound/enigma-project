import unittest

from bombe_starter_simplified import (
    BombeSimulator,
    CandidateChecker,
    CribMenu,
    crib_alignments,
)
from enigma_starter_simplified import make_machine

ORDER = ('I', 'II', 'III')
PUBLIC_PLAINTEXT = 'CRYPTOGRAPHYANDCODING'
PUBLIC_CIPHERTEXT = 'ICXMSKDITVZQCTWTMBOYI'


class TestBombeStudent(unittest.TestCase):
    def test_01_crib_alignments_edge_cases(self):
        with self.assertRaises(ValueError):
            crib_alignments('ABCD', '123!')
        self.assertEqual(crib_alignments('AB', 'ABCD'), [])
        self.assertEqual(crib_alignments('q-a-x-d', 'a b'), [0, 2])

    def test_02_menu_invalid_offset_and_tie_breaking(self):
        with self.assertRaises(ValueError):
            CribMenu('QAXD', 'AB', 1)
        with self.assertRaises(ValueError):
            CribMenu('QAZB', 'HI', 5)
        menu = CribMenu('XZYW', 'BC', 0)
        self.assertEqual(menu.suggested_test_letter(), 'B')

    def test_03_propagate_max_pairs_and_reciprocity(self):
        attack = BombeSimulator(PUBLIC_CIPHERTEXT, PUBLIC_PLAINTEXT)
        menu = attack.menu(0)
        with self.assertRaises(ValueError):
            attack.propagate(menu, ORDER, 'ABC', 'C', 'M', max_pairs=2)

        info = attack.propagate(menu, ORDER, 'ABC', 'C', 'M', max_pairs=10)
        mapping = info['mapping']
        for letter in mapping:
            partner = mapping[letter]
            self.assertEqual(mapping[partner], letter)

    def test_04_search_no_plugboard_and_checker(self):
        plaintext = 'HELLOWORLD'
        ciphertext = make_machine(positions='ABC', order=ORDER).process_text(plaintext)
        attack = BombeSimulator(ciphertext, plaintext)
        matches = attack.search_no_plugboard(orders=[ORDER], positions=['AAA', 'ABC', 'ZZZ'])
        self.assertEqual(matches, [(ORDER, 'ABC', 0)])

        checker = CandidateChecker(ciphertext, plaintext, 0)
        result = checker.check(ORDER, 'ABC', ())
        self.assertTrue(result['matches_crib'])
        self.assertEqual(result['plaintext'], plaintext)


if __name__ == '__main__':
    unittest.main()