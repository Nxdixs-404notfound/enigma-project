"""Phase 2 STUDENT STARTER: simplified, Bombe-inspired Enigma cryptanalysis.

Uses the historical Enigma I rotor wirings and Phase 1's *simplified* model:
all rings fixed at A, three rotors I/II/III, Reflector B, correct double-stepping.

Important historical distinction: this is a SOFTWARE TEACHING MODEL, not an
accurate electrical/emulation model of a Turing-Welchman Bombe. In particular
its full-stepping rotor core and partial plugboard propagation are pedagogical
choices. A returned stop is a HYPOTHESIS, not a proven complete Enigma key.

Complete TODOs 1-7. This depends on your COMPLETED Phase 1 starter module.

Run public tests:
    python -m unittest -v test_bombe_public_simplified.py

Examples in docstrings describe expected results and may fail until TODOs
have been completed. Python 3.10+; standard library only.
"""
from __future__ import annotations

from collections import Counter
from itertools import permutations, product

from enigma_starter_simplified import (
    ALPHABET, ROTOR_SPECS, REFLECTOR_B,
    Rotor, Reflector, make_machine,
)


def normalize(text: str) -> str:
    """Uppercase and keep ASCII A-Z only.

    >>> normalize('Weather report: 06:30!')
    'WEATHERREPORT'
    """
    if not isinstance(text, str):
        raise ValueError('Expected text')
    return ''.join(c for c in text.upper() if c in ALPHABET)


def crib_alignments(ciphertext: str, crib: str) -> list[int]:
    """Return zero-based crib offsets without a same-letter collision.

    >>> crib_alignments('QAXD', 'AB')
    [0, 2]
    >>> crib_alignments('AXYZ', 'A')
    [1, 2, 3]
    """
    # TODO 1: Slide the crib over the ciphertext. Discard every offset
    # with any plaintext/ciphertext letter collision (Enigma never
    # enciphers a letter to itself). Return sorted zero-based offsets.
    cipher = normalize(ciphertext)
    word = normalize(crib)
    if not word:
        raise ValueError('Crib must contain letters')
    if len(word) > len(cipher):
        return []

    valid_offsets = []
    max_offset = len(cipher) - len(word)
    for offset in range(max_offset + 1):
        has_collision = False
        for j in range(len(word)):
            if word[j] == cipher[offset + j]:
                has_collision = True
                break
        if not has_collision:
            valid_offsets.append(offset)
    return valid_offsets


class CribMenu:
    """A crib aligned against intercepted ciphertext, stored as letter edges.

    Each edge is (absolute_message_index, plaintext_letter, ciphertext_letter).
    The graph links plaintext and ciphertext letters, but edge labels preserve
    message position because each position has a DIFFERENT rotor permutation.

    >>> m = CribMenu('QAZB', 'HI', 1)
    >>> m.edges
    ((1, 'H', 'A'), (2, 'I', 'Z'))
    """
    def __init__(self, ciphertext: str, crib: str, offset: int):
        self._ciphertext = normalize(ciphertext)
        self._crib = normalize(crib)
        if not self._crib:
            raise ValueError('Crib must contain letters')
        if not isinstance(offset, int) or offset not in crib_alignments(self._ciphertext, self._crib):
            raise ValueError('Offset out of bounds or self-encryption collision')
        self._offset = offset
        self._edges = tuple((offset+j, p, c)
                            for j, (p, c) in enumerate(zip(self._crib, self._ciphertext[offset:offset+len(self._crib)])))

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def edges(self) -> tuple[tuple[int, str, str], ...]:
        return self._edges

    @property
    def crib(self) -> str:
        return self._crib

    def degrees(self) -> dict[str, int]:
        """Count incident edges; a repeated letter may make a useful test letter."""
        # TODO 2: Return the incident edge count for each letter.
        counts = {}
        for _, p, c in self._edges:
            if p not in counts:
                counts[p] = 0
            counts[p] += 1

            if c not in counts:
                counts[c] = 0
            counts[c] += 1
        return counts

    def suggested_test_letter(self) -> str:
        """Choose a frequently occurring letter in the menu (ties alphabetical)."""
        # TODO 2: Prefer the highest-degree letter; alphabetically on ties.
        deg = self.degrees()
        best_letter = ''
        best_count = -1
        for letter in sorted(deg.keys()):
            if deg[letter] > best_count:
                best_count = deg[letter]
                best_letter = letter
        return best_letter


def _core_tables(order: tuple[str, str, str], positions: str, last_index: int) -> list[tuple[int, ...]]:
    """Compute electrical core permutation for *every* absolute message index.

    No plugboard. Rotor stepping occurs once BEFORE each table is sampled.
    It reuses Phase 1's public Rotor interface, not private machine fields.
    """
    # TODO 4: Construct three Phase 1 Rotor objects and a Reflector.
    # For i in range(last_index + 1):
    #   * check notch states BEFORE movement
    #   * advance the necessary rotors
    #   * for every contact x=0..25, calculate rotor-only transformation
    #     R_i(x) using forward rotor trip, reflector, backward rotor trip
    # Return a list of length last_index+1, each a tuple of 26 indices.
    if len(order) != 3 or len(positions) != 3:
        raise ValueError('Expected three rotors and three window positions')
    if last_index < 0:
        raise ValueError('last_index must be non-negative')

    rotors = []
    for i in range(3):
        name = order[i]
        pos = positions[i]
        if name not in ROTOR_SPECS:
            raise ValueError('Unknown rotor')
        wiring, notch = ROTOR_SPECS[name]
        rotors.append(Rotor(name, wiring, notch, position=pos))

    left = rotors[0]
    middle = rotors[1]
    right = rotors[2]
    reflector = Reflector(REFLECTOR_B)

    tables = []
    for _ in range(last_index + 1):
        right_at_notch = right.at_notch
        middle_at_notch = middle.at_notch

        if middle_at_notch:
            left.advance()
            middle.advance()
        elif right_at_notch:
            middle.advance()
        right.advance()

        row = []
        for x in range(26):
            sig = right.forward(x)
            sig = middle.forward(sig)
            sig = left.forward(sig)
            sig = reflector.reflect(sig)
            sig = left.backward(sig)
            sig = middle.backward(sig)
            sig = right.backward(sig)
            row.append(sig)
        tables.append(tuple(row))

    return tables


def _assign(mapping: dict[str, str], a: str, b: str) -> bool:
    """Try to extend an involution with a <-> b; raise on contradiction."""
    if mapping.get(a, b) != b or mapping.get(b, a) != a:
        raise ValueError('Contradictory plugboard assignment')
    changed = (a not in mapping or b not in mapping)
    mapping[a] = b
    mapping[b] = a
    return changed


def _pair_count(mapping: dict[str, str]) -> int:
    return sum(a < b for a, b in mapping.items())


class BombeSimulator:
    """Search rotor settings and propagate crib-derived plugboard constraints.

    Core search is exhaustive only when the plugboard is disabled. The
    Bombe-inspired method tests ONE guessed plugboard partner for a letter in
    the menu and propagates deductions; it does NOT search every still-unknown
    plugboard connection. Therefore 'stops' are *partial* hypotheses.
    """
    def __init__(self, ciphertext: str, crib: str):
        self._ciphertext = normalize(ciphertext)
        self._crib = normalize(crib)
        if not self._crib:
            raise ValueError('Crib must contain at least one letter')

    @property
    def ciphertext(self) -> str:
        return self._ciphertext

    @property
    def crib(self) -> str:
        return self._crib

    def alignments(self) -> list[int]:
        return crib_alignments(self._ciphertext, self._crib)

    def menu(self, offset: int) -> CribMenu:
        return CribMenu(self._ciphertext, self._crib, offset)

    def search_no_plugboard(self, orders=None, offsets=None, positions=None) -> list[tuple[tuple[str, str, str], str, int]]:
        """Exhaustive exact search for a DISABLED plugboard.

        Returns ALL matches as (order, initial windows, crib offset), sorted
        in order of exploration. Candidates can be nonunique for short cribs.

        >>> c = make_machine(positions='ABC').process_text('HELLOWORLD')
        >>> ('I', 'II', 'III'), 'ABC', 0  # doctest: +SKIP
        """
        # TODO 3: Exhaustively try each allowed rotor order, three-letter
        # starting windows, and valid crib offset using make_machine(...).
        # Decrypt from index 0, since stepping before the crib still matters.
        # Return ALL matches as (order_tuple, windows, offset), in exploration
        # order, not just the first match.
        if orders is None:
            valid_orders = list(permutations(('I', 'II', 'III')))
        else:
            valid_orders = [tuple(o) for o in orders]

        if offsets is None:
            valid_offsets = self.alignments()
        else:
            valid_offsets = list(offsets)

        if positions is None:
            valid_positions = []
            for p in product(ALPHABET, repeat=3):
                valid_positions.append(''.join(p))
        else:
            valid_positions = list(positions)

        if not valid_offsets:
            return []

        matches = []
        crib_len = len(self._crib)
        for order in valid_orders:
            for pos in valid_positions:
                machine = make_machine(positions=pos, order=order)
                decrypted = machine.process_text(self._ciphertext)
                for offset in valid_offsets:
                    if 0 <= offset and offset + crib_len <= len(self._ciphertext):
                        candidate = decrypted[offset:offset + crib_len]
                        if candidate == self._crib:
                            matches.append((order, pos, offset))
        return matches

    def propagate(self, menu: CribMenu, order: tuple[str, str, str], positions: str,
                  test_letter: str, guessed_partner: str, max_pairs: int = 10) -> dict:
        """Propagate one hypothesis S(test_letter)=guessed_partner across menu edges.

        At index i, S(C_i) = R_i(S(P_i)). A deduced S(x)=y *also* requires
        S(y)=x (reciprocal plugboard). Return partial mapping and checked-edge
        counts; raise ValueError for contradiction or too many pairs.

        An unvisited edge remains UNCHECKED; a success is a *possible* stop,
        not proof that a complete plugboard consistent with the crib exists.
        """
        # TODO 5: Build rotor-only permutation tables with _core_tables.
        # Let S be the unknown reciprocal plugboard, R_i the rotor+reflector
        # core at absolute index i: S(C_i) = R_i(S(P_i)).
        # Begin with S(test_letter)=guessed_partner and its reciprocal.
        # Propagate until nothing new is learned. Contradictions must raise
        # ValueError. Reject > max_pairs nontrivial swaps.
        # Return partial mapping, pair list, fixed letters, and counts of
        # checked / unresolved menu edges (see instructor specification).
        t_letter = normalize(test_letter)
        g_partner = normalize(guessed_partner)
        if len(t_letter) != 1 or len(g_partner) != 1:
            raise ValueError('Test letter and guessed partner must be single A-Z letters')

        last_index = 0
        for idx, _, _ in menu.edges:
            if idx > last_index:
                last_index = idx

        tables = _core_tables(order, positions, last_index)

        mapping = {}
        _assign(mapping, t_letter, g_partner)
        if _pair_count(mapping) > max_pairs:
            raise ValueError('Too many plugboard pairs')

        while True:
            changed = False
            for idx, p, c in menu.edges:
                table = tables[idx]
                if p in mapping:
                    sp_idx = ALPHABET.index(mapping[p])
                    sc = ALPHABET[table[sp_idx]]
                    if _assign(mapping, c, sc):
                        changed = True
                if c in mapping:
                    sc_idx = ALPHABET.index(mapping[c])
                    sp = ALPHABET[table.index(sc_idx)]
                    if _assign(mapping, p, sp):
                        changed = True
                if _pair_count(mapping) > max_pairs:
                    raise ValueError('Too many plugboard pairs')
            if not changed:
                break

        checked_edges = 0
        for _, p, c in menu.edges:
            if p in mapping and c in mapping:
                checked_edges += 1
        unresolved_edges = len(menu.edges) - checked_edges

        sorted_mapping = {}
        pair_list = []
        fixed_list = []
        for a in sorted(mapping.keys()):
            b = mapping[a]
            sorted_mapping[a] = b
            if a < b:
                pair_list.append(a + b)
            elif a == b:
                fixed_list.append(a)

        return {
            'mapping': sorted_mapping,
            'pairs': tuple(pair_list),
            'fixed': tuple(fixed_list),
            'checked_edges': checked_edges,
            'unresolved_edges': unresolved_edges,
        }

    def run_menu(self, menu: CribMenu, order: tuple[str, str, str],
                 positions_to_try, test_letter: str | None = None,
                 partners: str = ALPHABET, max_pairs: int = 10) -> list[dict]:
        """Generate partial Bombe-inspired stops for the supplied rotor candidates.

        Recommended initial exercise: supply 2-5 possible initial windows, NOT
        all 17,576. The optional partner list enables a classroom hypothesis.
        """
        # TODO 6: For each candidate starting window and each hypothesized
        # partner, call propagate(). Discard contradictions and report all
        # surviving partial hypotheses. Never claim they are complete keys.
        if test_letter is None:
            chosen_letter = menu.suggested_test_letter()
        else:
            chosen_letter = normalize(test_letter)

        partner_list = normalize(partners)
        stops = []

        for pos in positions_to_try:
            for partner in partner_list:
                try:
                    info = self.propagate(menu, order, pos, chosen_letter, partner, max_pairs=max_pairs)
                except ValueError:
                    continue

                stop = {
                    'order': tuple(order),
                    'positions': pos,
                    'offset': menu.offset,
                    'test_letter': chosen_letter,
                    'guessed_partner': partner,
                }
                for key, value in info.items():
                    stop[key] = value
                stops.append(stop)

        return stops


class CandidateChecker:
    """Verify FULL candidate configurations using the completed Phase 1 Enigma.

    A Bombe stop usually has only PARTIAL plugboard wiring; this checker
    requires a full hypothesized set of pairs before a conclusive crib test.
    """
    def __init__(self, ciphertext: str, crib: str, offset: int):
        self.menu = CribMenu(ciphertext, crib, offset)
        self._ciphertext = normalize(ciphertext)

    def check(self, order: tuple[str, str, str], positions: str, pairs=()) -> dict:
        # TODO 7: Build a fresh completed Phase 1 machine with ALL proposed
        # plugboard pairs, decrypt the ciphertext, and check its crib slice.
        # Return a dict matching the documented instructor interface.
        pair_list = []
        if isinstance(pairs, dict):
            for a in sorted(pairs.keys()):
                b = pairs[a]
                if a < b:
                    pair_list.append(a.upper() + b.upper())
        else:
            for p in pairs:
                if len(p) == 2:
                    a = p[0].upper()
                    b = p[1].upper()
                    if a < b:
                        pair_list.append(a + b)
                    else:
                        pair_list.append(b + a)
        pair_list.sort()
        normalized_pairs = tuple(pair_list)

        machine = make_machine(positions=positions, pairs=normalized_pairs, order=order)
        plaintext = machine.process_text(self._ciphertext)
        offset = self.menu.offset
        crib = self.menu.crib
        decrypted_crib = plaintext[offset:offset + len(crib)]
        matched = (decrypted_crib == crib)

        return {
            'matches_crib': matched,
            'order': tuple(order),
            'positions': positions.upper(),
            'offset': offset,
            'pairs': normalized_pairs,
            'plaintext': plaintext,
        }


def main():
    """Run the classroom exercise after completing the TODO methods."""
    ciphertext = 'CLLRHUOGSYSDBJNMEBPBEVSGHYBSB'
    attack = BombeSimulator(ciphertext, 'WETTERVORHERSAGE')
    print('Phase 2 classroom intercept (synthetic data)')
    print('Ciphertext:', ciphertext)
    print('Plausible alignments:', attack.alignments())
    print('Use search_no_plugboard to recover all matching rotor positions.')


if __name__ == '__main__':
    main()