#!/usr/bin/env python3
"""Deterministic, exact finite regression checks for the copy-protection paper.

No file inputs, random sampling, network operations, or third-party modules.
The finite checks do not certify asymptotic security or LWE.
"""
from collections import Counter
from fractions import Fraction as F
from itertools import product


def check(value, message="exact identity"):
    if not value:
        raise AssertionError(message)


def parity(x):
    return bin(x).count("1") % 2


def dot(x, y):
    return parity(x & y)


def times_poly(x, y):
    result = 0
    while y:
        if y & 1:
            result ^= x
        x <<= 1
        y >>= 1
    return result


def matvec(columns, word):
    result = 0
    for i, v in enumerate(columns):
        if (word >> i) & 1:
            result ^= v
    return result


def identity(n):
    return [[int(i == j) for j in range(n)] for i in range(n)]


def transpose(a):
    return [list(row) for row in zip(*a)]


def scale(a, x):
    return [[x * z for z in row] for row in a]


def combine(*args):
    return [[sum(z) for z in zip(*rows)] for rows in zip(*args)]


def sub(a, b):
    return combine(a, scale(b, -1))


def mul(a, b):
    bt = transpose(b)
    return [[sum(x * y for x, y in zip(row, col) if x and y) for col in bt]
            for row in a]


def kron(a, b):
    return [[x*y for x in row for y in other] for row in a for other in b]


def tr(a):
    return sum(row[i] for i, row in enumerate(a))


def psd(a):
    """Rational symmetric elimination, including exact null pivots."""
    check(a == transpose(a))
    m = [list(map(F, row)) for row in a]
    n = len(m)
    for i in range(n):
        v = m[i][i]
        if v < 0:
            return False
        if not v:
            if any(m[i][i+1:]):
                return False
            continue
        for j in range(i+1, n):
            if not m[j][i]:
                continue
            ratio = m[j][i] / v
            for l in range(j, n):
                m[j][l] -= ratio * m[i][l]
                m[l][j] = m[j][l]
    return True


def inverse(a):
    n = len(a)
    m = [list(map(F, r + u)) for r, u in zip(a, identity(n))]
    for i in range(n):
        piv = next(j for j in range(i, n) if m[j][i])
        m[i], m[piv] = m[piv], m[i]
        m[i] = [v/m[i][i] for v in m[i]]
        for j in range(n):
            if i != j:
                m[j] = [x - m[j][i]*y for x, y in zip(m[j], m[i])]
    return [r[n:] for r in m]


def interval(t, s0, s1):
    return [row[s0:s1] for row in t[s0:s1]]


def check_parameters():
    # Logarithms in the exponentially small comparisons are integer exponents.
    for n in (16, 17, 24, 32, 63, 128, 256, 511, 1024):
        # Basic point parameters (h = t = n), including the printed endpoint.
        J = 512*n+1
        r = 2*n-1
        s = r+10*n+J*(6*n+8)
        K = 3*n+2*s*n+n*(n+1)//2
        check(2*K == 12288*n**3+16457*n**2+35*n)
        check(n+s+r == 3072*n**2+4117*n+6)
        if n == 16:
            check((K, n+s+r) == (27272600, 852310))
        for N in (1 << 60, pow(n, 12), pow(n, 20)):
            w = (max(n, N)-1).bit_length()
            a = 12*w
            q = 1 << a
            h = n*a
            check(2*(2*N*n*n+1) <= q)
            p, c = 4*n, 2*w+2
            kap = n*a+p*c+2*n
            check(kap == (20*w+10)*n)
            check(p*a-kap == (28*w-10)*n > 0)
            check((2*n*n+1) <= 1 << c)
            check(3*8 < 32)  # e < 3 and the Taylor tail ratio
            for t in (n, n+8, n+1+kap):
                r = h+t-1
                s = r+10*n+J*(t+5*n+8)
                L = 2*s*t+t*(t+1)//2
                K = h+L+2*n
                check(L+h-K == -2*n)
                if N == pow(n, 20):
                    check(K <= N)
                beta_exp = 1+r-s
                check(beta_exp+3*n+J*(t+4*n+5) <= -2*n)
                check(s >= 2*n+1 and beta_exp <= 1-10*n)
                check(4*J+(1 << n) <= 1 << (2*n))
                check(7 <= 1 << n)
                check(J-1 >= 5*88*n)
                check(4+(1 << t) <= 1 << (t+3))
            # Check bit encryption parameters for the classical record example.
            bits = 12*(n-1).bit_length()
            ell = (n+1)*bits+4*n
            check(4*ell*n*n < 1 << bits)
            check((n+1)*bits-ell == -4*n)
            p0 = n+23
            m = 1 << (48*p0*256-1).bit_length()
            check(F(3*p0*256, m) <= F(1, 16))
            check(p0 * (1 << 23) < 1 << (4*p0-n))
    check(2*pow(87, 88) < pow(88, 88))
    # Power inequalities for coherent filtering of sampled trials.
    for n in (1, 2, 8, 16):
        for i in range(65):
            z = F(i, 64)
            check(pow(z, 2*n)*(z-F(9, 16)) >= pow(z, 2*n+1)/8-pow(F(3, 4), 2*n))
            check(1-pow(z, 2*n+1) <= (2*n+1)*(1-z))


def check_modular():
    # Fixed distinct inputs have a unit difference coordinate, even modulo 4.
    for q in (2, 4, 8):
        rows = list(product(range(q), repeat=3))
        for x in range(8):
            for y in range(x):
                changes = Counter(sum(a[i]*(((x >> i) & 1)-((y >> i) & 1))
                                      for i in range(3)) % q for a in rows)
                check(set(changes.values()) == {q*q} and len(changes) == q)
    # Honest subset-sum decryption with bounded errors, every subset.
    q, rows, secret = 32, ((1, 2), (30, 4), (7, 23)), (19, 2)
    for noise in product(range(-1, 2), repeat=3):
        rhs = [(sum(x*y for x, y in zip(a, secret)) + e) % q
               for a, e in zip(rows, noise)]
        for mask in range(8):
            idx = [i for i in range(3) if (mask >> i) & 1]
            coord = [sum(rows[i][j] for i in idx) % q for j in range(2)]
            for b in (0, 1):
                h = (sum(rhs[i] for i in idx)+b*(q//2)) % q
                residue = (h-sum(x*y for x, y in zip(coord, secret))) % q
                check(int(q//4 <= residue < 3*q//4) == b)
    # A nontrivial affine fiber and the law of its translate.
    for z in range(1, 8):
        kernel = {x for x in range(8) if dot(x, z) == 0}
        coset = {x for x in range(8) if dot(x, z) == 1}
        check(len(kernel) == len(coset) == 4)
        check({x ^ min(coset) for x in kernel} == coset)
    # Exact conditional extraction over a biased full-support distribution.
    weights = (1, 2, 1, 2, 2, 3, 2, 3)
    tot = sum(weights)
    for label in (0, 3, 7):
        total_tv, total_l2, count = F(), F(), 0
        for a, b, c in product(range(8), range(8), range(4)):
            cells = [[0]*4 for _ in range(2)]
            for x in range(8):
                cells[dot(x, label)][((dot(x, a) << 1) | dot(x, b)) ^ c] += weights[x]
            for row in cells:
                mass = sum(row)
                if not mass:
                    continue
                total_tv += sum(abs(4*v-mass) for v in row)*F(1, 8*tot)
                total_l2 += sum(pow(F(v, mass)-F(1, 4), 2) for v in row)*F(mass, tot)
            count += 1
        cp = F()
        for z in range(2):
            row = [weights[x] for x in range(8) if dot(x, label) == z]
            if row:
                cp += F(sum(v*v for v in row), tot*sum(row))
        check(total_l2/count == F(3, 4)*cp)
        check(pow(total_tv/count, 2) <= total_l2/count)
        check(cp <= F(2*max(weights), tot))


def phase(y, f):
    # Two prefix bits. Coefficients in order linear, linear, mixed.
    return dot(y, f & 3) ^ ((f >> 2) & int(y == 3))


def encode_columns(a, b, f, s, u=0, z=0, r=0):
    """The signed sparse columns of 2V, t=2. Suffix qubits are low."""
    for d in range(1 << (s+r)):
        yield [((y << (s+r)) ^ d ^ matvec(a, y) ^ (times_poly(z, y) << s),
                pow(-1, phase(y, f) ^ dot(u, y) ^ dot(d, matvec(b, y))))
               for y in range(4)]


def centered(cols):
    # This is the real symmetric d*rho - I, with zero diagonal omitted.
    result = {}
    for col in cols:
        for i, x in col:
            for j, y in col:
                if i != j:
                    check((i, j) not in result)
                    result[i, j] = x*y
    return result


def check_quantum():
    for h in (1, 2, 3, 4):
        for z in range(1, 1 << h):
            for t in range(1, 5):
                image = {times_poly(z, y) for y in range(1 << t)}
                check(len(image) == 1 << t and max(image) < 1 << (h+t-1))
    # Orthogonality, completeness and exact error at a different secondary hash.
    first = ((1, 2), (3, 1), 6)
    second = ((3, 2), (2, 2), 5)
    s, r = 2, 3
    for z in range(4):
        cols = [list(encode_columns(*first, s, u, z, r)) for u in range(4)]
        coords = Counter()
        for u in range(4):
            for col in cols[u]:
                for i, x in col:
                    for j, y in col:
                        coords[i, j] += x*y
        check(all(v == (4 if i == j else 0) for (i, j), v in coords.items()))
        check(sum(coords.values()) == 4*(1 << (2+s+r)))
        for target in range(4):
            for other in range(4):
                key = first if target == z else second
                lookup = list(map(dict, encode_columns(*key, s, other, target, r)))
                for u in range(4):
                    sq = sum(pow(sum(sign*v.get(i, 0) for i, sign in col), 2)
                             for col in cols[u] for v in lookup)
                    prob = F(sq, 16*(1 << (s+r)))
                    check(prob == (int(u == other) if target == z else F(1, 4)))
    # Full key enumeration at s=t=2. Accumulate covariance before quotienting
    # by reversal of the indices. Exact eigenvalue of each two-entry block.
    means, cov = Counter(), Counter()
    count = 0
    for a0, a1, b_left, b_right, f in product(range(4), range(4), range(4), range(4), range(8)):
        entries = centered(encode_columns((a0, a1), (b_left, b_right), f, 2, 3))
        half = [(ij, sign) for ij, sign in entries.items() if ij[0] < ij[1]]
        check(len(half) == 24)
        for ij, x in half:
            check(entries[ij[1], ij[0]] == x)
            means[ij] += x
            for kl, y in half:
                cov[ij, kl] += x*y
        count += 1
    check(count == 2048 and len(means) == 96 and not any(means.values()))
    check(all(v == (count//4 if ij == kl else 0) for (ij, kl), v in cov.items()))
    check(all(2*cov[i, i] == count//2 for i in means))


def check_pair_change():
    # Exhaust the triangular phase change and the fixed-isometry factorization.
    for u0 in range(4):
        for u1 in range(4):
            if u0 == u1:
                continue
            x = next(i for i in range(1, 4) if not dot(i, u0 ^ u1))
            y = next(i for i in range(1, 4) if dot(i, u0 ^ u1))
            transformed = set()
            for a0, a1, b_left, b_right, f in product(range(2), range(2), range(2), range(2), range(8)):
                a, b = (a0, a1), (b_left, b_right)
                av, aj = matvec(a, x), matvec(a, y)
                bv, bj = matvec(b, x), matvec(b, y)
                fv, tau = phase(x, f) ^ dot(u0, x), phase(y, f) ^ dot(u0, y)
                gamma = phase(x ^ y, f) ^ phase(x, f) ^ phase(y, f) ^ (bv & aj)
                transformed.add((av, aj, bv, bj, fv, tau, gamma))
                for bit, d, v, j in product(range(2), repeat=4):
                    z = (x*v) ^ (y*j)
                    old = phase(z, f) ^ dot((u0, u1)[bit], z) ^ (matvec(b, z)*d)
                    new = j*(bit ^ tau) ^ (bj*j*d) ^ (fv*v) ^ (j*gamma*v) ^ (bv*v*(d ^ (aj*j)))
                    check(old == new)
                    check((matvec(a, z) ^ d) == (av*v ^ aj*j ^ d))
            check(len(transformed) == 128)


def mean(matrices):
    return scale(combine(*matrices), F(1, len(matrices)))


def qubit_projector(a, b):
    return scale([[a*a, a*b], [a*b, b*b]], F(1, a*a+b*b))


def block_sum_square(a, d, m, rows=False):
    parts = []
    for i, j in product(range(d), repeat=2):
        z = [row[m*j:m*(j+1)] for row in a[m*i:m*(i+1)]]
        parts.append(mul(z, transpose(z)) if rows else mul(transpose(z), z))
    return combine(*parts)


def check_choi_games():
    # A 4-dimensional input split isometrically into two qubits.
    # Shares of one qubit are not cloned. The two qubits are routed separately.
    d = 4
    i2, eye = identity(2), identity(d)
    projs = [qubit_projector(*v) for v in [(1, 0), (1, 1), (0, 1), (2, -1), (3, 1)]]
    pset, states, b, c = [], [], [], []
    for a, w, z in product(range(2), repeat=3):
        p = [[0]*d for _ in range(d)]
        for i in (0, 1):
            j = 2+(i ^ a)
            p[i][j] = p[j][i] = pow(-1, w*i)
        if not z:
            pset.append(p)
        states.append(combine(eye, scale(p, pow(-1, z))))
        b.append(projs[(2*a + 3*w + z) % 5])
        c.append(projs[(a + 2*w + 3*z + 4*a*z) % 5])
    for i, p in enumerate(pset):
        check(p == transpose(p) and mul(p, p) == eye and tr(p) == 0)
        for j, q in enumerate(pset):
            check(tr(mul(p, q)) == d*int(i == j))
    check(mean(states) == eye)
    check(mul(b[0], b[1]) != mul(b[1], b[0]))
    Db, Ec = mean(b), mean(c)
    D = kron(eye, kron(Db, i2))
    E = kron(eye, kron(i2, Ec))
    I = identity(16)
    S = mean([kron(r, kron(v, i2)) for r, v in zip(states, b)])
    T = mean([kron(r, kron(i2, v)) for r, v in zip(states, c)])
    W = mean([kron(r, kron(v, u)) for r, v, u in zip(states, b, c)])
    U, V = sub(S, D), sub(T, E)
    check(mul(S, T) != mul(T, S) and mul(D, U) != mul(U, D))
    check(mul(U, E) == mul(E, U) and mul(V, D) == mul(D, V))
    for a in (W, sub(S, W), sub(T, W), sub(combine(I, W), combine(S, T))):
        check(psd(a))
    # Column/row bounds of (7), including a nontrivial product insertion.
    su = block_sum_square(U, 4, 4)
    sv = block_sum_square(V, 4, 4, True)
    check(psd(sub(scale(eye, F(1, 4)), su)))
    check(psd(sub(scale(eye, F(1, 4)), sv)))
    middle = kron(pset[3], kron(sub(scale(projs[1], 2), i2), sub(scale(projs[4], 2), i2)))
    sandwich = mul(mul(U, middle), V)
    check(psd(sub(scale(I, F(1, 16)), mul(transpose(sandwich), sandwich))))
    # Explicit contraction of the shared normalized channel state.
    def choi(op):
        return sum(op[5*i][5*j] for i, j in product(range(4), repeat=2))*F(1, 4)
    def probability(r, v, u):
        return sum(x*y for row, other in zip(r, kron(v, u))
                   for x, y in zip(row, other))*F(1, 4)
    miss_b = [sub(i2, v) for v in b]
    miss_c = [sub(i2, v) for v in c]
    same = mean([kron(eye, kron(v, u)) for v, u in zip(miss_b, miss_c)])
    opp = combine(mul(S, sub(I, E)), mul(sub(I, D), T))
    miss = mul(sub(I, D), sub(I, E))
    formulas = (combine(W, same), combine(W, miss), opp)
    count = len(states)
    hits = [probability(r, b[i], c[i]) for i, r in enumerate(states)]
    sums = [F(), F(), F()]
    for i, j, k in product(range(count), repeat=3):
        r = states[i]
        sums[0] += hits[i]+probability(r, miss_b[j], miss_c[j])
        sums[1] += hits[i]+probability(r, miss_b[j], miss_c[k])
        sums[2] += probability(r, b[i], miss_c[k])+probability(r, miss_b[j], c[i])
    for val, formula in zip(sums, formulas):
        check(val/(2*pow(count, 3)) == choi(formula)/2)
    independent = sum(probability(r, scale(combine(b[i], sub(i2, Db)), F(1, 2)),
                                  scale(combine(c[i], sub(i2, Ec)), F(1, 2)))
                      for i, r in enumerate(states))/count
    check(independent == (sums[1]+sums[2])/(4*pow(count, 3)))
    # Test the noncommutative identities of (13)-(16) before square roots.
    A0, A1 = mul(sub(I, D), E), mul(D, sub(I, E))
    g = combine(A0, A1)
    H0 = sub(sub(I, miss), W)
    check(H0 == combine(sub(A0, U), sub(S, W)))
    check(H0 == combine(sub(A1, V), sub(T, W)))
    delta = F(1, 8)
    G = combine(g, scale(I, delta))
    check(scale(G, 2) == sub(scale(I, 1+2*delta),
                              mul(sub(scale(D, 2), I), sub(scale(E, 2), I))))
    Gi = inverse(G)
    check(mul(Gi, G) == I)
    A = combine(H0, scale(I, delta))
    check(mul(mul(Gi, A), Gi) == transpose(mul(mul(Gi, A), Gi)))
    # Check both terms in the binary disagreement argument on this family.
    Bs = [sub(scale(b[2*i], 2), i2) for i in range(4)]
    Cs = [sub(scale(c[2*i], 2), i2) for i in range(4)]
    M = mean([kron(p, kron(v, i2)) for p, v in zip(pset, Bs)])
    N = mean([kron(p, kron(i2, u)) for p, u in zip(pset, Cs)])
    agree = mean([kron(eye, kron(v, u)) for v, u in zip(Bs, Cs)])
    R, Z = sub(I, agree), sub(M, N)
    check(psd(sub(R, Z)) and psd(combine(R, Z)))
    h = inverse(combine(R, scale(I, F(1, 4))))
    check(psd(sub(R, mul(mul(Z, h), Z))))


def check_layer_inverse():
    # Tridiagonal matrices with singular one-ended compressions. Their
    # Schur complement has exactly the two negative off-diagonal couplings.
    for length in (2, 3, 5, 9, 15):
        a = [[3*int(i == j)-int(abs(i-j) == 1) for j in range(length)]
             for i in range(length)]
        inv = inverse(a)
        check(psd(sub(a, identity(length))))
        check(psd(sub(scale(identity(length), 5), a)))
        power = identity(length)
        step = sub(identity(length), scale(a, F(1, 5)))
        for _ in range(length-1):
            check(power[0][-1] == 0)
            power = mul(power, step)
        check(0 < inv[0][-1] <= pow(F(4, 5), length-1))
        check(inv[0][-1] <= 4*pow(F(87, 88), length-1))
        dim = length+2
        full = [[F(0)]*dim for _ in range(dim)]
        full[0][0], full[-1][-1] = inv[0][0], inv[-1][-1]
        for i in range(length):
            full[i+1][1:-1] = a[i][:]
        full[0][1] = full[1][0] = full[-1][-2] = full[-2][-1] = -1
        check(psd(interval(full, 0, dim-1)) and psd(interval(full, 1, dim)))
        check(not psd(full))
        check(psd(combine(full, scale(identity(dim), inv[0][-1]))))
        # A scalar left singular direction extends the subspace one step.
        for j in range(length):
            tail = [row[:j+1] for row in full[j+1:]]
            check([(i, k) for i, row in enumerate(tail) for k, x in enumerate(row) if x]
                  == [(0, j)])


def check_hybrids():
    # The true-point distribution and product-distance accounting.
    p, q = (F(1, 2), F(1, 3), F(1, 6)), (F(1, 3),)*3
    def tv(x, y):
        return sum(abs(a-b) for a, b in zip(x, y))/2
    def tensor(p0, p1):
        return tuple(i*j for i in p0 for j in p1)
    left, right = p, q
    for j in range(1, 4):
        check(tv(left, right) <= j*tv(p, q))
        left, right = tensor(left, p), tensor(right, q)
    # All symmetric hit-indicator laws in units of 1/12.
    for hh, hm in product(range(13), range(7)):
        mm = 12-hh-2*hm
        if mm >= 0:
            paired = 2*min(hh, mm)+2*hm
            check(F(paired, 24)+F(abs(hh-mm), 12) == F(max(hh+hm, mm+hm), 12))
    # Dummy 2-bit update with a 1-bit emission. Exhaust the actual oriented
    # signed average for every event on a three-bit emitted string.
    def update(state):
        return ((3*state+1) % 4, int(state == 3))
    laws = []
    for cutoff in range(4):
        current = {(state, 0): F(1, 4) for state in range(4)}
        for i in range(3):
            nxt = Counter()
            for (state, out), weight in current.items():
                options = list(product(range(4), range(2))) if i < cutoff else [update(state)]
                for key, bit in options:
                    nxt[key, 2*out+bit] += weight/len(options)
            current = nxt
        laws.append([sum(current.get((state, y), 0) for state in range(4)) for y in range(8)])
    check(laws[-1] == [F(1, 8)]*8)
    for event in range(256):
        z = [sum(x for i, x in enumerate(law) if (event >> i) & 1) for law in laws]
        deltas = [z[i]-z[i+1] for i in range(3)]
        check(z[0]-z[-1] == sum(deltas))
        check(abs(z[0]-z[-1]) <= 3*max(map(abs, deltas)))
    # In the second slot hybrid the ordered pair of ciphertext fields has
    # exactly the same law for either choice of message. Check recovery on every tape.
    fields = [Counter(), Counter()]
    masks = (0, 1, 3, 1)
    for bit, slot, u, v in product(range(2), range(2), range(4), range(4)):
        states = (u, v)
        chosen = slot ^ bit
        payload = [0, 0]
        for i, msg in enumerate((2, 3)):
            payload[slot ^ i] = msg ^ masks[states[i]]
        fields[bit][tuple(payload)] += 1
        check((payload[chosen] ^ masks[states[bit]]) == (2, 3)[bit])
    check(fields[0] == fields[1])
    # The finite sampler grid loses at most support/grid in total variation.
    for k in (4, 7, 10):
        masses = (F(1, 6), F(2, 3), F(1, 6))
        law = tensor(masses, masses)
        hist = [0]*len(law)
        for i in range(1 << k):
            x = F(i, 1 << k)
            j = 0
            while x >= law[j]:
                x -= law[j]
                j += 1
            hist[j] += 1
        check(tv(law, [F(v, 1 << k) for v in hist]) <= F(len(law), 1 << k))


def check_domination():
    """Equation (26) needs positive defects in each view, even at D = 1."""
    power = 2*16+1
    eye = identity(2)
    rho, other = qubit_projector(1, 0), qubit_projector(0, 1)

    def moment(effect):
        check(psd(effect) and psd(sub(eye, effect)))
        result = eye
        for _ in range(power):
            result = mul(result, effect)
        check(psd(result) and psd(sub(eye, result)))
        return result

    def admissible(sigma, defect, factor):
        return psd(defect) and psd(sub(combine(scale(sigma, factor), defect), rho))

    # The signed difference passes order and trace alone. The proposed
    # lower bound would be one, while the actual moment is zero.
    signed = sub(rho, other)
    test = moment(rho)
    check(combine(other, signed) == rho and tr(signed) == 0)
    check(tr(mul(test, rho)) == 1 and tr(mul(test, other)) == 0)
    check(tr(mul(test, signed)) == 1 > tr(signed))
    check(not admissible(other, signed, 1), "signed defect accepted")

    # Two equally likely views. In the second, the difference has
    # eigenvalues +/-3/5 and its positive part need not commute with the test.
    sigma = qubit_projector(4, 3)
    defect = scale(qubit_projector(2, -1), F(3, 5))
    check(sub(rho, sigma) == sub(scale(defect, 2), scale(eye, F(3, 5))))
    effect = combine(scale(rho, F(255, 256)), scale(other, F(1, 2)))
    test = moment(effect)
    check(mul(test, defect) != mul(defect, test))
    views = ((rho, rho, scale(eye, 0)), (effect, sigma, defect))
    weight = F(1, len(views))
    for factor in (1, 2):
        error = zeta = score = F(0)
        for trial, state, delta in views:
            check(admissible(state, delta, factor))
            test = moment(trial)
            check(0 <= tr(mul(test, delta)) <= tr(delta))
            error += weight*(1-tr(mul(trial, rho)))
            zeta += weight*tr(delta)
            score += weight*tr(mul(test, state))
        check(0 < (1-power*error-zeta)/factor <= score, "domination transfer")


def check_recovery_and_messages():
    # Exhaust all 729 pairs of deterministic maps for each ternary law.
    # Uniform messages give a positive, tight branch-one lower bound.
    maps = list(product(range(3), repeat=3))
    for law in ((F(1, 2), F(1, 3), F(1, 6)), (F(1, 3),)*3):
        gamma, minimum = max(law), F(1)
        for a, b in product(maps, repeat=2):
            r = sum(mass for i, mass in enumerate(law) if a[i] == i == b[i])
            good0, good1 = F(0), F(0)
            for i, j in product(range(3), repeat=2):
                mass = law[i]*law[j]
                good0 += mass*(a[i] == i == b[i])
                good1 += mass*(a[j] != i and b[j] != i)
            check(good0 == r and good1 >= 1-2*gamma)
            check(r <= 2*gamma + good0+good1-1)
            minimum = min(minimum, good1)
        if gamma == F(1, 3):
            check(minimum == 1-2*gamma == F(1, 3))
    # A 2-dimensional classical or quantum incoming message. The latter
    # includes a maximally entangled state, tight for the dimension factor.
    for vec in ((1, 0, 0, 1), (1, 2, 3, -2), (0, 1, 0, 0)):
        norm = sum(x*x for x in vec)
        omega = [[F(x*y, norm) for x in vec] for y in vec]
        rho = [[sum(omega[2*i+k][2*j+k] for k in range(2)) for j in range(2)]
               for i in range(2)]
        sigma = scale(kron(rho, identity(2)), F(1, 2))
        check(psd(sub(scale(sigma, 4), omega)))
        classical = [[z if i % 2 == j % 2 else 0 for j, z in enumerate(row)]
                     for i, row in enumerate(omega)]
        check(psd(sub(scale(sigma, 2), classical)))
        if vec == (1, 0, 0, 1):
            check(not psd(sub(scale(sigma, 3), omega)))
    # Two centered noncommuting random effects, testing the trace-word
    # argument at its singleton boundary.
    A, B, C = (qubit_projector(1, 0), qubit_projector(1, 1), qubit_projector(2, 1))
    avg = mean([A, B, C])
    choices = [sub(u, avg) for u in (A, B, C)]
    check(mul(choices[0], choices[1]) != mul(choices[1], choices[0]))
    for indices in product(range(2), repeat=4):
        total = F(0)
        for pair in product(choices, repeat=2):
            word = identity(2)
            for i in indices:
                word = mul(word, pair[i])
            total += tr(word)
        if 1 in Counter(indices).values():
            check(total == 0)


def main():
    tests = (check_parameters, check_modular, check_quantum, check_pair_change,
             check_choi_games, check_layer_inverse, check_hybrids,
             check_domination, check_recovery_and_messages)
    for test in tests:
        test()
        print("PASS", test.__name__)
    print(f"PASS {len(tests)}/{len(tests)} exact finite checks (no asymptotic security claim)")


if __name__ == "__main__":
    main()

