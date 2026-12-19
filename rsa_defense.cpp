#include <iostream>
#include <vector>
#include <algorithm>

#include <cryptopp/integer.h>
#include <cryptopp/nbtheory.h>
#include <cryptopp/osrng.h>

#include <x86intrin.h>

using namespace std;
using CryptoPP::Integer;

struct RSAKey {
    Integer n, e, d;
};

Integer random_prime(CryptoPP::AutoSeededRandomPool& rng, int bits) {
    Integer p;
    do {
        p.Randomize(rng, bits);
        p.SetBit(bits - 1);
        p.SetBit(bits - 2);
        p.SetBit(0);
    } while (!CryptoPP::VerifyPrime(rng, p, 20));
    return p;
}

RSAKey keygen(int bits) {
    CryptoPP::AutoSeededRandomPool rng;
    Integer e = 65537;
    Integer p, q, phi;

    do {
        p = random_prime(rng, bits / 2);
        do { q = random_prime(rng, bits / 2); } while (q == p);
        phi = (p - 1) * (q - 1);
    } while (Integer::Gcd(e, phi) != 1);

    RSAKey k;
    k.n = p * q;
    k.e = e;
    k.d = e.InverseMod(phi);
    return k;
}

// Defense 1: Constant-work Montgomery ladder (no secret-dependent branch skipping)
// Always performs one multiplication and one squaring per bit.
Integer modexp_montgomery_ladder(const Integer& base, const Integer& exp, const Integer& n) {
    Integer r0 = 1;
    Integer r1 = base % n;
    int bit_len = (int)n.BitCount(); // Fixed upper bound based on public modulus length

    for (int i = bit_len - 1; i >= 0; i--) {
        if (exp.GetBit(i)) {
            r0 = (r0 * r1) % n;
            r1 = (r1 * r1) % n;
        } else {
            r1 = (r0 * r1) % n;
            r0 = (r0 * r0) % n;
        }
    }
    return r0;
}

// Defense 2: RSA Blinding to decouple input ciphertext from internal timing
Integer rsa_decrypt_defended(const Integer& c, const RSAKey& k, CryptoPP::AutoSeededRandomPool& rng) {
    Integer r;
    do {
        r.Randomize(rng, 2, k.n - 1);
    } while (Integer::Gcd(r, k.n) != 1);

    Integer blind = modexp_montgomery_ladder(r, k.e, k.n);
    Integer c_blinded = (c * blind) % k.n;

    Integer m_blinded = modexp_montgomery_ladder(c_blinded, k.d, k.n);

    Integer r_inv = r.InverseMod(k.n);
    return (m_blinded * r_inv) % k.n;
}

Integer rsa_encrypt(const Integer& m, const RSAKey& k) {
    return modexp_montgomery_ladder(m, k.e, k.n);
}

uint64_t time_modexp(const Integer& base, const Integer& exp, const Integer& n) {
    uint64_t start = __rdtsc();
    Integer r = modexp_montgomery_ladder(base, exp, n);
    uint64_t end = __rdtsc();
    return end - start;
}

uint64_t median(vector<uint64_t> v) {
    sort(v.begin(), v.end());
    return v[v.size() / 2];
}

int hamming_weight(const Integer& x) {
    int w = 0;
    for (unsigned i = 0; i < x.BitCount(); i++) if (x.GetBit(i)) w++;
    return w;
}

int main() {
    const int BITS = 1024;
    RSAKey k = keygen(BITS);
    CryptoPP::AutoSeededRandomPool rng;

    cout << "correctness check:\n";
    bool ok = true;
    for (int t = 0; t < 20; t++) {
        Integer m(rng, 2, k.n - 1);
        Integer c = rsa_encrypt(m, k);
        Integer back = rsa_decrypt_defended(c, k, rng);
        if (back != m) ok = false;
        if (c != CryptoPP::ModularExponentiation(m, k.e, k.n)) ok = false;
    }
    cout << (ok ? "  all 20 round trips passed" : "  FAILED") << "\n\n";

    Integer e_low  = Integer::Power2(BITS - 1);
    Integer e_high = Integer::Power2(BITS) - 1;
    Integer base(rng, 2, k.n - 1);

    const int N = 2000;
    vector<uint64_t> t_low, t_high;
    for (int i = 0; i < N; i++) {
        t_low.push_back(time_modexp(base, e_low, k.n));
        t_high.push_back(time_modexp(base, e_high, k.n));
    }

    uint64_t m_low = median(t_low), m_high = median(t_high);
    cout << "defended exponent timing (" << N << " samples each, median cycles):\n";
    cout << "  weight " << hamming_weight(e_low)  << "   -> " << m_low  << "\n";
    cout << "  weight " << hamming_weight(e_high) << " -> " << m_high << "\n";
    cout << "  ratio high/low = " << (double)m_high / m_low << "\n";

    return 0;
}
