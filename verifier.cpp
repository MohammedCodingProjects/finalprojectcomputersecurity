#include <string>
#include <iostream>

#include <cstdint>

#include <cryptopp/sha.h>
#include <cryptopp/filters.h>
#include <cryptopp/hex.h>  

using namespace std;

string sha256(const string& data) {
    string digest;
    CryptoPP::SHA256 hash;
    CryptoPP::StringSource(data, true,
        new CryptoPP::HashFilter(hash, new CryptoPP::StringSink(digest)));
    return digest;
}

string HMAC (string K, string M) { //H((K' XOR opad) || H((K' XOR ipad) || M))
    if (K.size() > 64) {K = sha256(K);}
    K.resize(64, '\0');

    string okey = K;
    string ikey = K;

    for (int i = 0; i < 64; i++) {
        okey[i] = okey[i] ^ 0x5c;
        ikey[i] = ikey[i] ^ 0x36;
    }

    string ikeySha = sha256(ikey + M);
    string okeySha = sha256(okey + ikeySha);

    return okeySha;
}

void print_hex(const string& s) {
    string out;
    CryptoPP::StringSource(s, true,
        new CryptoPP::HexEncoder(new CryptoPP::StringSink(out), false));  // false = lowercase
    cout << out << endl;
}

volatile uint64_t g_sink = 0;   // volatile so the compiler can't delete the busy-loop
int g_work = 0;                 // busy-work per MATCHING byte; 0 = plain loop

void spin(int units) {
    for (int i = 0; i < units; i++) g_sink = g_sink + i;
}

bool verify_leak(const string& K, const string& M, const string& tag) {
    string expected = HMAC(K, M);
    if (tag.size() != 32) return false;

    for (int i = 0; i < 32; i++) {
        if (expected[i] != tag[i]) return false;
        spin(g_work);          // one spin per correct leading byte
    }
    return true;
}

bool verify_ct(const string& K, const string& M, const string& tag) {
    string expected = HMAC(K, M);
    if (tag.size() != 32) return false;

    unsigned char diff = 0;
    for (int i = 0; i < 32; i++) {
        diff |= (unsigned char)(expected[i] ^ tag[i]);   // never bails early
        spin(g_work);
    }
    return diff == 0;
}