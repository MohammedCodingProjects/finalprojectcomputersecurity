#include <string>
#include <iostream>
#include <vector>
#include <algorithm>

#include <cstdint>
#include <cstdio>      // printf for the attack output

#include <x86intrin.h>     // for __rdtsc() testing timing on amd/intel machines
                           // will include mac equivalent in case we have a mac user

using namespace std;

// borrowed from verifier.cpp (declarations only — the bodies live over there)
string HMAC(string K, string M);
void print_hex(const string& s);
extern int g_work;
bool verify_leak(const string& K, const string& M, const string& tag);

uint64_t time_verify(const string& K, const string& M, const string& tag) { //timings for single calls
    uint64_t start = __rdtsc();
    verify_leak(K, M, tag);
    uint64_t end = __rdtsc();
    return end - start;
}

uint64_t median(vector<uint64_t> v) { // returns median for better reading / higher accuracy 
    sort(v.begin(), v.end());
    return v[v.size() / 2]; //2100 2200 2150 20000, average would make this inflated like dog
}

double mean(const vector<uint64_t>& v) {
    double s = 0;
    for (uint64_t x : v) s += x;
    return s / v.size();
}

uint8_t recover_byte(const string& K, const string& M, const string& known, int pos, int N) {
    // build 256 candidate tags: known-so-far + this guess byte + zeros
    vector<string> guess(256, string(32, '\0'));
    for (int c = 0; c < 256; c++) {
        for (int j = 0; j < pos; j++) guess[c][j] = known[j];
        guess[c][pos] = (char)c;
    }
    // time each candidate N times, interleaved (all 256, then repeat)
    vector<vector<uint64_t>> t(256);
    for (int round = 0; round < N; round++)
        for (int c = 0; c < 256; c++)
            t[c].push_back(time_verify(K, M, guess[c]));

    // pick the winner
    uint64_t best = 0; int best_c = 0;
    for (int c = 0; c < 256; c++) {
        uint64_t m = median(t[c]);
        if (m > best) { best = m; best_c = c; }   // keep the highet median
    }
    return (uint8_t)best_c;
}

int main() {
    string K = "Testing", M = "also testing";
    string good = HMAC(K, M);
    const int N = 20000;

    for (int work : {0, 50, 200}) {
        g_work = work;
        cout << "per_byte_work = " << work << "\n";
        for (int k = 0; k <= 5; k++) {
            string t = good;  t[k] ^= 0x01;   // first wrong byte at k -> k correct leading bytes
            vector<uint64_t> s;
            for (int i = 0; i < N; i++) s.push_back(time_verify(K, M, t));
            cout << "  " << k << " correct: median " << median(s) << " cycles\n";
        }
    }
    return 0;
}