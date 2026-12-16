#include <string>
#include <vector>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <x86intrin.h>
using namespace std;

string HMAC(string K, string M);
extern int g_work;
bool verify_leak(const string& K, const string& M, const string& tag);

uint64_t time_verify(const string& K, const string& M, const string& tag) {
    uint64_t a = __rdtsc(); verify_leak(K, M, tag); uint64_t b = __rdtsc(); return b - a;
}
uint64_t median(vector<uint64_t> v) { sort(v.begin(), v.end()); return v[v.size() / 2]; }

uint8_t recover_byte(const string& K, const string& M, const string& known, int pos, int N) {
    vector<string> guess(256, string(32, '\0'));
    for (int c = 0; c < 256; c++) { for (int j = 0; j < pos; j++) guess[c][j] = known[j]; guess[c][pos] = (char)c; }
    vector<vector<uint64_t>> t(256);
    for (int r = 0; r < N; r++) for (int c = 0; c < 256; c++) t[c].push_back(time_verify(K, M, guess[c]));
    uint64_t best = 0; int bc = 0;
    for (int c = 0; c < 256; c++) { uint64_t m = median(t[c]); if (m > best) { best = m; bc = c; } }
    return (uint8_t)bc;
}

int main() {
    int works[]   = {2, 10, 50, 200};
    int samples[] = {1, 2, 5, 10, 20, 50, 100};
    const int trials = 100;
    printf("work,samples,trials,successes,rate\n");
    for (int w : works) {
        g_work = w;
        for (int ns : samples) {
            int ok = 0;
            for (int tr = 0; tr < trials; tr++) {
                string K = "k" + to_string(tr) + "_" + to_string(w) + "_" + to_string(ns);
                string M = "m" + to_string(tr);
                string real = HMAC(K, M);
                int pos = tr % 31;
                string known(32, '\0');
                for (int j = 0; j < pos; j++) known[j] = real[j];
                uint8_t g = recover_byte(K, M, known, pos, ns);
                if (g == (uint8_t)real[pos]) ok++;
            }
            printf("%d,%d,%d,%d,%.4f\n", w, ns, trials, ok, (double)ok / trials);
            fflush(stdout);
        }
    }
    return 0;
}