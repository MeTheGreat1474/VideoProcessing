#include <stdio.h>
#include <stdint.h>
#define LEVEL_TAB_BITS 8
static int level_tab[7][1 << LEVEL_TAB_BITS][2];
static int ilog2_u(unsigned v) {
    int n = 0;
    while (v >>= 1) n++;
    return n;
}
int main(void) {
    for (int sl = 0; sl < 7; sl++) {
        uint32_t hash = 2166136261u;
        for (unsigned i = 0; i < (1u << LEVEL_TAB_BITS); i++) {
            int prefix = LEVEL_TAB_BITS - ilog2_u(2 * i);
            if (prefix + 1 + sl <= LEVEL_TAB_BITS) {
                int lc = (prefix << sl) +
                    (int)(i >> (ilog2_u(i) - sl)) - (1 << sl);
                int mask = -(lc & 1);
                lc = (((2 + lc) >> 1) ^ mask) - mask;
                level_tab[sl][i][0] = lc;
                level_tab[sl][i][1] = prefix + 1 + sl;
            } else if (prefix + 1 <= LEVEL_TAB_BITS) {
                level_tab[sl][i][0] = prefix + 100;
                level_tab[sl][i][1] = prefix + 1;
            } else {
                level_tab[sl][i][0] = LEVEL_TAB_BITS + 100;
                level_tab[sl][i][1] = LEVEL_TAB_BITS;
            }
            for (int k = 0; k < 2; k++) {
                hash ^= (uint32_t)level_tab[sl][i][k];
                hash *= 16777619u;
            }
        }
        printf("sl=%d hash=%08x first=%d,%d,%d,%d,%d\n", sl, hash,
               level_tab[sl][0][0], level_tab[sl][1][0],
               level_tab[sl][128][0], level_tab[sl][128][1],
               level_tab[sl][255][1]);
    }
    return 0;
}
