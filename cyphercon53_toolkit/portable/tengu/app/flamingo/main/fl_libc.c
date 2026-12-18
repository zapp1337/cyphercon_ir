/* fl_libc.c - the two <string.h> functions the protocol core needs that the badge's program loader does not
 * export. A badge program is linked without a C library; the loader fills in memcpy, memset, strcmp, strlen
 * and a few more at load time, but not these, and an unresolved name stops the program from loading.
 *
 * The bytes are moved through volatile pointers so that no compiler turns these loops back into a call to
 * memmove or memcpy (which, inside memmove, would never return).
 *
 * Not compiled into the host build (the host has a C library). tests/test_tengu_app.py compiles this file
 * with the two names changed and compares the functions with the host's.
 */
#include <stddef.h>

void *memmove(void *dst, const void *src, size_t n);
int memcmp(const void *a, const void *b, size_t n);

void *memmove(void *dst, const void *src, size_t n)
{
    volatile unsigned char *d = (volatile unsigned char *)dst;
    const volatile unsigned char *s = (const volatile unsigned char *)src;
    if ((const volatile unsigned char *)d < s) {
        while (n--)
            *d++ = *s++;
    } else if ((const volatile unsigned char *)d > s) {
        d += n;
        s += n;
        while (n--)
            *--d = *--s;
    }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n)
{
    const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b;
    for (; n; n--, x++, y++)
        if (*x != *y)
            return *x < *y ? -1 : 1;
    return 0;
}
