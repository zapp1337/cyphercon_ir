/* Test support: the five <string.h> functions the core uses, declared for compile-only checks on targets
 * that have no C library installed here (tests/test_c_core.py, Build.test_other_targets_compile). */
#ifndef CC53_TEST_STRING_H
#define CC53_TEST_STRING_H
#include <stddef.h>
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
int strcmp(const char *a, const char *b);
#endif
