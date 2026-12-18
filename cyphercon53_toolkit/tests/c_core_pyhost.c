/* c_core_pyhost.c - test support: a Python interpreter whose main executable is built with the sanitizers.
 *
 * A library built with -fsanitize=address cannot be loaded with dlopen() into an interpreter that was not
 * started with the sanitizer runtime. Linking this three-line host with -fsanitize=address,undefined and the
 * Python library gives an interpreter that was, so test_c_core.py can run unchanged against the sanitized core
 * (portable/c/Makefile, target "sanitize").
 */
int Py_BytesMain(int argc, char **argv);

int main(int argc, char **argv)
{
    return Py_BytesMain(argc, argv);
}
