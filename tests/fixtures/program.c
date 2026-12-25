#include <stdio.h>
#include <string.h>

#ifdef WRITABLE_CODE
#pragma section(".hot", read, execute)
__declspec(allocate(".hot")) unsigned char hot_area[64] = {0xC3};
#endif

int main(int count, char **arguments)
{
    char text[32];
    strncpy_s(text, sizeof(text), count > 1 ? arguments[1] : "sample", _TRUNCATE);
    return puts(text) < 0;
}
