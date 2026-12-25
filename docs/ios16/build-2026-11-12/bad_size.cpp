// Negative case: a different-size type must be rejected. Must FAIL to compile.
#include <kern/kalloc.h>

struct TwoU64 {
	unsigned long long a;
	unsigned long long b;
};
struct OneU32 {
	unsigned int a;
};

static_assert(KALLOC_TYPE_IS_COMPATIBLE_PTR((OneU32 *)0, TwoU64),
    "a different size must be rejected");

int main(void)
{
	return 0;
}
