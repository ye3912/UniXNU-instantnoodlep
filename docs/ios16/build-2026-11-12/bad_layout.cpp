// Negative case: a pointer to a different layout must be rejected. This file must FAIL to
// compile, because the assert below expands to a false static_assert.
#include <kern/kalloc.h>

struct PtrOnly {
	void *p;
};
struct TwoU64 {
	unsigned long long a;
	unsigned long long b;
};

static_assert(KALLOC_TYPE_IS_COMPATIBLE_PTR((TwoU64 *)0, PtrOnly),
    "a different layout must be rejected");

int main(void)
{
	return 0;
}
