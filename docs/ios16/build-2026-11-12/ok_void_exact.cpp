// Positive cases for the 9000 adaptation. Must compile.
#include <kern/kalloc.h>

struct PtrOnly {
	void *p;
};
struct TwoU64 {
	unsigned long long a;
	unsigned long long b;
};
struct OneU32 {
	unsigned int a;
};

// A genuine void pointer is accepted (the compiler's own void* -> type* rule).
static_assert(KALLOC_TYPE_IS_COMPATIBLE_PTR((void *)0, PtrOnly), "void* must be accepted");
static_assert(KALLOC_TYPE_IS_COMPATIBLE_PTR((const void *)0, PtrOnly), "const void* must be accepted");
// The exact type is accepted.
static_assert(KALLOC_TYPE_IS_COMPATIBLE_PTR((PtrOnly *)0, PtrOnly), "exact pointer must be accepted");
static_assert(KALLOC_TYPE_IS_COMPATIBLE_PTR((TwoU64 *)0, TwoU64), "exact pointer must be accepted");

int main(void)
{
	return 0;
}
