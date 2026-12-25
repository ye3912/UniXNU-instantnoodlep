// Minimal reproduction of the P1 build failure: upstream clang treats a void* dereference
// inside __typeof__ as a hard error, and the kalloc.h -Wvoid-ptr-dereference pragma cannot
// suppress it. Apple clang accepts the same construct (which is why the original macro exists).
//
// Build: clang++ --target=arm64-apple-ios17.0 -std=c++17 -fsyntax-only repro.cpp

template <class T>
struct Mixin {
	static void *operator new(unsigned long);
	static void operator delete(void *mem, unsigned long) {
		// same shape as KALLOC_TYPE_IS_COMPATIBLE_PTR(mem, T) in osfmk/kern/kalloc.h
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wvoid-ptr-dereference"
		static_assert(__builtin_types_compatible_p(__typeof__(*mem), T)
		    || __builtin_types_compatible_p(__typeof__(*mem), void),
		    "Pointer type is not compatible with specified type");
#pragma clang diagnostic pop
	}
};

template <class T>
struct TypedOperatorsMixin {
	static void *operator new(unsigned long) { return nullptr; }
	static void operator delete(void *mem, unsigned long) { Mixin<T>::operator delete(mem, 0); }
};

struct Widget : TypedOperatorsMixin<Widget> {
	int value;
};

int main() {
	Widget *widget = new Widget;
	delete widget;
}
