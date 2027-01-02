// KitKat ARM32 C entry points. No framework C++ object layout assumptions.
#include <stdint.h>
int32_t android_atomic_acquire_load(volatile const int32_t *p) {
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}
int32_t android_atomic_inc(volatile int32_t *p) {
    return __atomic_fetch_add(p, 1, __ATOMIC_SEQ_CST);
}
int32_t android_atomic_dec(volatile int32_t *p) {
    return __atomic_fetch_sub(p, 1, __ATOMIC_SEQ_CST);
}
int __isnanf(float x) {
    return __builtin_isnan(x) != 0;
}
